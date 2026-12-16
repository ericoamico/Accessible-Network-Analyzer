using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Decoding.Engine;

namespace NetworkAnalyzer.Decoding.Protocols;

/// <summary>
/// Transport Layer Security: camada de registro e mensagens de handshake em claro (Client Hello, Server Hello,
/// Certificate etc.), com versões, SNI, ALPN e suítes de cifra.
/// </summary>
/// <remarks>
/// Nada é decifrado. Registros e mensagens de handshake que continuam em outro segmento TCP ou registro
/// não são remontados nesta versão; isso é indicado na árvore.
/// </remarks>
internal sealed class TlsDissector : ProtocolDissector
{
    private const int RecordHeaderLength = 5;

    private readonly FieldDefinition _contentType;
    private readonly FieldDefinition _recordVersion;
    private readonly FieldDefinition _recordLength;
    private readonly FieldDefinition _appDataLength;
    private readonly FieldDefinition _alertLevel;
    private readonly FieldDefinition _alertDescription;
    private readonly FieldDefinition _handshakeType;
    private readonly FieldDefinition _handshakeLength;
    private readonly FieldDefinition _handshakeVersion;
    private readonly FieldDefinition _random;
    private readonly FieldDefinition _sessionIdLength;
    private readonly FieldDefinition _sessionId;
    private readonly FieldDefinition _cipherSuitesLength;
    private readonly FieldDefinition _cipherSuite;
    private readonly FieldDefinition _compressionMethod;
    private readonly FieldDefinition _extensionsLength;
    private readonly FieldDefinition _extensionType;
    private readonly FieldDefinition _extensionLength;
    private readonly FieldDefinition _serverName;
    private readonly FieldDefinition _alpn;
    private readonly FieldDefinition _supportedVersion;
    private readonly FieldDefinition _supportedGroup;
    private readonly FieldDefinition _keyShareGroup;
    private readonly FieldDefinition _certificatesLength;
    private readonly FieldDefinition _certificateLength;

    public TlsDissector()
        : base("tls", "TLS", "Transport Layer Security")
    {
        _contentType = Field("tls.record.content_type", "Tipo de conteúdo", FieldType.UInt8, valueNames: TlsNames.ContentTypes);
        _recordVersion = Field("tls.record.version", "Versão do registro", FieldType.UInt16, IntegerDisplay.Hexadecimal, TlsNames.Versions);
        _recordLength = Field("tls.record.length", "Tamanho", FieldType.UInt16);
        _appDataLength = Field("tls.app_data_len", "Dados de aplicação criptografados (bytes)", FieldType.UInt32);
        _alertLevel = Field("tls.alert_message.level", "Nível", FieldType.UInt8, valueNames: TlsNames.AlertLevels);
        _alertDescription = Field("tls.alert_message.desc", "Descrição", FieldType.UInt8, valueNames: TlsNames.AlertDescriptions);
        _handshakeType = Field("tls.handshake.type", "Tipo de handshake", FieldType.UInt8, valueNames: TlsNames.HandshakeTypes);
        _handshakeLength = Field("tls.handshake.length", "Tamanho", FieldType.UInt24);
        _handshakeVersion = Field("tls.handshake.version", "Versão", FieldType.UInt16, IntegerDisplay.Hexadecimal, TlsNames.Versions);
        _random = Field("tls.handshake.random", "Aleatório", FieldType.Bytes);
        _sessionIdLength = Field("tls.handshake.session_id_length", "Tamanho do ID de sessão", FieldType.UInt8);
        _sessionId = Field("tls.handshake.session_id", "ID de sessão", FieldType.Bytes);
        _cipherSuitesLength = Field("tls.handshake.cipher_suites_length", "Tamanho da lista de suítes de cifra", FieldType.UInt16);
        _cipherSuite = Field("tls.handshake.ciphersuite", "Suíte de cifra", FieldType.UInt16, IntegerDisplay.Hexadecimal, TlsNames.CipherSuites);
        _compressionMethod = Field("tls.handshake.comp_method", "Método de compressão", FieldType.UInt8,
            valueNames: new Dictionary<ulong, string> { [0] = "nenhum", [1] = "DEFLATE" });
        _extensionsLength = Field("tls.handshake.extensions_length", "Tamanho das extensões", FieldType.UInt16);
        _extensionType = Field("tls.handshake.extension.type", "Extensão", FieldType.UInt16, valueNames: TlsNames.Extensions);
        _extensionLength = Field("tls.handshake.extension.len", "Tamanho da extensão", FieldType.UInt16);
        _serverName = Field("tls.handshake.extensions_server_name", "Nome do servidor (SNI)", FieldType.String);
        _alpn = Field("tls.handshake.extensions_alpn_str", "Protocolo de aplicação (ALPN)", FieldType.String);
        _supportedVersion = Field("tls.handshake.extensions.supported_version", "Versão suportada", FieldType.UInt16, IntegerDisplay.Hexadecimal, TlsNames.Versions);
        _supportedGroup = Field("tls.handshake.extensions_supported_group", "Grupo suportado", FieldType.UInt16, IntegerDisplay.Hexadecimal, TlsNames.Groups);
        _keyShareGroup = Field("tls.handshake.extensions_key_share_group", "Grupo da troca de chaves", FieldType.UInt16, IntegerDisplay.Hexadecimal, TlsNames.Groups);
        _certificatesLength = Field("tls.handshake.certificates_length", "Tamanho da lista de certificados", FieldType.UInt24);
        _certificateLength = Field("tls.handshake.certificate_length", "Tamanho do certificado", FieldType.UInt24);
    }

    public override void Register(DispatchTables tables)
    {
        tables.Add(DispatchTables.TcpPort, 443, this);
        tables.Add(DispatchTables.TcpPort, 8443, this);
        tables.Add(DispatchTables.TcpPort, 853, this);
        tables.Add(DispatchTables.TcpPort, 993, this);
        tables.Add(DispatchTables.TcpPort, 995, this);
        tables.Add(DispatchTables.TcpPort, 465, this);
        tables.AddHeuristic(DispatchTables.TcpPort, this);
    }

    /// <summary>Um segmento é TLS se começa com um cabeçalho de registro plausível.</summary>
    public override bool Accepts(ReadOnlySpan<byte> payload) =>
        payload.Length >= RecordHeaderLength
        && payload[0] is >= 20 and <= 24
        && payload[1] == 3 && payload[2] <= 4
        && BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(3, 2)) is > 0 and <= 18432;

    public override void Dissect(DissectionContext context, int offset, int length)
    {
        length = context.ClampToCaptured(offset, length);
        var data = context.Data;
        var end = offset + length;
        var position = offset;
        var info = context.WantsInfo ? new List<string>() : null;
        var afterChangeCipherSpec = false;
        context.BeginProtocol(this, offset, length);
        while (position + RecordHeaderLength <= end)
        {
            var type = data[position];
            var version = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(position + 1, 2));
            var recordLength = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(position + 3, 2));
            if (type is < 20 or > 24 || (version >> 8) != 3)
            {
                context.AddExpert(ExpertSeverity.Warning, "Bytes que não formam um registro TLS válido.", position, end - position);
                break;
            }

            var available = Math.Min(recordLength, end - position - RecordHeaderLength);
            var typeName = TlsNames.Name(TlsNames.ContentTypes, type);
            var versionName = TlsNames.Name(TlsNames.Versions, version);
            context.BeginGroup($"Registro {versionName}: {typeName}", position, RecordHeaderLength + available,
                string.Create(CultureInfo.InvariantCulture, $"{recordLength} bytes"));
            context.AddUInt(_contentType, position, 1, type);
            context.AddUInt(_recordVersion, position + 1, 2, version);
            context.AddUInt(_recordLength, position + 3, 2, recordLength);
            var body = position + RecordHeaderLength;
            if (available < recordLength)
            {
                context.AddExpert(ExpertSeverity.Note,
                    string.Create(CultureInfo.InvariantCulture, $"Registro TLS com {recordLength} bytes; {available} estão neste segmento e o restante em outro (sem remontagem nesta versão)."),
                    body, available);
            }

            switch (type)
            {
                case 20:
                    afterChangeCipherSpec = true;
                    info?.Add("Change Cipher Spec");
                    break;
                case 21:
                    if (available >= 2 && !afterChangeCipherSpec)
                    {
                        context.AddUInt(_alertLevel, body, 1, data[body]);
                        context.AddUInt(_alertDescription, body + 1, 1, data[body + 1]);
                        info?.Add($"Alert (nível {TlsNames.Name(TlsNames.AlertLevels, data[body]).ToLowerInvariant()}, {TlsNames.Name(TlsNames.AlertDescriptions, data[body + 1])})");
                    }
                    else
                    {
                        info?.Add("Alerta criptografado");
                    }

                    break;
                case 22 when afterChangeCipherSpec:
                    context.AddText("Mensagem de handshake criptografada", body, available,
                        string.Create(CultureInfo.InvariantCulture, $"{available} bytes"));
                    info?.Add("Mensagem de handshake criptografada");
                    break;
                case 22:
                    DissectHandshakes(context, body, available, info);
                    break;
                case 23:
                    context.AddGenerated(_appDataLength, FieldValue.FromUnsigned(recordLength));
                    info?.Add("Application Data");
                    break;
                default:
                    info?.Add(typeName);
                    break;
            }

            context.EndGroup();
            position += RecordHeaderLength + recordLength;
        }

        if (position < end && position + RecordHeaderLength > end)
        {
            context.AddExpert(ExpertSeverity.Note, "Início de registro TLS que continua em outro segmento.", position, end - position);
        }

        context.EndProtocol();
        if (info is not null)
        {
            // Registros repetidos (p.ex. vários Application Data) aparecem uma vez na coluna Info.
            context.SetInfo(info.Count == 0 ? "Continuação TLS" : string.Join(", ", info.Distinct()));
        }
    }

    private void DissectHandshakes(DissectionContext context, int offset, int available, List<string>? info)
    {
        var data = context.Data;
        var end = offset + available;
        var position = offset;
        while (position + 4 <= end)
        {
            var type = data[position];
            var messageLength = (data[position + 1] << 16) | (data[position + 2] << 8) | data[position + 3];
            var typeName = TlsNames.Name(TlsNames.HandshakeTypes, type);
            var body = position + 4;
            var inThisRecord = Math.Min(messageLength, end - body);
            context.BeginGroup(typeName, position, 4 + inThisRecord);
            context.AddUInt(_handshakeType, position, 1, type);
            context.AddUInt(_handshakeLength, position + 1, 3, (ulong)messageLength);
            if (inThisRecord < messageLength)
            {
                context.AddExpert(ExpertSeverity.Note,
                    string.Create(CultureInfo.InvariantCulture, $"Mensagem com {messageLength} bytes; apenas {inThisRecord} estão neste segmento (sem remontagem nesta versão)."),
                    body, inThisRecord);
            }

            var detail = type switch
            {
                1 => DissectHello(context, body, inThisRecord, isClient: true),
                2 => DissectHello(context, body, inThisRecord, isClient: false),
                11 => DissectCertificates(context, body, inThisRecord),
                _ => null,
            };
            context.EndGroup();
            info?.Add(detail is null ? typeName : $"{typeName} ({detail})");
            position = body + messageLength;
        }

        if (position < end)
        {
            context.AddExpert(ExpertSeverity.Note, "Fragmento de mensagem de handshake que continua em outro registro.", position, end - position);
        }
    }

    /// <summary>Client Hello e Server Hello. Devolve o resumo para a coluna Info.</summary>
    private string? DissectHello(DissectionContext context, int offset, int length, bool isClient)
    {
        var data = context.Data;
        var end = offset + length;
        var position = offset;
        if (!context.Require(position, 35, end, isClient ? "Client Hello" : "Server Hello"))
        {
            return null;
        }

        var legacyVersion = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(position, 2));
        context.AddUInt(_handshakeVersion, position, 2, legacyVersion);
        context.AddBytes(_random, position + 2, 32);
        position += 34;
        var sessionIdLength = data[position];
        context.AddUInt(_sessionIdLength, position, 1, sessionIdLength);
        position++;
        if (!context.Require(position, sessionIdLength, end, "ID de sessão"))
        {
            return null;
        }

        if (sessionIdLength > 0)
        {
            context.AddBytes(_sessionId, position, sessionIdLength);
        }

        position += sessionIdLength;
        int? selectedSuite = null;
        if (isClient)
        {
            if (!context.Require(position, 2, end, "Lista de suítes de cifra"))
            {
                return null;
            }

            var suitesLength = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(position, 2));
            context.AddUInt(_cipherSuitesLength, position, 2, suitesLength);
            position += 2;
            if (!context.Require(position, suitesLength, end, "Lista de suítes de cifra"))
            {
                return null;
            }

            context.BeginGroup("Suítes de cifra", position, suitesLength, (suitesLength / 2).ToString(CultureInfo.InvariantCulture));
            for (var i = 0; i + 1 < suitesLength; i += 2)
            {
                AddCipherSuite(context, position + i);
            }

            context.EndGroup();
            position += suitesLength;
            if (!context.Require(position, 1, end, "Métodos de compressão"))
            {
                return null;
            }

            var compressionCount = data[position];
            position++;
            if (!context.Require(position, compressionCount, end, "Métodos de compressão"))
            {
                return null;
            }

            for (var i = 0; i < compressionCount; i++)
            {
                context.AddUInt(_compressionMethod, position + i, 1, data[position + i]);
            }

            position += compressionCount;
        }
        else
        {
            if (!context.Require(position, 3, end, "Suíte de cifra escolhida"))
            {
                return null;
            }

            selectedSuite = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(position, 2));
            AddCipherSuite(context, position);
            context.AddUInt(_compressionMethod, position + 2, 1, data[position + 2]);
            position += 3;
        }

        string? serverName = null;
        string? alpn = null;
        int? negotiatedVersion = null;
        if (position + 2 <= end)
        {
            var extensionsLength = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(position, 2));
            context.AddUInt(_extensionsLength, position, 2, extensionsLength);
            position += 2;
            var extensionsEnd = Math.Min(end, position + extensionsLength);
            context.BeginGroup("Extensões", position, extensionsEnd - position);
            while (position + 4 <= extensionsEnd)
            {
                var extensionType = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(position, 2));
                var extensionLength = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(position + 2, 2));
                var value = position + 4;
                if (value + extensionLength > extensionsEnd)
                {
                    context.AddExpert(ExpertSeverity.Error, "Extensão TLS ultrapassa o fim da mensagem.", position, extensionsEnd - position);
                    break;
                }

                var name = TlsNames.Name(TlsNames.Extensions, extensionType);
                context.BeginField(_extensionType, position, 4 + extensionLength, extensionType, context.BuildsTree ? name : null);
                context.AddUInt(_extensionLength, position + 2, 2, extensionLength);
                switch (extensionType)
                {
                    case 0:
                        serverName = DissectServerName(context, value, extensionLength) ?? serverName;
                        break;
                    case 16:
                        alpn = DissectAlpn(context, value, extensionLength) ?? alpn;
                        break;
                    case 43:
                        negotiatedVersion = DissectSupportedVersions(context, value, extensionLength, isClient) ?? negotiatedVersion;
                        break;
                    case 10 when extensionLength >= 2:
                        var listLength = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(value, 2));
                        for (var i = value + 2; i + 1 < value + 2 + Math.Min(listLength, extensionLength - 2); i += 2)
                        {
                            AddNamedUInt16(context, _supportedGroup, TlsNames.Groups, i);
                        }

                        break;
                    case 51 when !isClient && extensionLength >= 2:
                        AddNamedUInt16(context, _keyShareGroup, TlsNames.Groups, value);
                        break;
                    case 51 when isClient && extensionLength >= 2:
                        var sharesEnd = value + 2 + Math.Min(BinaryPrimitives.ReadUInt16BigEndian(data.Slice(value, 2)), extensionLength - 2);
                        for (var share = value + 2; share + 4 <= sharesEnd;)
                        {
                            AddNamedUInt16(context, _keyShareGroup, TlsNames.Groups, share);
                            share += 4 + BinaryPrimitives.ReadUInt16BigEndian(data.Slice(share + 2, 2));
                        }

                        break;
                }

                context.EndField();
                position = value + extensionLength;
            }

            context.EndGroup();
        }

        var summary = new StringBuilder();
        if (isClient)
        {
            if (serverName is not null)
            {
                summary.Append("SNI=").Append(serverName);
            }
        }
        else
        {
            var version = negotiatedVersion ?? legacyVersion;
            summary.Append(TlsNames.Name(TlsNames.Versions, version));
            if (selectedSuite is { } suite)
            {
                summary.Append(", ").Append(TlsNames.Name(TlsNames.CipherSuites, suite));
            }
        }

        if (alpn is not null)
        {
            summary.Append(summary.Length > 0 ? ", " : string.Empty).Append("ALPN=").Append(alpn);
        }

        return summary.Length == 0 ? null : summary.ToString();
    }

    private void AddCipherSuite(DissectionContext context, int position) =>
        AddNamedUInt16(context, _cipherSuite, TlsNames.CipherSuites, position);

    private static void AddNamedUInt16(DissectionContext context, FieldDefinition field, Dictionary<ulong, string> names, int position)
    {
        var value = BinaryPrimitives.ReadUInt16BigEndian(context.Data.Slice(position, 2));
        context.AddUInt(field, position, 2, value,
            context.BuildsTree ? string.Create(CultureInfo.InvariantCulture, $"{TlsNames.Name(names, value)} (0x{value:x4})") : null);
    }

    private string? DissectServerName(DissectionContext context, int offset, int length)
    {
        var data = context.Data;
        if (length < 2)
        {
            return null;
        }

        var end = offset + Math.Min(length, 2 + BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2)));
        string? first = null;
        for (var position = offset + 2; position + 3 <= end;)
        {
            var nameType = data[position];
            var nameLength = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(position + 1, 2));
            if (position + 3 + nameLength > end)
            {
                context.AddExpert(ExpertSeverity.Error, "Nome do servidor (SNI) ultrapassa a extensão.", position, end - position);
                break;
            }

            if (nameType == 0)
            {
                var name = Encoding.ASCII.GetString(data.Slice(position + 3, nameLength));
                context.AddString(_serverName, position + 3, nameLength, name);
                first ??= name;
            }

            position += 3 + nameLength;
        }

        return first;
    }

    private string? DissectAlpn(DissectionContext context, int offset, int length)
    {
        var data = context.Data;
        if (length < 2)
        {
            return null;
        }

        var end = offset + Math.Min(length, 2 + BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2)));
        var names = new List<string>();
        for (var position = offset + 2; position < end;)
        {
            var size = data[position];
            if (position + 1 + size > end)
            {
                context.AddExpert(ExpertSeverity.Error, "Protocolo ALPN ultrapassa a extensão.", position, end - position);
                break;
            }

            var name = Encoding.ASCII.GetString(data.Slice(position + 1, size));
            context.AddString(_alpn, position + 1, size, name);
            names.Add(name);
            position += 1 + size;
        }

        return names.Count == 0 ? null : string.Join(",", names);
    }

    private int? DissectSupportedVersions(DissectionContext context, int offset, int length, bool isClient)
    {
        var data = context.Data;
        if (!isClient)
        {
            if (length < 2)
            {
                return null;
            }

            AddNamedUInt16(context, _supportedVersion, TlsNames.Versions, offset);
            return BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2));
        }

        if (length < 1)
        {
            return null;
        }

        var end = offset + Math.Min(length, 1 + data[offset]);
        for (var position = offset + 1; position + 1 < end; position += 2)
        {
            AddNamedUInt16(context, _supportedVersion, TlsNames.Versions, position);
        }

        return null;
    }

    private string? DissectCertificates(DissectionContext context, int offset, int length)
    {
        var data = context.Data;
        var end = offset + length;
        var position = offset;

        // No TLS 1.3 esta mensagem é criptografada; em claro, só aparece no formato do TLS 1.2 e anteriores.
        // Se os tamanhos não fecharem com esse formato, os bytes não são interpretados.
        if (!context.Fits(position, 3) || position + 3 > end)
        {
            return null;
        }

        var listLength = (data[position] << 16) | (data[position + 1] << 8) | data[position + 2];
        if (listLength + 3 != length)
        {
            return null;
        }

        context.AddUInt(_certificatesLength, position, 3, (ulong)listLength);
        position += 3;
        var count = 0;
        while (position + 3 <= end)
        {
            var certificateLength = (data[position] << 16) | (data[position + 1] << 8) | data[position + 2];
            if (position + 3 + certificateLength > end)
            {
                break;
            }

            count++;
            context.BeginField(_certificateLength, position, 3 + certificateLength, (ulong)certificateLength,
                context.BuildsTree ? string.Create(CultureInfo.InvariantCulture, $"Certificado {count}: {certificateLength} bytes (X.509 não decodificado nesta versão)") : null);
            context.EndField();
            position += 3 + certificateLength;
        }

        return count == 1 ? "1 certificado" : string.Create(CultureInfo.InvariantCulture, $"{count} certificados");
    }
}
