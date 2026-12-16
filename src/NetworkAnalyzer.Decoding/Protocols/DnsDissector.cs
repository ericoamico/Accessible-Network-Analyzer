using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Network;
using NetworkAnalyzer.Decoding.Engine;

namespace NetworkAnalyzer.Decoding.Protocols;

/// <summary>Domain Name System (RFC 1035), também usado por mDNS (5353) e LLMNR (5355).</summary>
/// <remarks>
/// Sobre TCP, cada mensagem tem um prefixo de 2 bytes com o tamanho (RFC 7766). Mensagens que continuam
/// em outro segmento TCP não são remontadas nesta versão.
/// </remarks>
internal sealed class DnsDissector : ProtocolDissector
{
    private const int HeaderLength = 12;
    private const int MaxRecords = 512;

    internal static readonly Dictionary<ulong, string> RecordTypes = new()
    {
        [1] = "A",
        [2] = "NS",
        [5] = "CNAME",
        [6] = "SOA",
        [12] = "PTR",
        [13] = "HINFO",
        [15] = "MX",
        [16] = "TXT",
        [28] = "AAAA",
        [33] = "SRV",
        [35] = "NAPTR",
        [39] = "DNAME",
        [41] = "OPT",
        [43] = "DS",
        [46] = "RRSIG",
        [47] = "NSEC",
        [48] = "DNSKEY",
        [50] = "NSEC3",
        [64] = "SVCB",
        [65] = "HTTPS",
        [99] = "SPF",
        [251] = "IXFR",
        [252] = "AXFR",
        [255] = "ANY",
        [257] = "CAA",
    };

    private static readonly Dictionary<ulong, string> Classes = new()
    {
        [1] = "IN",
        [3] = "CH",
        [4] = "HS",
        [254] = "NONE",
        [255] = "ANY",
    };

    private static readonly Dictionary<ulong, string> Opcodes = new()
    {
        [0] = "Consulta padrão",
        [1] = "Consulta inversa",
        [2] = "Status do servidor",
        [4] = "Notificação",
        [5] = "Atualização dinâmica",
    };

    private static readonly Dictionary<ulong, string> ResponseCodes = new()
    {
        [0] = "Sem erro",
        [1] = "Erro de formato",
        [2] = "Falha no servidor",
        [3] = "Nome inexistente",
        [4] = "Não implementado",
        [5] = "Recusado",
        [6] = "Nome existe mas não deveria",
        [7] = "Conjunto de registros existe mas não deveria",
        [8] = "Conjunto de registros não existe",
        [9] = "Servidor não autoritativo",
        [10] = "Nome fora da zona",
    };

    private readonly FieldDefinition _tcpLength;
    private readonly FieldDefinition _id;
    private readonly FieldDefinition _flags;
    private readonly FieldDefinition _response;
    private readonly FieldDefinition _opcode;
    private readonly FieldDefinition _authoritative;
    private readonly FieldDefinition _truncated;
    private readonly FieldDefinition _recursionDesired;
    private readonly FieldDefinition _recursionAvailable;
    private readonly FieldDefinition _authenticated;
    private readonly FieldDefinition _checkingDisabled;
    private readonly FieldDefinition _rcode;
    private readonly FieldDefinition _queryCount;
    private readonly FieldDefinition _answerCount;
    private readonly FieldDefinition _authorityCount;
    private readonly FieldDefinition _additionalCount;
    private readonly FieldDefinition _queryName;
    private readonly FieldDefinition _queryType;
    private readonly FieldDefinition _queryClass;
    private readonly FieldDefinition _responseName;
    private readonly FieldDefinition _responseType;
    private readonly FieldDefinition _responseClass;
    private readonly FieldDefinition _ttl;
    private readonly FieldDefinition _dataLength;
    private readonly FieldDefinition _a;
    private readonly FieldDefinition _aaaa;
    private readonly FieldDefinition _cname;
    private readonly FieldDefinition _ns;
    private readonly FieldDefinition _ptr;
    private readonly FieldDefinition _mxPreference;
    private readonly FieldDefinition _mxExchange;
    private readonly FieldDefinition _txt;
    private readonly FieldDefinition _soaPrimary;
    private readonly FieldDefinition _soaMailbox;
    private readonly FieldDefinition _soaSerial;
    private readonly FieldDefinition _srvPriority;
    private readonly FieldDefinition _srvWeight;
    private readonly FieldDefinition _srvPort;
    private readonly FieldDefinition _srvTarget;
    private readonly FieldDefinition _udpPayloadSize;

    public DnsDissector()
        : base("dns", "DNS", "Domain Name System")
    {
        _tcpLength = Field("dns.length", "Tamanho da mensagem (TCP)", FieldType.UInt16);
        _id = Field("dns.id", "Identificador da transação", FieldType.UInt16, IntegerDisplay.Hexadecimal);
        _flags = Field("dns.flags", "Sinalizadores", FieldType.UInt16, IntegerDisplay.Hexadecimal);
        _response = Field("dns.flags.response", "É resposta", FieldType.Boolean, bitmask: 0x8000);
        _opcode = Field("dns.flags.opcode", "Código de operação", FieldType.UInt16, valueNames: Opcodes, bitmask: 0x7800);
        _authoritative = Field("dns.flags.authoritative", "Resposta autoritativa", FieldType.Boolean, bitmask: 0x0400);
        _truncated = Field("dns.flags.truncated", "Truncada", FieldType.Boolean, bitmask: 0x0200);
        _recursionDesired = Field("dns.flags.recdesired", "Recursão desejada", FieldType.Boolean, bitmask: 0x0100);
        _recursionAvailable = Field("dns.flags.recavail", "Recursão disponível", FieldType.Boolean, bitmask: 0x0080);
        _authenticated = Field("dns.flags.authenticated", "Dados autenticados (DNSSEC)", FieldType.Boolean, bitmask: 0x0020);
        _checkingDisabled = Field("dns.flags.checkdisable", "Verificação desativada", FieldType.Boolean, bitmask: 0x0010);
        _rcode = Field("dns.flags.rcode", "Código de resposta", FieldType.UInt16, valueNames: ResponseCodes, bitmask: 0x000f);
        _queryCount = Field("dns.count.queries", "Perguntas", FieldType.UInt16);
        _answerCount = Field("dns.count.answers", "Respostas", FieldType.UInt16);
        _authorityCount = Field("dns.count.auth_rr", "Registros de autoridade", FieldType.UInt16);
        _additionalCount = Field("dns.count.add_rr", "Registros adicionais", FieldType.UInt16);
        _queryName = Field("dns.qry.name", "Nome", FieldType.String);
        _queryType = Field("dns.qry.type", "Tipo", FieldType.UInt16, valueNames: RecordTypes);
        _queryClass = Field("dns.qry.class", "Classe", FieldType.UInt16, IntegerDisplay.Hexadecimal, Classes);
        _responseName = Field("dns.resp.name", "Nome", FieldType.String);
        _responseType = Field("dns.resp.type", "Tipo", FieldType.UInt16, valueNames: RecordTypes);
        _responseClass = Field("dns.resp.class", "Classe", FieldType.UInt16, IntegerDisplay.Hexadecimal, Classes);
        _ttl = Field("dns.resp.ttl", "Tempo de vida (s)", FieldType.UInt32);
        _dataLength = Field("dns.resp.len", "Tamanho dos dados", FieldType.UInt16);
        _a = Field("dns.a", "Endereço IPv4", FieldType.IPv4Address);
        _aaaa = Field("dns.aaaa", "Endereço IPv6", FieldType.IPv6Address);
        _cname = Field("dns.cname", "Nome canônico", FieldType.String);
        _ns = Field("dns.ns", "Servidor de nomes", FieldType.String);
        _ptr = Field("dns.ptr.domain_name", "Nome de domínio", FieldType.String);
        _mxPreference = Field("dns.mx.preference", "Preferência", FieldType.UInt16);
        _mxExchange = Field("dns.mx.mail_exchange", "Servidor de e-mail", FieldType.String);
        _txt = Field("dns.txt", "Texto", FieldType.String);
        _soaPrimary = Field("dns.soa.mname", "Servidor primário", FieldType.String);
        _soaMailbox = Field("dns.soa.rname", "Caixa do responsável", FieldType.String);
        _soaSerial = Field("dns.soa.serial_number", "Número de série", FieldType.UInt32);
        _srvPriority = Field("dns.srv.priority", "Prioridade", FieldType.UInt16);
        _srvWeight = Field("dns.srv.weight", "Peso", FieldType.UInt16);
        _srvPort = Field("dns.srv.port", "Porta", FieldType.UInt16);
        _srvTarget = Field("dns.srv.target", "Destino", FieldType.String);
        _udpPayloadSize = Field("dns.rr.udp_payload_size", "Tamanho máximo de UDP (EDNS)", FieldType.UInt16);
    }

    public override void Register(DispatchTables tables)
    {
        tables.Add(DispatchTables.UdpPort, 53, this);
        tables.Add(DispatchTables.UdpPort, 5353, this);
        tables.Add(DispatchTables.UdpPort, 5355, this);
        tables.Add(DispatchTables.TcpPort, 53, this);
    }

    public override bool Accepts(ReadOnlySpan<byte> payload) => payload.Length >= 2;

    public override void Dissect(DissectionContext context, int offset, int length)
    {
        length = context.ClampToCaptured(offset, length);
        if (context.CurrentTransport == TransportProtocol.Tcp)
        {
            DissectTcp(context, offset, length);
            return;
        }

        DissectMessage(context, offset, length, -1);
    }

    private void DissectTcp(DissectionContext context, int offset, int length)
    {
        var end = offset + length;
        var position = offset;
        while (position + 2 <= end)
        {
            var messageLength = BinaryPrimitives.ReadUInt16BigEndian(context.Data.Slice(position, 2));
            if (position + 2 + messageLength > end)
            {
                if (position == offset)
                {
                    context.BeginProtocol(this, position, end - position);
                    context.AddUInt(_tcpLength, position, 2, messageLength);
                    context.AddExpert(ExpertSeverity.Note,
                        $"A mensagem DNS tem {messageLength} bytes e continua em outro segmento TCP; a remontagem não é feita nesta versão.",
                        position, end - position);
                    context.EndProtocol();
                    if (context.WantsInfo)
                    {
                        context.SetInfo("Mensagem DNS sobre TCP (continua em outro segmento)");
                    }
                }
                else
                {
                    context.DissectData(position, end - position);
                }

                return;
            }

            DissectMessage(context, position + 2, messageLength, position);
            position += 2 + messageLength;
        }

        if (position < end)
        {
            context.DissectData(position, end - position);
        }
    }

    private void DissectMessage(DissectionContext context, int offset, int length, int lengthPrefixOffset)
    {
        var protocolOffset = lengthPrefixOffset >= 0 ? lengthPrefixOffset : offset;
        var protocolLength = length + (offset - protocolOffset);
        var limit = offset + length;
        var data = context.Data;
        if (length < HeaderLength)
        {
            context.BeginProtocol(this, protocolOffset, protocolLength);
            context.Require(offset, HeaderLength, limit, "Cabeçalho DNS");
            context.EndProtocol();
            return;
        }

        var id = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2));
        var flags = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 2, 2));
        var isResponse = (flags & 0x8000) != 0;
        var opcode = (flags >> 11) & 0x0f;
        var rcode = flags & 0x0f;
        var questions = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 4, 2));
        var answers = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 6, 2));
        var authorities = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 8, 2));
        var additionals = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 10, 2));

        var operation = Opcodes.GetValueOrDefault((ulong)opcode, string.Create(CultureInfo.InvariantCulture, $"Operação {opcode}"));
        var kind = isResponse ? $"Resposta de {operation.ToLowerInvariant()}" : operation;
        context.BeginProtocol(this, protocolOffset, protocolLength,
            context.BuildsTree ? string.Create(CultureInfo.InvariantCulture, $"{kind} 0x{id:x4}") : null);
        if (lengthPrefixOffset >= 0)
        {
            context.AddUInt(_tcpLength, lengthPrefixOffset, 2, (ulong)length);
        }

        context.AddUInt(_id, offset, 2, id);
        context.BeginField(_flags, offset + 2, 2, flags);
        context.AddFlag(_response, offset + 2, 1, isResponse);
        context.AddUInt(_opcode, offset + 2, 1, (ulong)opcode);
        if (isResponse)
        {
            context.AddFlag(_authoritative, offset + 2, 1, (flags & 0x0400) != 0);
        }

        context.AddFlag(_truncated, offset + 2, 1, (flags & 0x0200) != 0);
        context.AddFlag(_recursionDesired, offset + 2, 1, (flags & 0x0100) != 0);
        if (isResponse)
        {
            context.AddFlag(_recursionAvailable, offset + 3, 1, (flags & 0x0080) != 0);
        }

        context.AddFlag(_authenticated, offset + 3, 1, (flags & 0x0020) != 0);
        context.AddFlag(_checkingDisabled, offset + 3, 1, (flags & 0x0010) != 0);
        if (isResponse)
        {
            context.AddUInt(_rcode, offset + 3, 1, (ulong)rcode);
        }

        context.EndField();
        context.AddUInt(_queryCount, offset + 4, 2, questions);
        context.AddUInt(_answerCount, offset + 6, 2, answers);
        context.AddUInt(_authorityCount, offset + 8, 2, authorities);
        context.AddUInt(_additionalCount, offset + 10, 2, additionals);

        var info = context.WantsInfo ? new StringBuilder(64) : null;
        info?.Append(CultureInfo.InvariantCulture, $"{kind} 0x{id:x4}");
        if (isResponse && rcode != 0)
        {
            info?.Append(' ').Append(ResponseCodes.GetValueOrDefault((ulong)rcode, string.Create(CultureInfo.InvariantCulture, $"código {rcode}")).ToLowerInvariant());
        }

        var position = offset + HeaderLength;
        var ok = true;
        if (questions > 0)
        {
            context.BeginGroup("Perguntas", position, 0, questions.ToString(CultureInfo.InvariantCulture));
            var start = position;
            for (var i = 0; i < questions && i < MaxRecords && ok; i++)
            {
                ok = DissectQuestion(context, ref position, offset, limit, info);
            }

            context.SetCurrentLength(position - start);
            context.EndGroup();
        }

        ok = ok && DissectSection(context, "Respostas", answers, ref position, offset, limit, info);
        ok = ok && DissectSection(context, "Registros de autoridade", authorities, ref position, offset, limit, null);
        _ = ok && DissectSection(context, "Registros adicionais", additionals, ref position, offset, limit, null);
        context.EndProtocol();

        if (info is not null)
        {
            context.SetInfo(info.ToString());
        }
    }

    private bool DissectQuestion(DissectionContext context, ref int position, int message, int limit, StringBuilder? info)
    {
        var start = position;
        if (!TryReadName(context.Data, message, limit, position, out var name, out var nameLength))
        {
            context.AddExpert(ExpertSeverity.Error, "Nome DNS inválido ou truncado na pergunta.", position, limit - position);
            return false;
        }

        if (!context.Require(position + nameLength, 4, limit, "Pergunta DNS"))
        {
            return false;
        }

        var type = BinaryPrimitives.ReadUInt16BigEndian(context.Data.Slice(position + nameLength, 2));
        var recordClass = BinaryPrimitives.ReadUInt16BigEndian(context.Data.Slice(position + nameLength + 2, 2));
        var typeName = TypeName(type);
        context.BeginGroup($"{name}: tipo {typeName}", start, nameLength + 4);
        context.AddString(_queryName, position, nameLength, name);
        context.AddUInt(_queryType, position + nameLength, 2, type);
        context.AddUInt(_queryClass, position + nameLength + 2, 2, (ulong)(recordClass & 0x7fff));
        context.EndGroup();
        info?.Append(' ').Append(typeName).Append(' ').Append(name);
        position += nameLength + 4;
        return true;
    }

    private bool DissectSection(DissectionContext context, string label, int count, ref int position, int message, int limit, StringBuilder? info)
    {
        if (count == 0)
        {
            return true;
        }

        context.BeginGroup(label, position, 0, count.ToString(CultureInfo.InvariantCulture));
        var start = position;
        var ok = true;
        for (var i = 0; i < count && i < MaxRecords && ok; i++)
        {
            ok = DissectRecord(context, ref position, message, limit, info);
        }

        context.SetCurrentLength(position - start);
        context.EndGroup();
        return ok;
    }

    private bool DissectRecord(DissectionContext context, ref int position, int message, int limit, StringBuilder? info)
    {
        var data = context.Data;
        var start = position;
        if (!TryReadName(data, message, limit, position, out var name, out var nameLength))
        {
            context.AddExpert(ExpertSeverity.Error, "Nome DNS inválido ou truncado no registro.", position, limit - position);
            return false;
        }

        var fixedOffset = position + nameLength;
        if (!context.Require(fixedOffset, 10, limit, "Registro DNS"))
        {
            return false;
        }

        var type = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(fixedOffset, 2));
        var recordClass = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(fixedOffset + 2, 2));
        var ttl = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(fixedOffset + 4, 4));
        var dataLength = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(fixedOffset + 8, 2));
        var rdata = fixedOffset + 10;
        var typeName = TypeName(type);
        if (!context.Require(rdata, dataLength, limit, $"Dados do registro DNS {typeName}"))
        {
            return false;
        }

        var total = nameLength + 10 + dataLength;
        context.BeginGroup(type == 41 ? "OPT (EDNS)" : $"{name}: tipo {typeName}", start, total);
        if (type == 41)
        {
            context.AddUInt(_responseType, fixedOffset, 2, type);
            context.AddUInt(_udpPayloadSize, fixedOffset + 2, 2, recordClass);
            context.AddUInt(_dataLength, fixedOffset + 8, 2, dataLength);
            context.EndGroup();
            position += total;
            return true;
        }

        context.AddString(_responseName, position, nameLength, name);
        context.AddUInt(_responseType, fixedOffset, 2, type);
        context.AddUInt(_responseClass, fixedOffset + 2, 2, (ulong)(recordClass & 0x7fff));
        context.AddUInt(_ttl, fixedOffset + 4, 4, ttl);
        context.AddUInt(_dataLength, fixedOffset + 8, 2, dataLength);

        var value = DissectRecordData(context, type, rdata, dataLength, message, limit);
        context.EndGroup();
        if (info is not null && value is not null)
        {
            info.Append(' ').Append(typeName).Append(' ').Append(value);
        }

        position += total;
        return true;
    }

    /// <summary>Decodifica os dados do registro e devolve o texto para a coluna Info (ou nulo).</summary>
    private string? DissectRecordData(DissectionContext context, ushort type, int offset, int length, int message, int limit)
    {
        var data = context.Data;
        string? NameAt(FieldDefinition field, int at, int end)
        {
            if (!TryReadName(context.Data, message, limit, at, out var value, out var consumed) || at + consumed > end)
            {
                context.AddExpert(ExpertSeverity.Error, "Nome DNS inválido nos dados do registro.", at, Math.Max(0, end - at));
                return null;
            }

            context.AddString(field, at, consumed, value);
            return value;
        }

        var end = offset + length;
        switch (type)
        {
            case 1 when length == 4:
                var a = EndpointAddress.FromBytes(AddressKind.IPv4, data.Slice(offset, 4));
                context.AddAddress(_a, offset, 4, a);
                return a.ToString();
            case 28 when length == 16:
                var aaaa = EndpointAddress.FromBytes(AddressKind.IPv6, data.Slice(offset, 16));
                context.AddAddress(_aaaa, offset, 16, aaaa);
                return aaaa.ToString();
            case 5:
                return NameAt(_cname, offset, end);
            case 2:
                return NameAt(_ns, offset, end);
            case 12:
                return NameAt(_ptr, offset, end);
            case 15 when length >= 3:
                var preference = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2));
                context.AddUInt(_mxPreference, offset, 2, preference);
                var exchange = NameAt(_mxExchange, offset + 2, end);
                return exchange is null ? null : string.Create(CultureInfo.InvariantCulture, $"{preference} {exchange}");
            case 16:
                var texts = new List<string>();
                var position = offset;
                while (position < end)
                {
                    var size = data[position];
                    if (position + 1 + size > end)
                    {
                        context.AddExpert(ExpertSeverity.Error, "Texto TXT ultrapassa o registro.", position, end - position);
                        break;
                    }

                    var text = Encoding.UTF8.GetString(data.Slice(position + 1, size));
                    context.AddString(_txt, position, 1 + size, text);
                    texts.Add(text);
                    position += 1 + size;
                }

                return string.Join(' ', texts);
            case 6:
                var primary = NameAt(_soaPrimary, offset, end);
                if (primary is null || !TryReadName(data, message, limit, offset, out _, out var primaryLength))
                {
                    return null;
                }

                var mailboxOffset = offset + primaryLength;
                if (!TryReadName(data, message, limit, mailboxOffset, out _, out var mailboxLength))
                {
                    return primary;
                }

                NameAt(_soaMailbox, mailboxOffset, end);
                var serialOffset = mailboxOffset + mailboxLength;
                if (serialOffset + 4 <= end)
                {
                    context.AddUInt(_soaSerial, serialOffset, 4, BinaryPrimitives.ReadUInt32BigEndian(data.Slice(serialOffset, 4)));
                }

                return primary;
            case 33 when length >= 7:
                context.AddUInt(_srvPriority, offset, 2, BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2)));
                context.AddUInt(_srvWeight, offset + 2, 2, BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 2, 2)));
                var port = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 4, 2));
                context.AddUInt(_srvPort, offset + 4, 2, port);
                var target = NameAt(_srvTarget, offset + 6, end);
                return target is null ? null : string.Create(CultureInfo.InvariantCulture, $"{target}:{port}");
            default:
                if (length > 0 && context.BuildsTree)
                {
                    context.AddText("Dados do registro", offset, length, FieldFormatter.FormatBytes(data.Slice(offset, length)));
                }

                return null;
        }
    }

    private static string TypeName(ushort type) =>
        RecordTypes.TryGetValue(type, out var name) ? name : string.Create(CultureInfo.InvariantCulture, $"TYPE{type}");

    /// <summary>
    /// Lê um nome de domínio com compressão (ponteiros para dentro da mensagem).
    /// </summary>
    /// <param name="message">Início da mensagem DNS (base dos ponteiros).</param>
    /// <param name="consumed">Bytes ocupados pelo nome na posição original (até o primeiro ponteiro, inclusive).</param>
    internal static bool TryReadName(ReadOnlySpan<byte> data, int message, int limit, int position, out string name, out int consumed)
    {
        name = string.Empty;
        consumed = 0;
        var builder = new StringBuilder(64);
        var jumps = 0;
        var current = position;
        var totalLength = 0;
        while (true)
        {
            if (current >= limit)
            {
                return false;
            }

            var labelLength = data[current];
            if ((labelLength & 0xc0) == 0xc0)
            {
                if (current + 1 >= limit)
                {
                    return false;
                }

                var pointer = message + (((labelLength & 0x3f) << 8) | data[current + 1]);
                if (jumps == 0)
                {
                    consumed = current + 2 - position;
                }

                // Ponteiros só podem apontar para trás; o limite de saltos também impede laços.
                if (++jumps > 64 || pointer >= current)
                {
                    return false;
                }

                current = pointer;
                continue;
            }

            if ((labelLength & 0xc0) != 0)
            {
                return false;
            }

            if (labelLength == 0)
            {
                if (jumps == 0)
                {
                    consumed = current + 1 - position;
                }

                name = builder.Length == 0 ? "<raiz>" : builder.ToString();
                return true;
            }

            if (current + 1 + labelLength > limit)
            {
                return false;
            }

            totalLength += labelLength + 1;
            if (totalLength > 255)
            {
                return false;
            }

            if (builder.Length > 0)
            {
                builder.Append('.');
            }

            AppendLabel(builder, data.Slice(current + 1, labelLength));
            current += 1 + labelLength;
        }
    }

    private static void AppendLabel(StringBuilder builder, ReadOnlySpan<byte> label)
    {
        foreach (var b in label)
        {
            if (b is > 0x20 and < 0x7f && b != (byte)'.' && b != (byte)'\\')
            {
                builder.Append((char)b);
            }
            else
            {
                builder.Append(CultureInfo.InvariantCulture, $"\\{b:D3}");
            }
        }
    }
}
