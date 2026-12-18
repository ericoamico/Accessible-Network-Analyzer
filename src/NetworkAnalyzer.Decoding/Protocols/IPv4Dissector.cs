using System.Buffers.Binary;
using System.Globalization;
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Network;
using NetworkAnalyzer.Decoding.Engine;

namespace NetworkAnalyzer.Decoding.Protocols;

/// <summary>Internet Protocol versão 4 (RFC 791).</summary>
/// <remarks>
/// A soma de verificação é exibida mas não validada: com offload de checksum na placa de rede, pacotes
/// enviados pela própria máquina são capturados antes do cálculo e pareceriam inválidos.
/// Fragmentos não são remontados nesta versão; o conteúdo de um fragmento aparece como dados.
/// </remarks>
internal sealed class IPv4Dissector : ProtocolDissector
{
    private static readonly Dictionary<ulong, string> EcnNames = new()
    {
        [0] = "Não compatível com ECN",
        [1] = "ECT(1)",
        [2] = "ECT(0)",
        [3] = "Congestionamento experimentado (CE)",
    };

    private static readonly Dictionary<ulong, string> OptionNames = new()
    {
        [0] = "Fim da lista de opções",
        [1] = "Sem operação (NOP)",
        [7] = "Registrar rota",
        [68] = "Carimbo de tempo",
        [130] = "Segurança",
        [131] = "Roteamento de origem flexível",
        [137] = "Roteamento de origem estrito",
        [148] = "Alerta de roteador",
    };

    private readonly FieldDefinition _version;
    private readonly FieldDefinition _headerLength;
    private readonly FieldDefinition _dsfield;
    private readonly FieldDefinition _dscp;
    private readonly FieldDefinition _ecn;
    private readonly FieldDefinition _totalLength;
    private readonly FieldDefinition _id;
    private readonly FieldDefinition _flags;
    private readonly FieldDefinition _reservedBit;
    private readonly FieldDefinition _dontFragment;
    private readonly FieldDefinition _moreFragments;
    private readonly FieldDefinition _fragmentOffset;
    private readonly FieldDefinition _ttl;
    private readonly FieldDefinition _protocol;
    private readonly FieldDefinition _checksum;
    private readonly FieldDefinition _source;
    private readonly FieldDefinition _destination;
    private readonly FieldDefinition _address;
    private readonly FieldDefinition _optionType;
    private readonly FieldDefinition _optionLength;

    public IPv4Dissector()
        : base("ip", "IPv4", "Internet Protocol versão 4")
    {
        _version = Field("ip.version", "Versão", FieldType.UInt8, bitmask: 0xf0);
        _headerLength = Field("ip.hdr_len", "Tamanho do cabeçalho (bytes)", FieldType.UInt8, bitmask: 0x0f);
        _dsfield = Field("ip.dsfield", "Serviços diferenciados", FieldType.UInt8, IntegerDisplay.Hexadecimal);
        _dscp = Field("ip.dsfield.dscp", "DSCP (ponto de código)", FieldType.UInt8, bitmask: 0xfc);
        _ecn = Field("ip.dsfield.ecn", "ECN (notificação de congestionamento)", FieldType.UInt8, valueNames: EcnNames, bitmask: 0x03);
        _totalLength = Field("ip.len", "Tamanho total", FieldType.UInt16);
        _id = Field("ip.id", "Identificação", FieldType.UInt16, IntegerDisplay.DecimalAndHexadecimal);
        _flags = Field("ip.flags", "Sinalizadores", FieldType.UInt8, IntegerDisplay.Hexadecimal);
        _reservedBit = Field("ip.flags.rb", "Bit reservado", FieldType.Boolean, bitmask: 0x80);
        _dontFragment = Field("ip.flags.df", "Não fragmentar (DF)", FieldType.Boolean, bitmask: 0x40);
        _moreFragments = Field("ip.flags.mf", "Mais fragmentos (MF)", FieldType.Boolean, bitmask: 0x20);
        _fragmentOffset = Field("ip.frag_offset", "Deslocamento do fragmento (bytes)", FieldType.UInt16, bitmask: 0x1fff);
        _ttl = Field("ip.ttl", "Tempo de vida (TTL)", FieldType.UInt8);
        _protocol = Field("ip.proto", "Protocolo", FieldType.UInt8, valueNames: Names.IpProtocols);
        _checksum = Field("ip.checksum", "Soma de verificação do cabeçalho (não verificada)", FieldType.UInt16, IntegerDisplay.Hexadecimal);
        _source = Field("ip.src", "Origem", FieldType.IPv4Address);
        _destination = Field("ip.dst", "Destino", FieldType.IPv4Address);
        _address = Field("ip.addr", "Endereço (origem ou destino)", FieldType.IPv4Address);
        _optionType = Field("ip.opt.type", "Tipo da opção", FieldType.UInt8, valueNames: OptionNames);
        _optionLength = Field("ip.opt.len", "Tamanho da opção", FieldType.UInt8);
    }

    public override void Register(DispatchTables tables)
    {
        tables.Add(DispatchTables.EtherType, 0x0800, this);
        tables.Add(DispatchTables.IpProtocol, 4, this);
    }

    public override void Dissect(DissectionContext context, int offset, int length)
    {
        var limit = offset + length;
        if (!context.Require(offset, 20, limit, "Cabeçalho IPv4"))
        {
            context.DissectData(offset, length);
            return;
        }

        var data = context.Data;
        var version = data[offset] >> 4;
        var headerLength = (data[offset] & 0x0f) * 4;
        var totalLength = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 2, 2));
        var source = EndpointAddress.FromBytes(AddressKind.IPv4, data.Slice(offset + 12, 4));
        var destination = EndpointAddress.FromBytes(AddressKind.IPv4, data.Slice(offset + 16, 4));
        var protocol = data[offset + 9];
        context.SetNetworkAddresses(source, destination);

        context.BeginProtocol(this, offset, Math.Max(20, Math.Min(headerLength, length)),
            context.BuildsTree ? $"Origem: {source}, Destino: {destination}" : null);
        context.AddUInt(_version, offset, 1, (ulong)version);
        if (version != 4)
        {
            context.AddExpert(ExpertSeverity.Error, $"Versão {version} em um cabeçalho IPv4.", offset, 1);
        }

        context.AddUInt(_headerLength, offset, 1, (ulong)headerLength);
        if (headerLength < 20)
        {
            context.AddExpert(ExpertSeverity.Error, $"Tamanho do cabeçalho inválido: {headerLength} bytes (mínimo 20).", offset, 1);
            context.EndProtocol();
            return;
        }

        var tos = data[offset + 1];
        context.BeginField(_dsfield, offset + 1, 1, tos);
        context.AddUInt(_dscp, offset + 1, 1, (ulong)(tos >> 2));
        context.AddUInt(_ecn, offset + 1, 1, (ulong)(tos & 0x03));
        context.EndField();

        context.AddUInt(_totalLength, offset + 2, 2, totalLength);
        context.AddUInt(_id, offset + 4, 2, BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 4, 2)));

        var flagsAndOffset = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 6, 2));
        var dontFragment = (flagsAndOffset & 0x4000) != 0;
        var moreFragments = (flagsAndOffset & 0x2000) != 0;
        var fragmentOffset = (flagsAndOffset & 0x1fff) * 8;
        context.BeginField(_flags, offset + 6, 1, (ulong)(flagsAndOffset >> 13), DescribeFlags(dontFragment, moreFragments));
        context.AddFlag(_reservedBit, offset + 6, 1, (flagsAndOffset & 0x8000) != 0);
        context.AddFlag(_dontFragment, offset + 6, 1, dontFragment);
        context.AddFlag(_moreFragments, offset + 6, 1, moreFragments);
        context.EndField();
        context.AddUInt(_fragmentOffset, offset + 6, 2, (ulong)fragmentOffset);
        context.AddUInt(_ttl, offset + 8, 1, data[offset + 8]);
        context.AddUInt(_protocol, offset + 9, 1, protocol);
        context.AddUInt(_checksum, offset + 10, 2, BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 10, 2)));
        context.AddAddress(_source, offset + 12, 4, source);
        context.AddAddress(_destination, offset + 16, 4, destination);
        context.AddHidden(_address, FieldValue.FromAddress(source), offset + 12, 4);
        context.AddHidden(_address, FieldValue.FromAddress(destination), offset + 16, 4);

        if (!context.Require(offset, headerLength, limit, "Opções IPv4"))
        {
            context.EndProtocol();
            return;
        }

        if (headerLength > 20)
        {
            DissectOptions(context, offset + 20, headerLength - 20);
        }

        // O tamanho total delimita o datagrama: bytes além dele são preenchimento do enlace (p.ex. Ethernet).
        var datagramLength = length;
        if (totalLength < headerLength)
        {
            context.AddExpert(ExpertSeverity.Error, $"Tamanho total ({totalLength}) menor que o cabeçalho ({headerLength}).", offset + 2, 2);
        }
        else if (totalLength > length)
        {
            if (!context.Frame.IsTruncated)
            {
                context.AddExpert(ExpertSeverity.Warning, $"Tamanho total declarado ({totalLength}) maior que os bytes disponíveis ({length}).", offset + 2, 2);
            }
        }
        else
        {
            datagramLength = totalLength;
        }

        context.EndProtocol();

        var payloadOffset = offset + headerLength;
        var payloadLength = datagramLength - headerLength;
        if (payloadLength <= 0)
        {
            return;
        }

        if (moreFragments || fragmentOffset > 0)
        {
            if (context.WantsInfo)
            {
                context.SetInfo(string.Create(CultureInfo.InvariantCulture,
                    $"Fragmento IPv4 ({Names.IpProtocols.GetValueOrDefault(protocol, protocol.ToString(CultureInfo.InvariantCulture))}, deslocamento {fragmentOffset}, {(moreFragments ? "há mais fragmentos" : "último fragmento")})"));
            }

            context.DissectData(payloadOffset, payloadLength);
            return;
        }

        context.DispatchOrData(DispatchTables.IpProtocol, protocol, payloadOffset, payloadLength);
    }

    private void DissectOptions(DissectionContext context, int offset, int length)
    {
        var data = context.Data;
        context.BeginGroup("Opções", offset, length, $"{length} bytes");
        var end = offset + length;
        var position = offset;
        while (position < end)
        {
            var type = data[position];
            if (type is 0 or 1)
            {
                context.AddUInt(_optionType, position, 1, type);
                position++;
                if (type == 0)
                {
                    break;
                }

                continue;
            }

            if (position + 1 >= end)
            {
                context.AddExpert(ExpertSeverity.Error, "Opção IPv4 sem o byte de tamanho.", position, end - position);
                break;
            }

            var optionLength = data[position + 1];
            if (optionLength < 2 || position + optionLength > end)
            {
                context.AddExpert(ExpertSeverity.Error, $"Tamanho de opção IPv4 inválido: {optionLength}.", position, end - position);
                break;
            }

            context.BeginField(_optionType, position, optionLength, type);
            context.AddUInt(_optionLength, position + 1, 1, optionLength);
            if (optionLength > 2)
            {
                context.AddText("Dados da opção", position + 2, optionLength - 2, FieldFormatter.FormatBytes(data.Slice(position + 2, optionLength - 2)));
            }

            context.EndField();
            position += optionLength;
        }

        context.EndGroup();
    }

    private static string DescribeFlags(bool dontFragment, bool moreFragments) => (dontFragment, moreFragments) switch
    {
        (true, true) => "Não fragmentar, Mais fragmentos",
        (true, false) => "Não fragmentar",
        (false, true) => "Mais fragmentos",
        _ => "Nenhum",
    };
}
