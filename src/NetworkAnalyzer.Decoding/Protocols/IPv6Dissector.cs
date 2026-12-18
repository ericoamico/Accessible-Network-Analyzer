using System.Buffers.Binary;
using System.Globalization;
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Network;
using NetworkAnalyzer.Decoding.Engine;

namespace NetworkAnalyzer.Decoding.Protocols;

/// <summary>Internet Protocol versão 6 (RFC 8200), incluindo os cabeçalhos de extensão.</summary>
/// <remarks>Fragmentos não são remontados nesta versão; o conteúdo aparece como dados.</remarks>
internal sealed class IPv6Dissector : ProtocolDissector
{
    private const int HeaderLength = 40;

    private static readonly Dictionary<ulong, string> RoutingTypes = new()
    {
        [0] = "Tipo 0 (obsoleto)",
        [2] = "Tipo 2 (IPv6 móvel)",
        [3] = "RPL",
        [4] = "Roteamento por segmentos (SRH)",
    };

    private readonly FieldDefinition _version;
    private readonly FieldDefinition _trafficClass;
    private readonly FieldDefinition _dscp;
    private readonly FieldDefinition _ecn;
    private readonly FieldDefinition _flowLabel;
    private readonly FieldDefinition _payloadLength;
    private readonly FieldDefinition _nextHeader;
    private readonly FieldDefinition _hopLimit;
    private readonly FieldDefinition _source;
    private readonly FieldDefinition _destination;
    private readonly FieldDefinition _address;
    private readonly FieldDefinition _extNextHeader;
    private readonly FieldDefinition _extLength;
    private readonly FieldDefinition _optionType;
    private readonly FieldDefinition _optionLength;
    private readonly FieldDefinition _routingType;
    private readonly FieldDefinition _segmentsLeft;
    private readonly FieldDefinition _fragmentOffset;
    private readonly FieldDefinition _moreFragments;
    private readonly FieldDefinition _fragmentId;

    public IPv6Dissector()
        : base("ipv6", "IPv6", "Internet Protocol versão 6")
    {
        _version = Field("ipv6.version", "Versão", FieldType.UInt8, bitmask: 0xf0);
        _trafficClass = Field("ipv6.tclass", "Classe de tráfego", FieldType.UInt8, IntegerDisplay.Hexadecimal);
        _dscp = Field("ipv6.tclass.dscp", "DSCP (ponto de código)", FieldType.UInt8);
        _ecn = Field("ipv6.tclass.ecn", "ECN (notificação de congestionamento)", FieldType.UInt8);
        _flowLabel = Field("ipv6.flow", "Rótulo de fluxo", FieldType.UInt32, IntegerDisplay.Hexadecimal, bitmask: 0x000fffff);
        _payloadLength = Field("ipv6.plen", "Tamanho do conteúdo", FieldType.UInt16);
        _nextHeader = Field("ipv6.nxt", "Próximo cabeçalho", FieldType.UInt8, valueNames: Names.IpProtocols);
        _hopLimit = Field("ipv6.hlim", "Limite de saltos", FieldType.UInt8);
        _source = Field("ipv6.src", "Origem", FieldType.IPv6Address);
        _destination = Field("ipv6.dst", "Destino", FieldType.IPv6Address);
        _address = Field("ipv6.addr", "Endereço (origem ou destino)", FieldType.IPv6Address);
        _extNextHeader = Field("ipv6.exthdr.nxt", "Próximo cabeçalho", FieldType.UInt8, valueNames: Names.IpProtocols);
        _extLength = Field("ipv6.exthdr.len", "Tamanho do cabeçalho de extensão (bytes)", FieldType.UInt16);
        _optionType = Field("ipv6.opt.type", "Tipo da opção", FieldType.UInt8, IntegerDisplay.Hexadecimal,
            new Dictionary<ulong, string> { [0] = "Pad1", [1] = "PadN", [5] = "Alerta de roteador", [0xc2] = "Jumbo payload" });
        _optionLength = Field("ipv6.opt.len", "Tamanho da opção", FieldType.UInt8);
        _routingType = Field("ipv6.routing.type", "Tipo de roteamento", FieldType.UInt8, valueNames: RoutingTypes);
        _segmentsLeft = Field("ipv6.routing.segleft", "Segmentos restantes", FieldType.UInt8);
        _fragmentOffset = Field("ipv6.fragment.offset", "Deslocamento do fragmento (bytes)", FieldType.UInt16);
        _moreFragments = Field("ipv6.fragment.more", "Mais fragmentos", FieldType.Boolean);
        _fragmentId = Field("ipv6.fragment.id", "Identificação", FieldType.UInt32, IntegerDisplay.Hexadecimal);
    }

    public override void Register(DispatchTables tables)
    {
        tables.Add(DispatchTables.EtherType, 0x86dd, this);
        tables.Add(DispatchTables.IpProtocol, 41, this);
    }

    public override void Dissect(DissectionContext context, int offset, int length)
    {
        var limit = offset + length;
        if (!context.Require(offset, HeaderLength, limit, "Cabeçalho IPv6"))
        {
            context.DissectData(offset, length);
            return;
        }

        var data = context.Data;
        var first = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(offset, 4));
        var version = (int)(first >> 28);
        var trafficClass = (byte)((first >> 20) & 0xff);
        var payloadLength = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 4, 2));
        var nextHeader = data[offset + 6];
        var source = EndpointAddress.FromBytes(AddressKind.IPv6, data.Slice(offset + 8, 16));
        var destination = EndpointAddress.FromBytes(AddressKind.IPv6, data.Slice(offset + 24, 16));
        context.SetNetworkAddresses(source, destination);

        context.BeginProtocol(this, offset, HeaderLength, context.BuildsTree ? $"Origem: {source}, Destino: {destination}" : null);
        context.AddUInt(_version, offset, 1, (ulong)version);
        if (version != 6)
        {
            context.AddExpert(ExpertSeverity.Error, $"Versão {version} em um cabeçalho IPv6.", offset, 1);
        }

        context.BeginField(_trafficClass, offset, 2, trafficClass);
        context.AddUInt(_dscp, offset, 2, (ulong)(trafficClass >> 2));
        context.AddUInt(_ecn, offset, 2, (ulong)(trafficClass & 0x03));
        context.EndField();
        context.AddUInt(_flowLabel, offset + 1, 3, first & 0x000fffff);
        context.AddUInt(_payloadLength, offset + 4, 2, payloadLength);
        context.AddUInt(_nextHeader, offset + 6, 1, nextHeader);
        context.AddUInt(_hopLimit, offset + 7, 1, data[offset + 7]);
        context.AddAddress(_source, offset + 8, 16, source);
        context.AddAddress(_destination, offset + 24, 16, destination);
        context.AddHidden(_address, FieldValue.FromAddress(source), offset + 8, 16);
        context.AddHidden(_address, FieldValue.FromAddress(destination), offset + 24, 16);

        // Tamanho 0 indica Jumbo payload (opção hop-by-hop) ou pacote sem conteúdo: usa o restante.
        var end = limit;
        if (payloadLength > 0)
        {
            if (HeaderLength + payloadLength <= length)
            {
                end = offset + HeaderLength + payloadLength;
            }
            else if (!context.Frame.IsTruncated)
            {
                context.AddExpert(ExpertSeverity.Warning,
                    $"Tamanho do conteúdo declarado ({payloadLength}) maior que os bytes disponíveis ({length - HeaderLength}).", offset + 4, 2);
            }
        }

        var position = offset + HeaderLength;
        var fragmented = false;
        var fragmentOffset = 0;
        var moreFragments = false;
        var extensions = 0;
        while (IsExtensionHeader(nextHeader) && !fragmented)
        {
            if (++extensions > 16)
            {
                context.AddExpert(ExpertSeverity.Error, "Cabeçalhos de extensão IPv6 demais.", position, end - position);
                context.EndProtocol();
                return;
            }

            var headerSize = nextHeader switch
            {
                44 => 8,
                51 => context.Fits(position, 2) ? (data[position + 1] + 2) * 4 : 8,
                _ => context.Fits(position, 2) ? (data[position + 1] + 1) * 8 : 8,
            };
            var name = Names.IpProtocols[nextHeader];
            if (!context.Require(position, headerSize, end, $"Cabeçalho de extensão IPv6 ({name})"))
            {
                context.EndProtocol();
                return;
            }

            var following = data[position];
            context.BeginGroup(name, position, headerSize);
            context.AddUInt(_extNextHeader, position, 1, following);
            context.AddUInt(_extLength, position + 1, 1, (ulong)headerSize);
            switch (nextHeader)
            {
                case 0:
                case 60:
                    DissectOptions(context, position + 2, headerSize - 2);
                    break;
                case 43:
                    context.AddUInt(_routingType, position + 2, 1, data[position + 2]);
                    context.AddUInt(_segmentsLeft, position + 3, 1, data[position + 3]);
                    break;
                case 44:
                    var fragmentField = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(position + 2, 2));
                    fragmentOffset = (fragmentField >> 3) * 8;
                    moreFragments = (fragmentField & 0x0001) != 0;
                    context.AddUInt(_fragmentOffset, position + 2, 2, (ulong)fragmentOffset);
                    context.AddFlag(_moreFragments, position + 3, 1, moreFragments);
                    context.AddUInt(_fragmentId, position + 4, 4, BinaryPrimitives.ReadUInt32BigEndian(data.Slice(position + 4, 4)));
                    fragmented = moreFragments || fragmentOffset > 0;
                    break;
            }

            context.EndGroup();
            nextHeader = following;
            position += headerSize;
        }

        context.SetCurrentLength(position - offset);
        context.EndProtocol();

        var payload = end - position;
        if (payload <= 0 || nextHeader == 59)
        {
            return;
        }

        if (fragmented)
        {
            if (context.WantsInfo)
            {
                context.SetInfo(string.Create(CultureInfo.InvariantCulture,
                    $"Fragmento IPv6 ({Names.IpProtocols.GetValueOrDefault(nextHeader, nextHeader.ToString(CultureInfo.InvariantCulture))}, deslocamento {fragmentOffset}, {(moreFragments ? "há mais fragmentos" : "último fragmento")})"));
            }

            context.DissectData(position, payload);
            return;
        }

        context.DispatchOrData(DispatchTables.IpProtocol, nextHeader, position, payload);
    }

    private static bool IsExtensionHeader(byte header) => header is 0 or 43 or 44 or 51 or 60;

    private void DissectOptions(DissectionContext context, int offset, int length)
    {
        var data = context.Data;
        var end = offset + length;
        var position = offset;
        while (position < end)
        {
            var type = data[position];
            if (type == 0)
            {
                position++;
                continue;
            }

            if (position + 1 >= end || position + 2 + data[position + 1] > end)
            {
                context.AddExpert(ExpertSeverity.Error, "Opção IPv6 com tamanho inválido.", position, end - position);
                return;
            }

            var optionLength = data[position + 1];
            if (type != 1)
            {
                context.BeginField(_optionType, position, optionLength + 2, type);
                context.AddUInt(_optionLength, position + 1, 1, optionLength);
                if (optionLength > 0 && context.BuildsTree)
                {
                    context.AddText("Dados da opção", position + 2, optionLength, FieldFormatter.FormatBytes(data.Slice(position + 2, optionLength)));
                }

                context.EndField();
            }

            position += optionLength + 2;
        }
    }
}
