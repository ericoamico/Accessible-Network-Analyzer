using System.Buffers.Binary;
using System.Globalization;
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Network;
using NetworkAnalyzer.Decoding.Engine;

namespace NetworkAnalyzer.Decoding.Protocols;

/// <summary>Internet Control Message Protocol para IPv4 (RFC 792).</summary>
/// <remarks>
/// Mensagens de erro carregam o início do datagrama que as provocou; ele é decodificado como conteúdo
/// aninhado, sem alterar endereços, coluna Info nem coluna Protocolo do pacote.
/// </remarks>
internal sealed class IcmpDissector : ProtocolDissector
{
    private static readonly Dictionary<ulong, string> Types = new()
    {
        [0] = "Resposta de eco (ping)",
        [3] = "Destino inalcançável",
        [4] = "Redução de origem (obsoleto)",
        [5] = "Redirecionamento",
        [8] = "Requisição de eco (ping)",
        [9] = "Anúncio de roteador",
        [10] = "Solicitação de roteador",
        [11] = "Tempo excedido",
        [12] = "Problema de parâmetro",
        [13] = "Requisição de carimbo de tempo",
        [14] = "Resposta de carimbo de tempo",
    };

    private static readonly Dictionary<int, string> UnreachableCodes = new()
    {
        [0] = "Rede inalcançável",
        [1] = "Host inalcançável",
        [2] = "Protocolo inalcançável",
        [3] = "Porta inalcançável",
        [4] = "Fragmentação necessária, mas DF ativado",
        [5] = "Falha na rota de origem",
        [6] = "Rede de destino desconhecida",
        [7] = "Host de destino desconhecido",
        [9] = "Rede proibida administrativamente",
        [10] = "Host proibido administrativamente",
        [13] = "Comunicação proibida administrativamente",
    };

    private readonly FieldDefinition _type;
    private readonly FieldDefinition _code;
    private readonly FieldDefinition _checksum;
    private readonly FieldDefinition _identifier;
    private readonly FieldDefinition _sequence;
    private readonly FieldDefinition _mtu;
    private readonly FieldDefinition _gateway;
    private readonly FieldDefinition _pointer;

    public IcmpDissector()
        : base("icmp", "ICMP", "Internet Control Message Protocol")
    {
        _type = Field("icmp.type", "Tipo", FieldType.UInt8, valueNames: Types);
        _code = Field("icmp.code", "Código", FieldType.UInt8);
        _checksum = Field("icmp.checksum", "Soma de verificação (não verificada)", FieldType.UInt16, IntegerDisplay.Hexadecimal);
        _identifier = Field("icmp.ident", "Identificador", FieldType.UInt16, IntegerDisplay.DecimalAndHexadecimal);
        _sequence = Field("icmp.seq", "Número de sequência", FieldType.UInt16, IntegerDisplay.DecimalAndHexadecimal);
        _mtu = Field("icmp.mtu", "MTU do próximo salto", FieldType.UInt16);
        _gateway = Field("icmp.redir_gw", "Gateway", FieldType.IPv4Address);
        _pointer = Field("icmp.pointer", "Ponteiro", FieldType.UInt8);
    }

    public override void Register(DispatchTables tables) => tables.Add(DispatchTables.IpProtocol, 1, this);

    internal static string DescribeCode(int type, int code) => type switch
    {
        3 => UnreachableCodes.TryGetValue(code, out var name) ? name : string.Empty,
        5 => code switch { 0 => "Para a rede", 1 => "Para o host", 2 => "Para o tipo de serviço e rede", 3 => "Para o tipo de serviço e host", _ => string.Empty },
        11 => code switch { 0 => "TTL excedido em trânsito", 1 => "Tempo de remontagem de fragmentos excedido", _ => string.Empty },
        _ => string.Empty,
    };

    public override void Dissect(DissectionContext context, int offset, int length)
    {
        var limit = offset + length;
        if (!context.Require(offset, 4, limit, "Cabeçalho ICMP"))
        {
            context.DissectData(offset, length);
            return;
        }

        var data = context.Data;
        var type = data[offset];
        var code = data[offset + 1];
        var typeName = Types.GetValueOrDefault(type, string.Create(CultureInfo.InvariantCulture, $"Tipo {type}"));
        var codeName = DescribeCode(type, code);

        var isError = type is 3 or 4 or 5 or 11 or 12;
        context.BeginProtocol(this, offset, isError ? Math.Min(length, 8) : length, context.BuildsTree ? typeName : null);
        context.AddUInt(_type, offset, 1, type);
        context.AddUInt(_code, offset + 1, 1, code, context.BuildsTree && codeName.Length > 0 ? $"{codeName} ({code})" : null);
        context.AddUInt(_checksum, offset + 2, 2, BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 2, 2)));

        string info = typeName;
        if (type is 0 or 8 or 13 or 14)
        {
            if (context.Require(offset, 8, limit, "Cabeçalho de eco ICMP"))
            {
                var identifier = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 4, 2));
                var sequence = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 6, 2));
                context.AddUInt(_identifier, offset + 4, 2, identifier);
                context.AddUInt(_sequence, offset + 6, 2, sequence);
                info = string.Create(CultureInfo.InvariantCulture, $"{typeName} id=0x{identifier:x4}, seq={sequence}");
                if (length > 8 && context.BuildsTree)
                {
                    context.AddText("Dados", offset + 8, context.ClampToCaptured(offset + 8, length - 8),
                        string.Create(CultureInfo.InvariantCulture, $"{length - 8} bytes"));
                }
            }
        }
        else if (isError && context.Require(offset, 8, limit, "Cabeçalho de erro ICMP"))
        {
            if (type == 3 && code == 4)
            {
                context.AddUInt(_mtu, offset + 6, 2, BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 6, 2)));
            }
            else if (type == 5)
            {
                context.AddAddress(_gateway, offset + 4, 4, EndpointAddress.FromBytes(AddressKind.IPv4, data.Slice(offset + 4, 4)));
            }
            else if (type == 12)
            {
                context.AddUInt(_pointer, offset + 4, 1, data[offset + 4]);
            }

            if (codeName.Length > 0)
            {
                info = $"{typeName} ({codeName.ToLowerInvariant()})";
            }
        }

        context.EndProtocol();
        if (context.WantsInfo)
        {
            context.SetInfo(info);
        }

        if (isError && length > 8)
        {
            context.DispatchNested(DispatchTables.EtherType, 0x0800, offset + 8, length - 8);
        }
    }
}

/// <summary>ICMP para IPv6 (RFC 4443), incluindo a descoberta de vizinhos (NDP, RFC 4861).</summary>
internal sealed class Icmpv6Dissector : ProtocolDissector
{
    private static readonly Dictionary<ulong, string> Types = new()
    {
        [1] = "Destino inalcançável",
        [2] = "Pacote grande demais",
        [3] = "Tempo excedido",
        [4] = "Problema de parâmetro",
        [128] = "Requisição de eco (ping)",
        [129] = "Resposta de eco (ping)",
        [130] = "Consulta de ouvintes multicast",
        [131] = "Relatório de ouvintes multicast",
        [132] = "Fim de ouvinte multicast",
        [133] = "Solicitação de roteador",
        [134] = "Anúncio de roteador",
        [135] = "Solicitação de vizinho",
        [136] = "Anúncio de vizinho",
        [137] = "Redirecionamento",
        [143] = "Relatório de ouvintes multicast v2",
    };

    private static readonly Dictionary<ulong, string> OptionTypes = new()
    {
        [1] = "Endereço de enlace de origem",
        [2] = "Endereço de enlace de destino",
        [3] = "Informação de prefixo",
        [4] = "Cabeçalho redirecionado",
        [5] = "MTU",
        [25] = "Servidores DNS recursivos (RDNSS)",
        [31] = "Lista de busca DNS (DNSSL)",
    };

    private readonly FieldDefinition _type;
    private readonly FieldDefinition _code;
    private readonly FieldDefinition _checksum;
    private readonly FieldDefinition _identifier;
    private readonly FieldDefinition _sequence;
    private readonly FieldDefinition _mtu;
    private readonly FieldDefinition _target;
    private readonly FieldDefinition _routerFlag;
    private readonly FieldDefinition _solicitedFlag;
    private readonly FieldDefinition _overrideFlag;
    private readonly FieldDefinition _hopLimit;
    private readonly FieldDefinition _routerLifetime;
    private readonly FieldDefinition _optionType;
    private readonly FieldDefinition _optionLength;
    private readonly FieldDefinition _linkAddress;
    private readonly FieldDefinition _prefixLength;
    private readonly FieldDefinition _prefix;
    private readonly FieldDefinition _optionMtu;
    private readonly FieldDefinition _dnsServer;

    public Icmpv6Dissector()
        : base("icmpv6", "ICMPv6", "Internet Control Message Protocol v6")
    {
        _type = Field("icmpv6.type", "Tipo", FieldType.UInt8, valueNames: Types);
        _code = Field("icmpv6.code", "Código", FieldType.UInt8);
        _checksum = Field("icmpv6.checksum", "Soma de verificação (não verificada)", FieldType.UInt16, IntegerDisplay.Hexadecimal);
        _identifier = Field("icmpv6.echo.identifier", "Identificador", FieldType.UInt16, IntegerDisplay.DecimalAndHexadecimal);
        _sequence = Field("icmpv6.echo.sequence_number", "Número de sequência", FieldType.UInt16, IntegerDisplay.DecimalAndHexadecimal);
        _mtu = Field("icmpv6.mtu", "MTU", FieldType.UInt32);
        _target = Field("icmpv6.nd.ns.target_address", "Endereço alvo", FieldType.IPv6Address);
        _routerFlag = Field("icmpv6.nd.na.flag.r", "Remetente é roteador", FieldType.Boolean, bitmask: 0x80);
        _solicitedFlag = Field("icmpv6.nd.na.flag.s", "Solicitado", FieldType.Boolean, bitmask: 0x40);
        _overrideFlag = Field("icmpv6.nd.na.flag.o", "Substituir", FieldType.Boolean, bitmask: 0x20);
        _hopLimit = Field("icmpv6.nd.ra.cur_hop_limit", "Limite de saltos sugerido", FieldType.UInt8);
        _routerLifetime = Field("icmpv6.nd.ra.router_lifetime", "Tempo de vida do roteador (s)", FieldType.UInt16);
        _optionType = Field("icmpv6.opt.type", "Tipo da opção", FieldType.UInt8, valueNames: OptionTypes);
        _optionLength = Field("icmpv6.opt.length", "Tamanho da opção (bytes)", FieldType.UInt16);
        _linkAddress = Field("icmpv6.opt.linkaddr", "Endereço de enlace", FieldType.MacAddress);
        _prefixLength = Field("icmpv6.opt.prefix.length", "Tamanho do prefixo", FieldType.UInt8);
        _prefix = Field("icmpv6.opt.prefix", "Prefixo", FieldType.IPv6Address);
        _optionMtu = Field("icmpv6.opt.mtu", "MTU", FieldType.UInt32);
        _dnsServer = Field("icmpv6.opt.rdnss", "Servidor DNS recursivo", FieldType.IPv6Address);
    }

    public override void Register(DispatchTables tables) => tables.Add(DispatchTables.IpProtocol, 58, this);

    public override void Dissect(DissectionContext context, int offset, int length)
    {
        var limit = offset + length;
        if (!context.Require(offset, 4, limit, "Cabeçalho ICMPv6"))
        {
            context.DissectData(offset, length);
            return;
        }

        var data = context.Data;
        var type = data[offset];
        var code = data[offset + 1];
        var typeName = Types.GetValueOrDefault(type, string.Create(CultureInfo.InvariantCulture, $"Tipo {type}"));
        context.BeginProtocol(this, offset, length, context.BuildsTree ? typeName : null);
        context.AddUInt(_type, offset, 1, type);
        context.AddUInt(_code, offset + 1, 1, code);
        context.AddUInt(_checksum, offset + 2, 2, BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 2, 2)));

        var info = typeName;
        var isError = type < 128;
        var optionsOffset = -1;
        switch (type)
        {
            case 128 or 129 when context.Require(offset, 8, limit, "Cabeçalho de eco ICMPv6"):
                var identifier = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 4, 2));
                var sequence = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 6, 2));
                context.AddUInt(_identifier, offset + 4, 2, identifier);
                context.AddUInt(_sequence, offset + 6, 2, sequence);
                info = string.Create(CultureInfo.InvariantCulture, $"{typeName} id=0x{identifier:x4}, seq={sequence}");
                break;
            case 2 when context.Require(offset, 8, limit, "Cabeçalho ICMPv6"):
                context.AddUInt(_mtu, offset + 4, 4, BinaryPrimitives.ReadUInt32BigEndian(data.Slice(offset + 4, 4)));
                break;
            case 133 when context.Require(offset, 8, limit, "Solicitação de roteador"):
                optionsOffset = offset + 8;
                break;
            case 134 when context.Require(offset, 16, limit, "Anúncio de roteador"):
                context.AddUInt(_hopLimit, offset + 4, 1, data[offset + 4]);
                context.AddUInt(_routerLifetime, offset + 6, 2, BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 6, 2)));
                optionsOffset = offset + 16;
                break;
            case 135 or 136 or 137 when context.Require(offset, 24, limit, typeName):
                var target = EndpointAddress.FromBytes(AddressKind.IPv6, data.Slice(offset + 8, 16));
                if (type == 136)
                {
                    var flags = data[offset + 4];
                    context.AddFlag(_routerFlag, offset + 4, 1, (flags & 0x80) != 0);
                    context.AddFlag(_solicitedFlag, offset + 4, 1, (flags & 0x40) != 0);
                    context.AddFlag(_overrideFlag, offset + 4, 1, (flags & 0x20) != 0);
                }

                context.AddAddress(_target, offset + 8, 16, target);
                info = type switch
                {
                    135 => $"Solicitação de vizinho para {target}",
                    136 => $"Anúncio de vizinho {target}",
                    _ => $"Redirecionamento para {target}",
                };
                optionsOffset = offset + (type == 137 ? 40 : 24);
                break;
        }

        var end = offset + context.ClampToCaptured(offset, length);
        if (optionsOffset >= 0 && optionsOffset < end)
        {
            DissectOptions(context, optionsOffset, end);
        }

        context.EndProtocol();
        if (context.WantsInfo)
        {
            context.SetInfo(info);
        }

        if (isError && length > 8)
        {
            context.DispatchNested(DispatchTables.EtherType, 0x86dd, offset + 8, length - 8);
        }
    }

    private void DissectOptions(DissectionContext context, int position, int end)
    {
        var data = context.Data;
        while (position + 2 <= end)
        {
            var type = data[position];
            var size = data[position + 1] * 8;
            if (size == 0 || position + size > end)
            {
                context.AddExpert(ExpertSeverity.Error, "Opção NDP com tamanho inválido.", position, end - position);
                return;
            }

            context.BeginField(_optionType, position, size, type);
            context.AddUInt(_optionLength, position + 1, 1, (ulong)size);
            switch (type)
            {
                case 1 or 2 when size == 8:
                    context.AddAddress(_linkAddress, position + 2, 6, EndpointAddress.FromBytes(AddressKind.Mac, data.Slice(position + 2, 6)));
                    break;
                case 3 when size == 32:
                    context.AddUInt(_prefixLength, position + 2, 1, data[position + 2]);
                    context.AddAddress(_prefix, position + 16, 16, EndpointAddress.FromBytes(AddressKind.IPv6, data.Slice(position + 16, 16)));
                    break;
                case 5 when size == 8:
                    context.AddUInt(_optionMtu, position + 4, 4, BinaryPrimitives.ReadUInt32BigEndian(data.Slice(position + 4, 4)));
                    break;
                case 25 when size >= 24:
                    for (var server = position + 8; server + 16 <= position + size; server += 16)
                    {
                        context.AddAddress(_dnsServer, server, 16, EndpointAddress.FromBytes(AddressKind.IPv6, data.Slice(server, 16)));
                    }

                    break;
            }

            context.EndField();
            position += size;
        }
    }
}
