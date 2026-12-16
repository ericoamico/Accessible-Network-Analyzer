using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Network;
using NetworkAnalyzer.Decoding.Engine;

namespace NetworkAnalyzer.Decoding.Protocols;

/// <summary>Dynamic Host Configuration Protocol (RFC 2131/2132) sobre o formato BOOTP.</summary>
internal sealed class DhcpDissector : ProtocolDissector
{
    private const int FixedLength = 236;
    private const uint MagicCookie = 0x63825363;

    private static readonly Dictionary<ulong, string> MessageTypes = new()
    {
        [1] = "Discover",
        [2] = "Offer",
        [3] = "Request",
        [4] = "Decline",
        [5] = "ACK",
        [6] = "NAK",
        [7] = "Release",
        [8] = "Inform",
        [9] = "Force Renew",
        [10] = "Lease Query",
    };

    private static readonly Dictionary<ulong, string> OptionNames = new()
    {
        [0] = "Preenchimento",
        [1] = "Máscara de sub-rede",
        [2] = "Deslocamento de fuso horário",
        [3] = "Roteador",
        [6] = "Servidor DNS",
        [12] = "Nome do host",
        [15] = "Nome de domínio",
        [26] = "MTU da interface",
        [28] = "Endereço de broadcast",
        [42] = "Servidores NTP",
        [43] = "Informações do fabricante",
        [44] = "Servidor NetBIOS",
        [50] = "Endereço IP solicitado",
        [51] = "Tempo de concessão (s)",
        [53] = "Tipo de mensagem DHCP",
        [54] = "Identificador do servidor",
        [55] = "Lista de parâmetros solicitados",
        [56] = "Mensagem",
        [57] = "Tamanho máximo da mensagem",
        [58] = "Tempo de renovação (T1, s)",
        [59] = "Tempo de revinculação (T2, s)",
        [60] = "Identificador de classe do fabricante",
        [61] = "Identificador do cliente",
        [66] = "Nome do servidor TFTP",
        [67] = "Nome do arquivo de inicialização",
        [81] = "FQDN do cliente",
        [82] = "Informações do agente de retransmissão",
        [119] = "Lista de busca de domínios",
        [121] = "Rotas estáticas sem classe",
        [252] = "Proxy automático (WPAD)",
        [255] = "Fim",
    };

    private readonly FieldDefinition _messageKind;
    private readonly FieldDefinition _hardwareType;
    private readonly FieldDefinition _hardwareLength;
    private readonly FieldDefinition _hops;
    private readonly FieldDefinition _transactionId;
    private readonly FieldDefinition _seconds;
    private readonly FieldDefinition _broadcast;
    private readonly FieldDefinition _clientIp;
    private readonly FieldDefinition _yourIp;
    private readonly FieldDefinition _serverIp;
    private readonly FieldDefinition _relayIp;
    private readonly FieldDefinition _clientMac;
    private readonly FieldDefinition _serverName;
    private readonly FieldDefinition _bootFile;
    private readonly FieldDefinition _cookie;
    private readonly FieldDefinition _option;
    private readonly FieldDefinition _optionLength;
    private readonly FieldDefinition _dhcpType;
    private readonly FieldDefinition _subnetMask;
    private readonly FieldDefinition _router;
    private readonly FieldDefinition _dnsServer;
    private readonly FieldDefinition _hostname;
    private readonly FieldDefinition _domainName;
    private readonly FieldDefinition _requestedIp;
    private readonly FieldDefinition _leaseTime;
    private readonly FieldDefinition _serverId;
    private readonly FieldDefinition _requestItem;
    private readonly FieldDefinition _vendorClass;
    private readonly FieldDefinition _renewalTime;
    private readonly FieldDefinition _rebindingTime;
    private readonly FieldDefinition _broadcastAddress;
    private readonly FieldDefinition _maxMessageSize;

    public DhcpDissector()
        : base("dhcp", "DHCP", "Dynamic Host Configuration Protocol")
    {
        _messageKind = Field("dhcp.type", "Tipo de mensagem BOOTP", FieldType.UInt8,
            valueNames: new Dictionary<ulong, string> { [1] = "Requisição de inicialização", [2] = "Resposta de inicialização" });
        _hardwareType = Field("dhcp.hw.type", "Tipo de hardware", FieldType.UInt8, valueNames: new Dictionary<ulong, string> { [1] = "Ethernet" });
        _hardwareLength = Field("dhcp.hw.len", "Tamanho do endereço de hardware", FieldType.UInt8);
        _hops = Field("dhcp.hops", "Saltos", FieldType.UInt8);
        _transactionId = Field("dhcp.id", "Identificador da transação", FieldType.UInt32, IntegerDisplay.Hexadecimal);
        _seconds = Field("dhcp.secs", "Segundos decorridos", FieldType.UInt16);
        _broadcast = Field("dhcp.flags.bc", "Resposta por broadcast", FieldType.Boolean, bitmask: 0x8000);
        _clientIp = Field("dhcp.ip.client", "IP do cliente (ciaddr)", FieldType.IPv4Address);
        _yourIp = Field("dhcp.ip.your", "IP oferecido (yiaddr)", FieldType.IPv4Address);
        _serverIp = Field("dhcp.ip.server", "IP do próximo servidor (siaddr)", FieldType.IPv4Address);
        _relayIp = Field("dhcp.ip.relay", "IP do agente de retransmissão (giaddr)", FieldType.IPv4Address);
        _clientMac = Field("dhcp.hw.mac_addr", "MAC do cliente", FieldType.MacAddress);
        _serverName = Field("dhcp.server", "Nome do servidor", FieldType.String);
        _bootFile = Field("dhcp.file", "Arquivo de inicialização", FieldType.String);
        _cookie = Field("dhcp.cookie", "Cookie mágico", FieldType.UInt32, IntegerDisplay.Hexadecimal);
        _option = Field("dhcp.option.type", "Opção", FieldType.UInt8, valueNames: OptionNames);
        _optionLength = Field("dhcp.option.length", "Tamanho da opção", FieldType.UInt8);
        _dhcpType = Field("dhcp.option.dhcp", "Tipo de mensagem DHCP", FieldType.UInt8, valueNames: MessageTypes);
        _subnetMask = Field("dhcp.option.subnet_mask", "Máscara de sub-rede", FieldType.IPv4Address);
        _router = Field("dhcp.option.router", "Roteador", FieldType.IPv4Address);
        _dnsServer = Field("dhcp.option.domain_name_server", "Servidor DNS", FieldType.IPv4Address);
        _hostname = Field("dhcp.option.hostname", "Nome do host", FieldType.String);
        _domainName = Field("dhcp.option.domain_name", "Nome de domínio", FieldType.String);
        _requestedIp = Field("dhcp.option.requested_ip_address", "Endereço IP solicitado", FieldType.IPv4Address);
        _leaseTime = Field("dhcp.option.ip_address_lease_time", "Tempo de concessão (s)", FieldType.UInt32);
        _serverId = Field("dhcp.option.dhcp_server_id", "Identificador do servidor", FieldType.IPv4Address);
        _requestItem = Field("dhcp.option.request_list_item", "Parâmetro solicitado", FieldType.UInt8, valueNames: OptionNames);
        _vendorClass = Field("dhcp.option.vendor_class_id", "Identificador de classe do fabricante", FieldType.String);
        _renewalTime = Field("dhcp.option.renewal_time_value", "Tempo de renovação (s)", FieldType.UInt32);
        _rebindingTime = Field("dhcp.option.rebinding_time_value", "Tempo de revinculação (s)", FieldType.UInt32);
        _broadcastAddress = Field("dhcp.option.broadcast_address", "Endereço de broadcast", FieldType.IPv4Address);
        _maxMessageSize = Field("dhcp.option.dhcp_max_message_size", "Tamanho máximo da mensagem", FieldType.UInt16);
    }

    public override void Register(DispatchTables tables)
    {
        tables.Add(DispatchTables.UdpPort, 67, this);
        tables.Add(DispatchTables.UdpPort, 68, this);
    }

    public override void Dissect(DissectionContext context, int offset, int length)
    {
        length = context.ClampToCaptured(offset, length);
        var limit = offset + length;
        var data = context.Data;
        if (length < FixedLength)
        {
            context.BeginProtocol(this, offset, length);
            context.Require(offset, FixedLength, limit, "Mensagem BOOTP/DHCP");
            context.EndProtocol();
            return;
        }

        var op = data[offset];
        var hardwareLength = data[offset + 2];
        var transactionId = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(offset + 4, 4));
        var hasCookie = length >= FixedLength + 4 && BinaryPrimitives.ReadUInt32BigEndian(data.Slice(offset + FixedLength, 4)) == MagicCookie;
        var messageType = hasCookie ? FindMessageType(data, offset + FixedLength + 4, limit) : -1;
        var typeName = messageType >= 0
            ? MessageTypes.GetValueOrDefault((ulong)messageType, string.Create(CultureInfo.InvariantCulture, $"Tipo {messageType}"))
            : null;

        context.BeginProtocol(this, offset, length, typeName is null ? null : $"DHCP {typeName}");
        context.AddUInt(_messageKind, offset, 1, op);
        context.AddUInt(_hardwareType, offset + 1, 1, data[offset + 1]);
        context.AddUInt(_hardwareLength, offset + 2, 1, hardwareLength);
        context.AddUInt(_hops, offset + 3, 1, data[offset + 3]);
        context.AddUInt(_transactionId, offset + 4, 4, transactionId);
        context.AddUInt(_seconds, offset + 8, 2, BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 8, 2)));
        context.AddFlag(_broadcast, offset + 10, 2, (data[offset + 10] & 0x80) != 0);
        context.AddAddress(_clientIp, offset + 12, 4, Ipv4(data, offset + 12));
        context.AddAddress(_yourIp, offset + 16, 4, Ipv4(data, offset + 16));
        context.AddAddress(_serverIp, offset + 20, 4, Ipv4(data, offset + 20));
        context.AddAddress(_relayIp, offset + 24, 4, Ipv4(data, offset + 24));
        if (data[offset + 1] == 1 && hardwareLength == 6)
        {
            context.AddAddress(_clientMac, offset + 28, 6, EndpointAddress.FromBytes(AddressKind.Mac, data.Slice(offset + 28, 6)));
        }
        else if (context.BuildsTree)
        {
            context.AddText("Endereço de hardware do cliente", offset + 28, 16, FieldFormatter.FormatBytes(data.Slice(offset + 28, Math.Min((int)hardwareLength, 16))));
        }

        AddNulTerminated(context, _serverName, offset + 44, 64);
        AddNulTerminated(context, _bootFile, offset + 108, 128);

        if (!hasCookie)
        {
            context.AddExpert(ExpertSeverity.Note, "Mensagem BOOTP sem o cookie mágico do DHCP; não há opções.", offset + FixedLength, Math.Min(4, length - FixedLength));
            context.EndProtocol();
            if (context.WantsInfo)
            {
                context.SetInfo(string.Create(CultureInfo.InvariantCulture, $"BOOTP - ID da transação 0x{transactionId:x8}"));
            }

            return;
        }

        context.AddUInt(_cookie, offset + FixedLength, 4, MagicCookie);
        DissectOptions(context, offset + FixedLength + 4, limit);
        context.EndProtocol();

        if (context.WantsInfo)
        {
            context.SetInfo(string.Create(CultureInfo.InvariantCulture, $"DHCP {typeName ?? "(sem tipo)"} - ID da transação 0x{transactionId:x8}"));
        }
    }

    private static EndpointAddress Ipv4(ReadOnlySpan<byte> data, int offset) =>
        EndpointAddress.FromBytes(AddressKind.IPv4, data.Slice(offset, 4));

    private static int FindMessageType(ReadOnlySpan<byte> data, int position, int limit)
    {
        while (position < limit)
        {
            var code = data[position];
            if (code == 0)
            {
                position++;
                continue;
            }

            if (code == 255 || position + 1 >= limit)
            {
                return -1;
            }

            var size = data[position + 1];
            if (code == 53 && size == 1 && position + 2 < limit)
            {
                return data[position + 2];
            }

            position += 2 + size;
        }

        return -1;
    }

    private static void AddNulTerminated(DissectionContext context, FieldDefinition field, int offset, int length)
    {
        var bytes = context.Data.Slice(offset, length);
        var end = bytes.IndexOf((byte)0);
        if (end == 0)
        {
            return;
        }

        var text = Encoding.ASCII.GetString(end < 0 ? bytes : bytes[..end]);
        context.AddString(field, offset, length, text);
    }

    private void DissectOptions(DissectionContext context, int position, int limit)
    {
        var data = context.Data;
        context.BeginGroup("Opções", position, limit - position);
        while (position < limit)
        {
            var code = data[position];
            if (code == 0)
            {
                position++;
                continue;
            }

            if (code == 255)
            {
                context.AddUInt(_option, position, 1, code);
                position++;
                break;
            }

            if (position + 1 >= limit || position + 2 + data[position + 1] > limit)
            {
                context.AddExpert(ExpertSeverity.Error, "Opção DHCP ultrapassa o fim da mensagem.", position, limit - position);
                break;
            }

            var size = data[position + 1];
            var value = position + 2;
            context.BeginField(_option, position, size + 2, code);
            context.AddUInt(_optionLength, position + 1, 1, size);
            switch (code)
            {
                case 53 when size == 1:
                    context.AddUInt(_dhcpType, value, 1, data[value]);
                    break;
                case 1 when size == 4:
                    context.AddAddress(_subnetMask, value, 4, Ipv4(data, value));
                    break;
                case 28 when size == 4:
                    context.AddAddress(_broadcastAddress, value, 4, Ipv4(data, value));
                    break;
                case 50 when size == 4:
                    context.AddAddress(_requestedIp, value, 4, Ipv4(data, value));
                    break;
                case 54 when size == 4:
                    context.AddAddress(_serverId, value, 4, Ipv4(data, value));
                    break;
                case 3 or 6 when size % 4 == 0:
                    for (var i = 0; i < size; i += 4)
                    {
                        context.AddAddress(code == 3 ? _router : _dnsServer, value + i, 4, Ipv4(data, value + i));
                    }

                    break;
                case 51 or 58 or 59 when size == 4:
                    var seconds = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(value, 4));
                    context.AddUInt(code switch { 51 => _leaseTime, 58 => _renewalTime, _ => _rebindingTime }, value, 4, seconds,
                        context.BuildsTree ? DescribeSeconds(seconds) : null);
                    break;
                case 57 when size == 2:
                    context.AddUInt(_maxMessageSize, value, 2, BinaryPrimitives.ReadUInt16BigEndian(data.Slice(value, 2)));
                    break;
                case 12 or 15 or 60:
                    var text = Encoding.ASCII.GetString(data.Slice(value, size)).TrimEnd('\0');
                    context.AddString(code switch { 12 => _hostname, 15 => _domainName, _ => _vendorClass }, value, size, text);
                    break;
                case 55:
                    for (var i = 0; i < size; i++)
                    {
                        context.AddUInt(_requestItem, value + i, 1, data[value + i]);
                    }

                    break;
                default:
                    if (size > 0 && context.BuildsTree)
                    {
                        context.AddText("Valor", value, size, FieldFormatter.FormatBytes(data.Slice(value, size)));
                    }

                    break;
            }

            context.EndField();
            position += 2 + size;
        }

        context.EndGroup();
    }

    private static string DescribeSeconds(uint seconds)
    {
        if (seconds == uint.MaxValue)
        {
            return "Infinito";
        }

        var span = TimeSpan.FromSeconds(seconds);
        var parts = new List<string>();
        if (span.Days > 0)
        {
            parts.Add(span.Days == 1 ? "1 dia" : string.Create(CultureInfo.InvariantCulture, $"{span.Days} dias"));
        }

        if (span.Hours > 0)
        {
            parts.Add(span.Hours == 1 ? "1 hora" : string.Create(CultureInfo.InvariantCulture, $"{span.Hours} horas"));
        }

        if (span.Minutes > 0)
        {
            parts.Add(span.Minutes == 1 ? "1 minuto" : string.Create(CultureInfo.InvariantCulture, $"{span.Minutes} minutos"));
        }

        if (span.Seconds > 0 || parts.Count == 0)
        {
            parts.Add(span.Seconds == 1 ? "1 segundo" : string.Create(CultureInfo.InvariantCulture, $"{span.Seconds} segundos"));
        }

        return string.Create(CultureInfo.InvariantCulture, $"{seconds} ({string.Join(", ", parts)})");
    }
}
