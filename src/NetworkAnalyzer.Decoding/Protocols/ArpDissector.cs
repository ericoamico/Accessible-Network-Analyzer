using System.Buffers.Binary;
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Network;
using NetworkAnalyzer.Decoding.Engine;

namespace NetworkAnalyzer.Decoding.Protocols;

/// <summary>Address Resolution Protocol (RFC 826), com detalhe completo para Ethernet/IPv4.</summary>
internal sealed class ArpDissector : ProtocolDissector
{
    private static readonly Dictionary<ulong, string> Opcodes = new()
    {
        [1] = "Requisição",
        [2] = "Resposta",
        [3] = "Requisição RARP",
        [4] = "Resposta RARP",
    };

    private static readonly Dictionary<ulong, string> HardwareTypes = new()
    {
        [1] = "Ethernet",
        [6] = "IEEE 802",
    };

    private readonly FieldDefinition _hardwareType;
    private readonly FieldDefinition _protocolType;
    private readonly FieldDefinition _hardwareSize;
    private readonly FieldDefinition _protocolSize;
    private readonly FieldDefinition _opcode;
    private readonly FieldDefinition _senderMac;
    private readonly FieldDefinition _senderIp;
    private readonly FieldDefinition _targetMac;
    private readonly FieldDefinition _targetIp;

    public ArpDissector()
        : base("arp", "ARP", "Address Resolution Protocol")
    {
        _hardwareType = Field("arp.hw.type", "Tipo de hardware", FieldType.UInt16, valueNames: HardwareTypes);
        _protocolType = Field("arp.proto.type", "Tipo de protocolo", FieldType.UInt16, IntegerDisplay.Hexadecimal, Names.EtherTypes);
        _hardwareSize = Field("arp.hw.size", "Tamanho do endereço de hardware", FieldType.UInt8);
        _protocolSize = Field("arp.proto.size", "Tamanho do endereço de protocolo", FieldType.UInt8);
        _opcode = Field("arp.opcode", "Operação", FieldType.UInt16, valueNames: Opcodes);
        _senderMac = Field("arp.src.hw_mac", "MAC do remetente", FieldType.MacAddress);
        _senderIp = Field("arp.src.proto_ipv4", "IP do remetente", FieldType.IPv4Address);
        _targetMac = Field("arp.dst.hw_mac", "MAC do alvo", FieldType.MacAddress);
        _targetIp = Field("arp.dst.proto_ipv4", "IP do alvo", FieldType.IPv4Address);
    }

    public override void Register(DispatchTables tables)
    {
        tables.Add(DispatchTables.EtherType, 0x0806, this);
        tables.Add(DispatchTables.EtherType, 0x8035, this);
    }

    public override void Dissect(DissectionContext context, int offset, int length)
    {
        var limit = offset + length;
        if (!context.Require(offset, 8, limit, "Cabeçalho ARP"))
        {
            context.DissectData(offset, Math.Min(length, context.Data.Length - offset));
            return;
        }

        var data = context.Data;
        var hardwareSize = data[offset + 4];
        var protocolSize = data[offset + 5];
        var opcode = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 6, 2));
        var total = 8 + (2 * hardwareSize) + (2 * protocolSize);
        var ethernetIpv4 = hardwareSize == 6 && protocolSize == 4;

        context.BeginProtocol(this, offset, Math.Min(total, length), Opcodes.TryGetValue(opcode, out var op) ? op : null);
        context.AddUInt(_hardwareType, offset, 2, BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2)));
        context.AddUInt(_protocolType, offset + 2, 2, BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 2, 2)));
        context.AddUInt(_hardwareSize, offset + 4, 1, hardwareSize);
        context.AddUInt(_protocolSize, offset + 5, 1, protocolSize);
        context.AddUInt(_opcode, offset + 6, 2, opcode);

        if (!context.Require(offset, total, limit, "Mensagem ARP"))
        {
            context.EndProtocol();
            return;
        }

        if (!ethernetIpv4)
        {
            context.AddText("Endereços em formato não suportado", offset + 8, total - 8, $"hardware {hardwareSize} bytes, protocolo {protocolSize} bytes");
            context.EndProtocol();
            return;
        }

        var senderMac = EndpointAddress.FromBytes(AddressKind.Mac, data.Slice(offset + 8, 6));
        var senderIp = EndpointAddress.FromBytes(AddressKind.IPv4, data.Slice(offset + 14, 4));
        var targetMac = EndpointAddress.FromBytes(AddressKind.Mac, data.Slice(offset + 18, 6));
        var targetIp = EndpointAddress.FromBytes(AddressKind.IPv4, data.Slice(offset + 24, 4));
        context.AddAddress(_senderMac, offset + 8, 6, senderMac);
        context.AddAddress(_senderIp, offset + 14, 4, senderIp);
        context.AddAddress(_targetMac, offset + 18, 6, targetMac);
        context.AddAddress(_targetIp, offset + 24, 4, targetIp);
        context.EndProtocol();

        if (context.WantsInfo)
        {
            context.SetInfo(opcode switch
            {
                1 when senderIp == targetIp => $"ARP gratuito para {senderIp}",
                1 => $"Quem tem {targetIp}? Responder para {senderIp}",
                2 => $"{senderIp} está em {senderMac}",
                _ => $"ARP {op ?? opcode.ToString(System.Globalization.CultureInfo.InvariantCulture)}",
            });
        }
    }
}
