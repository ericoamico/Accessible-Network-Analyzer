using System.Buffers.Binary;
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Network;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Decoding.Engine;

namespace NetworkAnalyzer.Decoding.Protocols;

/// <summary>
/// Loopback BSD (DLT_NULL, ordem de bytes da máquina que capturou) e OpenBSD (DLT_LOOP, ordem de rede).
/// É o enlace do adaptador de loopback do Npcap.
/// </summary>
internal sealed class NullDissector : ProtocolDissector
{
    private static readonly Dictionary<ulong, string> Families = new()
    {
        [2] = "IPv4",
        [24] = "IPv6 (NetBSD/OpenBSD)",
        [28] = "IPv6 (FreeBSD)",
        [30] = "IPv6 (macOS)",
        [23] = "IPv6 (Windows)",
        [10] = "IPv6 (Linux)",
    };

    private readonly FieldDefinition _family;

    public NullDissector()
        : base("null", "Loopback", "Loopback (Null/Loop)")
    {
        _family = Field("null.family", "Família de endereços", FieldType.UInt32, valueNames: Families);
    }

    public override void Register(DispatchTables tables)
    {
        tables.Add(DispatchTables.LinkType, (uint)LinkType.Null, this);
        tables.Add(DispatchTables.LinkType, (uint)LinkType.Loop, this);
    }

    public override void Dissect(DissectionContext context, int offset, int length)
    {
        if (!context.Require(offset, 4, offset + length, "Cabeçalho de loopback"))
        {
            context.DissectData(offset, Math.Min(length, context.Data.Length - offset));
            return;
        }

        var bytes = context.Data.Slice(offset, 4);
        uint family;
        if (context.Frame.LinkType == LinkType.Loop)
        {
            family = BinaryPrimitives.ReadUInt32BigEndian(bytes);
        }
        else
        {
            // DLT_NULL usa a ordem da máquina de captura: o valor pequeno indica qual ordem foi usada.
            var little = BinaryPrimitives.ReadUInt32LittleEndian(bytes);
            family = little <= 0xffff ? little : BinaryPrimitives.ReadUInt32BigEndian(bytes);
        }

        context.BeginProtocol(this, offset, 4, Families.TryGetValue(family, out var name) ? name : null);
        context.AddUInt(_family, offset, 4, family);
        context.EndProtocol();

        var payloadOffset = offset + 4;
        var payloadLength = length - 4;
        var etherType = family switch
        {
            2 => 0x0800u,
            10 or 23 or 24 or 28 or 30 => 0x86ddu,
            _ => 0u,
        };
        if (etherType == 0)
        {
            context.DissectData(payloadOffset, payloadLength);
        }
        else
        {
            context.DispatchOrData(DispatchTables.EtherType, etherType, payloadOffset, payloadLength);
        }
    }
}

/// <summary>IP sem cabeçalho de enlace (DLT_RAW, DLT_IPV4, DLT_IPV6): a versão vem do primeiro nibble.</summary>
internal sealed class RawIpDissector : ProtocolDissector
{
    public RawIpDissector()
        : base("raw", "IP bruto", "IP bruto (sem enlace)")
    {
    }

    public override bool IsPayloadOnly => true;

    public override void Register(DispatchTables tables)
    {
        tables.Add(DispatchTables.LinkType, (uint)LinkType.Raw, this);
        tables.Add(DispatchTables.LinkType, (uint)LinkType.Ipv4, this);
        tables.Add(DispatchTables.LinkType, (uint)LinkType.Ipv6, this);
    }

    public override void Dissect(DissectionContext context, int offset, int length)
    {
        if (length <= 0 || !context.Fits(offset, 1))
        {
            return;
        }

        var version = context.Data[offset] >> 4;
        var etherType = version switch
        {
            4 => 0x0800u,
            6 => 0x86ddu,
            _ => 0u,
        };
        if (etherType == 0)
        {
            context.AddExpert(ExpertSeverity.Error, $"Versão de IP desconhecida: {version}.", offset, 1);
            context.DissectData(offset, length);
            return;
        }

        context.DispatchOrData(DispatchTables.EtherType, etherType, offset, length);
    }
}

/// <summary>Linux "cooked capture" v1 (SLL, 16 bytes) e v2 (SLL2, 20 bytes), usados na captura em "any".</summary>
internal sealed class LinuxSllDissector : ProtocolDissector
{
    private static readonly Dictionary<ulong, string> PacketTypes = new()
    {
        [0] = "Unicast para este host",
        [1] = "Broadcast",
        [2] = "Multicast",
        [3] = "Unicast para outro host",
        [4] = "Enviado por este host",
    };

    private readonly FieldDefinition _packetType;
    private readonly FieldDefinition _hardwareType;
    private readonly FieldDefinition _addressLength;
    private readonly FieldDefinition _source;
    private readonly FieldDefinition _protocol;
    private readonly FieldDefinition _interfaceIndex;

    public LinuxSllDissector()
        : base("sll", "SLL", "Linux cooked capture")
    {
        _packetType = Field("sll.pkttype", "Tipo de pacote", FieldType.UInt16, valueNames: PacketTypes);
        _hardwareType = Field("sll.hatype", "Tipo de hardware (ARPHRD)", FieldType.UInt16);
        _addressLength = Field("sll.halen", "Tamanho do endereço", FieldType.UInt8);
        _source = Field("sll.src.eth", "Origem", FieldType.MacAddress);
        _protocol = Field("sll.etype", "Protocolo (EtherType)", FieldType.UInt16, IntegerDisplay.Hexadecimal, Names.EtherTypes);
        _interfaceIndex = Field("sll.ifindex", "Índice da interface", FieldType.UInt32);
    }

    public override void Register(DispatchTables tables)
    {
        tables.Add(DispatchTables.LinkType, (uint)LinkType.LinuxSll, this);
        tables.Add(DispatchTables.LinkType, (uint)LinkType.LinuxSll2, this);
    }

    public override void Dissect(DissectionContext context, int offset, int length)
    {
        var v2 = context.Frame.LinkType == LinkType.LinuxSll2;
        var headerLength = v2 ? 20 : 16;
        if (!context.Require(offset, headerLength, offset + length, "Cabeçalho Linux cooked"))
        {
            context.DissectData(offset, Math.Min(length, context.Data.Length - offset));
            return;
        }

        var data = context.Data;
        context.BeginProtocol(this, offset, headerLength);
        ushort protocol;
        int packetTypeOffset, hardwareOffset, addressLengthOffset, addressOffset;
        if (v2)
        {
            protocol = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2));
            context.AddUInt(_protocol, offset, 2, protocol);
            context.AddUInt(_interfaceIndex, offset + 4, 4, BinaryPrimitives.ReadUInt32BigEndian(data.Slice(offset + 4, 4)));
            hardwareOffset = offset + 8;
            packetTypeOffset = offset + 10;
            addressLengthOffset = offset + 11;
            addressOffset = offset + 12;
            context.AddUInt(_hardwareType, hardwareOffset, 2, BinaryPrimitives.ReadUInt16BigEndian(data.Slice(hardwareOffset, 2)));
            context.AddUInt(_packetType, packetTypeOffset, 1, data[packetTypeOffset]);
        }
        else
        {
            packetTypeOffset = offset;
            hardwareOffset = offset + 2;
            addressLengthOffset = offset + 5;
            addressOffset = offset + 6;
            context.AddUInt(_packetType, packetTypeOffset, 2, BinaryPrimitives.ReadUInt16BigEndian(data.Slice(packetTypeOffset, 2)));
            context.AddUInt(_hardwareType, hardwareOffset, 2, BinaryPrimitives.ReadUInt16BigEndian(data.Slice(hardwareOffset, 2)));
            protocol = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 14, 2));
        }

        var addressLength = v2 ? data[addressLengthOffset] : BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 4, 2));
        context.AddUInt(_addressLength, addressLengthOffset, v2 ? 1 : 2, addressLength);
        if (addressLength == 6)
        {
            var source = EndpointAddress.FromBytes(AddressKind.Mac, data.Slice(addressOffset, 6));
            context.SetLinkAddresses(source, EndpointAddress.None);
            context.AddAddress(_source, addressOffset, 6, source);
        }

        if (!v2)
        {
            context.AddUInt(_protocol, offset + 14, 2, protocol);
        }

        context.EndProtocol();
        context.DispatchOrData(DispatchTables.EtherType, protocol, offset + headerLength, length - headerLength);
    }
}
