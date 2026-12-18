using System.Buffers.Binary;
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Network;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Decoding.Engine;

namespace NetworkAnalyzer.Decoding.Protocols;

/// <summary>Ethernet II e IEEE 802.3 (campo de tamanho em vez de EtherType).</summary>
internal sealed class EthernetDissector : ProtocolDissector
{
    private const int HeaderLength = 14;

    private readonly FieldDefinition _destination;
    private readonly FieldDefinition _source;
    private readonly FieldDefinition _address;
    private readonly FieldDefinition _type;
    private readonly FieldDefinition _length;
    private readonly FieldDefinition _destinationGroup;
    private readonly FieldDefinition _sourceLocal;

    public EthernetDissector()
        : base("eth", "Ethernet", "Ethernet II")
    {
        _destination = Field("eth.dst", "Destino", FieldType.MacAddress);
        _source = Field("eth.src", "Origem", FieldType.MacAddress);
        _address = Field("eth.addr", "Endereço (origem ou destino)", FieldType.MacAddress);
        _type = Field("eth.type", "Tipo (EtherType)", FieldType.UInt16, IntegerDisplay.Hexadecimal, Names.EtherTypes);
        _length = Field("eth.len", "Tamanho (IEEE 802.3)", FieldType.UInt16);
        _destinationGroup = Field("eth.dst.ig", "Endereço de grupo (multicast ou broadcast)", FieldType.Boolean);
        _sourceLocal = Field("eth.src.lg", "Endereço administrado localmente", FieldType.Boolean);
    }

    public override void Register(DispatchTables tables) => tables.Add(DispatchTables.LinkType, (uint)LinkType.Ethernet, this);

    public override void Dissect(DissectionContext context, int offset, int length)
    {
        if (!context.Require(offset, HeaderLength, offset + length, "Cabeçalho Ethernet"))
        {
            context.DissectData(offset, Math.Min(length, context.Data.Length - offset));
            return;
        }

        var data = context.Data;
        var destination = EndpointAddress.FromBytes(AddressKind.Mac, data.Slice(offset, 6));
        var source = EndpointAddress.FromBytes(AddressKind.Mac, data.Slice(offset + 6, 6));
        var type = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 12, 2));
        context.SetLinkAddresses(source, destination);

        var headline = context.BuildsTree ? $"Origem: {source}, Destino: {destination}" : null;
        context.BeginProtocol(this, offset, HeaderLength, headline);
        context.AddAddress(_destination, offset, 6, destination);
        context.AddBoolean(_destinationGroup, offset, 1, (data[offset] & 0x01) != 0);
        context.AddAddress(_source, offset + 6, 6, source);
        context.AddHidden(_address, FieldValue.FromAddress(source), offset + 6, 6);
        context.AddHidden(_address, FieldValue.FromAddress(destination), offset, 6);
        context.AddBoolean(_sourceLocal, offset + 6, 1, (data[offset + 6] & 0x02) != 0);

        var payloadOffset = offset + HeaderLength;
        var payloadLength = length - HeaderLength;
        if (type <= 1500)
        {
            // IEEE 802.3: o campo é o tamanho do payload LLC, que não é decodificado nesta versão.
            context.AddUInt(_length, offset + 12, 2, type);
            if (type < payloadLength)
            {
                context.AddText("Preenchimento (padding)", payloadOffset + type, payloadLength - type);
            }

            context.EndProtocol();
            context.DissectData(payloadOffset, Math.Min(type, payloadLength));
            return;
        }

        context.AddUInt(_type, offset + 12, 2, type);
        context.EndProtocol();
        context.DispatchOrData(DispatchTables.EtherType, type, payloadOffset, payloadLength);
    }
}

/// <summary>Marcação de VLAN IEEE 802.1Q (e 802.1ad).</summary>
internal sealed class VlanDissector : ProtocolDissector
{
    private readonly FieldDefinition _priority;
    private readonly FieldDefinition _dei;
    private readonly FieldDefinition _id;
    private readonly FieldDefinition _type;

    public VlanDissector()
        : base("vlan", "VLAN", "802.1Q Virtual LAN")
    {
        _priority = Field("vlan.priority", "Prioridade", FieldType.UInt16, bitmask: 0xe000);
        _dei = Field("vlan.dei", "Elegível para descarte (DEI)", FieldType.Boolean, bitmask: 0x1000);
        _id = Field("vlan.id", "Identificador da VLAN", FieldType.UInt16, bitmask: 0x0fff);
        _type = Field("vlan.etype", "Tipo (EtherType)", FieldType.UInt16, IntegerDisplay.Hexadecimal, Names.EtherTypes);
    }

    public override void Register(DispatchTables tables)
    {
        tables.Add(DispatchTables.EtherType, 0x8100, this);
        tables.Add(DispatchTables.EtherType, 0x88a8, this);
    }

    public override void Dissect(DissectionContext context, int offset, int length)
    {
        if (!context.Require(offset, 4, offset + length, "Marcação VLAN"))
        {
            context.DissectData(offset, Math.Min(length, context.Data.Length - offset));
            return;
        }

        var tci = BinaryPrimitives.ReadUInt16BigEndian(context.Data.Slice(offset, 2));
        var type = BinaryPrimitives.ReadUInt16BigEndian(context.Data.Slice(offset + 2, 2));
        var id = tci & 0x0fff;
        context.BeginProtocol(this, offset, 4, context.BuildsTree ? $"VLAN {id}, prioridade {tci >> 13}" : null);
        context.AddUInt(_priority, offset, 2, (ulong)(tci >> 13));
        context.AddFlag(_dei, offset, 2, (tci & 0x1000) != 0);
        context.AddUInt(_id, offset, 2, (ulong)id);
        context.AddUInt(_type, offset + 2, 2, type);
        context.EndProtocol();
        context.DispatchOrData(DispatchTables.EtherType, type, offset + 4, length - 4);
    }
}
