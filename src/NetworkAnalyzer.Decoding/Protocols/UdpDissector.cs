using System.Buffers.Binary;
using System.Globalization;
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Network;
using NetworkAnalyzer.Decoding.Engine;

namespace NetworkAnalyzer.Decoding.Protocols;

/// <summary>User Datagram Protocol (RFC 768). A soma de verificação é exibida, não validada.</summary>
internal sealed class UdpDissector : ProtocolDissector
{
    private const int HeaderLength = 8;

    private readonly FieldDefinition _sourcePort;
    private readonly FieldDefinition _destinationPort;
    private readonly FieldDefinition _port;
    private readonly FieldDefinition _length;
    private readonly FieldDefinition _checksum;
    private readonly FieldDefinition _payloadLength;

    public UdpDissector()
        : base("udp", "UDP", "User Datagram Protocol")
    {
        _sourcePort = Field("udp.srcport", "Porta de origem", FieldType.UInt16, valueNames: Names.Ports);
        _destinationPort = Field("udp.dstport", "Porta de destino", FieldType.UInt16, valueNames: Names.Ports);
        _port = Field("udp.port", "Porta (origem ou destino)", FieldType.UInt16, valueNames: Names.Ports);
        _length = Field("udp.length", "Tamanho", FieldType.UInt16);
        _checksum = Field("udp.checksum", "Soma de verificação (não verificada)", FieldType.UInt16, IntegerDisplay.Hexadecimal);
        _payloadLength = Field("udp.payload_len", "Tamanho do conteúdo (bytes)", FieldType.UInt32);
    }

    public override void Register(DispatchTables tables) => tables.Add(DispatchTables.IpProtocol, 17, this);

    public override void Dissect(DissectionContext context, int offset, int length)
    {
        if (!context.Require(offset, HeaderLength, offset + length, "Cabeçalho UDP"))
        {
            context.DissectData(offset, length);
            return;
        }

        var data = context.Data;
        var sourcePort = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2));
        var destinationPort = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 2, 2));
        var udpLength = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 4, 2));
        context.SetTransport(TransportProtocol.Udp, sourcePort, destinationPort);

        context.BeginProtocol(this, offset, HeaderLength,
            context.BuildsTree ? string.Create(CultureInfo.InvariantCulture, $"Porta de origem: {sourcePort}, Porta de destino: {destinationPort}") : null);
        context.AddUInt(_sourcePort, offset, 2, sourcePort);
        context.AddUInt(_destinationPort, offset + 2, 2, destinationPort);
        context.AddHidden(_port, FieldValue.FromUnsigned(sourcePort), offset, 2);
        context.AddHidden(_port, FieldValue.FromUnsigned(destinationPort), offset + 2, 2);
        context.AddUInt(_length, offset + 4, 2, udpLength);

        var datagramLength = length;
        if (udpLength < HeaderLength)
        {
            context.AddExpert(ExpertSeverity.Error, $"Tamanho UDP inválido: {udpLength} (mínimo 8).", offset + 4, 2);
        }
        else if (udpLength > length)
        {
            if (!context.Frame.IsTruncated)
            {
                context.AddExpert(ExpertSeverity.Warning, $"Tamanho UDP declarado ({udpLength}) maior que os bytes disponíveis ({length}).", offset + 4, 2);
            }
        }
        else
        {
            datagramLength = udpLength;
        }

        context.AddUInt(_checksum, offset + 6, 2, BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 6, 2)));
        var payloadLength = datagramLength - HeaderLength;
        context.AddGenerated(_payloadLength, FieldValue.FromUnsigned((ulong)payloadLength));
        context.EndProtocol();

        if (context.WantsInfo)
        {
            context.SetInfo(string.Create(CultureInfo.InvariantCulture, $"{sourcePort} → {destinationPort} Tamanho={payloadLength}"));
        }

        if (payloadLength <= 0)
        {
            return;
        }

        Span<uint> ports = stackalloc uint[2];
        if (!context.TryDispatchAny(DispatchTables.UdpPort, PortOrder.Fill(ports, sourcePort, destinationPort), offset + HeaderLength, payloadLength))
        {
            context.DissectData(offset + HeaderLength, payloadLength);
        }
    }
}

/// <summary>Ordem de tentativa das portas: a menor primeiro, como no Wireshark (costuma ser a do serviço).</summary>
internal static class PortOrder
{
    public static ReadOnlySpan<uint> Fill(Span<uint> buffer, ushort sourcePort, ushort destinationPort)
    {
        buffer[0] = Math.Min(sourcePort, destinationPort);
        buffer[1] = Math.Max(sourcePort, destinationPort);
        return sourcePort == destinationPort ? buffer[..1] : buffer[..2];
    }
}
