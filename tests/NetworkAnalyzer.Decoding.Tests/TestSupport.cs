using System.Buffers.Binary;
using System.Globalization;
using Microsoft.Extensions.Logging;
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Network;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Decoding.Engine;

namespace NetworkAnalyzer.Decoding.Tests;

/// <summary>Registra as exceções que o motor capturou: dissectors corretos nunca deveriam lançá-las.</summary>
internal sealed class RecordingLogger : ILogger<PacketDissector>
{
    private readonly List<string> _entries = [];

    public IReadOnlyList<string> Entries
    {
        get
        {
            lock (_entries)
            {
                return _entries.ToList();
            }
        }
    }

    public IDisposable? BeginScope<TState>(TState state)
        where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
    {
        if (logLevel >= LogLevel.Warning)
        {
            lock (_entries)
            {
                _entries.Add($"{formatter(state, exception)} {exception}");
            }
        }
    }
}

internal sealed record ExtractedField(FieldDefinition Field, FieldValue Value, int Offset, int Length)
{
    public string Abbreviation => Field.Abbreviation;
}

internal sealed class CollectingSink : IFieldSink
{
    public List<ExtractedField> Fields { get; } = [];

    public void Add(FieldDefinition field, in FieldValue value, int offset, int length) =>
        Fields.Add(new ExtractedField(field, value.Detach(), offset, length));
}

/// <summary>Resultado completo de um pacote em todos os modos do motor.</summary>
internal sealed class Decoded
{
    public required FrameView Frame { get; init; }

    public required PacketSummary Summary { get; init; }

    public required PacketDescription Description { get; init; }

    public required IReadOnlyList<ExtractedField> Fields { get; init; }

    public required ProtocolTree Tree { get; init; }

    public string Info => Description.Info;

    public string Protocol => Description.Protocol;

    public string Path => Decoder.Registry.FormatPath(Summary.Protocols);

    public bool Has(string abbreviation) => Fields.Any(f => f.Abbreviation == abbreviation);

    public IEnumerable<ExtractedField> All(string abbreviation) => Fields.Where(f => f.Abbreviation == abbreviation);

    public ExtractedField Single(string abbreviation)
    {
        var matches = All(abbreviation).ToList();
        Assert.True(matches.Count == 1, $"Esperada uma ocorrência de {abbreviation}, encontradas {matches.Count}. Caminho: {Path}");
        return matches[0];
    }

    public ulong UInt(string abbreviation) => Single(abbreviation).Value.UnsignedValue;

    public bool Bool(string abbreviation) => Single(abbreviation).Value.BooleanValue;

    public string Text(string abbreviation) => Single(abbreviation).Value.StringValue;

    public string Address(string abbreviation) => Single(abbreviation).Value.AddressValue.ToString();

    public IEnumerable<ProtocolTreeNode> Nodes()
    {
        var stack = new Stack<ProtocolTreeNode>(Tree.Roots.Reverse());
        while (stack.Count > 0)
        {
            var node = stack.Pop();
            yield return node;
            for (var i = node.Children.Count - 1; i >= 0; i--)
            {
                stack.Push(node.Children[i]);
            }
        }
    }

    public IEnumerable<ProtocolTreeNode> Experts(ExpertSeverity minimum = ExpertSeverity.Note) =>
        Nodes().Where(n => n.Kind == ProtocolTreeNodeKind.ExpertInfo && n.Severity >= minimum);
}

internal static class Decoder
{
    public static DissectorRegistry Registry { get; } = DissectorRegistry.CreateDefault();

    public static RecordingLogger Logger { get; } = new();

    public static PacketDissector Dissector { get; } = new(Registry, Logger);

    public static FrameView Frame(byte[] data, LinkType link = LinkType.Ethernet, int? originalLength = null, long number = 1) =>
        new(number, PacketTimestamp.FromDateTimeOffset(new DateTimeOffset(2026, 12, 1, 10, 30, 0, TimeSpan.Zero)), link, 0, originalLength ?? data.Length, data);

    public static Decoded Decode(byte[] data, LinkType link = LinkType.Ethernet, int? originalLength = null) =>
        Decode(Frame(data, link, originalLength));

    /// <summary>Decodifica em todos os modos e verifica as invariantes do motor.</summary>
    public static Decoded Decode(FrameView frame)
    {
        var before = Logger.Entries.Count;
        var summary = Dissector.Summarize(frame);
        var description = Dissector.Describe(frame);
        var info = Dissector.DescribeInfo(frame);
        var sink = new CollectingSink();
        Dissector.ExtractFields(frame, FieldInterest.All, sink);
        var tree = Dissector.Dissect(frame);
        var decoded = new Decoded { Frame = frame, Summary = summary, Description = description, Fields = sink.Fields, Tree = tree };

        Assert.Equal(summary, description.Summary);
        Assert.Equal(info, description.Info);
        Assert.False(string.IsNullOrWhiteSpace(description.Protocol));
        var exceptions = Logger.Entries.Skip(before).ToList();
        Assert.True(exceptions.Count == 0, "Dissector lançou exceção: " + string.Join(Environment.NewLine, exceptions));
        CheckInvariants(decoded);
        return decoded;
    }

    private static void CheckInvariants(Decoded decoded)
    {
        var captured = decoded.Frame.CapturedLength;
        foreach (var node in decoded.Nodes())
        {
            Assert.True(node.Offset + node.Length <= captured,
                $"Nó \"{node.AccessibleName}\" cobre {node.Offset}+{node.Length}, além dos {captured} bytes capturados.");
        }

        foreach (var field in decoded.Fields)
        {
            Assert.True(field.Offset + field.Length <= captured, $"Campo {field.Abbreviation} fora do frame.");
            Assert.True(Matches(field.Field.Type, field.Value.Kind),
                $"Campo {field.Abbreviation} do tipo {field.Field.Type} emitido com valor {field.Value.Kind}.");
            Assert.True(Decoder.Registry.TryGetField(field.Abbreviation, out var registered) && ReferenceEquals(registered, field.Field),
                $"Campo {field.Abbreviation} não registrado.");
        }
    }

    private static bool Matches(FieldType type, FieldValueKind kind) => type switch
    {
        FieldType.Protocol or FieldType.None => kind == FieldValueKind.None,
        FieldType.Boolean => kind == FieldValueKind.Boolean,
        FieldType.UInt8 or FieldType.UInt16 or FieldType.UInt24 or FieldType.UInt32 or FieldType.UInt48 or FieldType.UInt64 or FieldType.FrameNumber
            => kind == FieldValueKind.Unsigned,
        FieldType.Int8 or FieldType.Int16 or FieldType.Int32 or FieldType.Int64 => kind == FieldValueKind.Signed,
        FieldType.IPv4Address or FieldType.IPv6Address or FieldType.MacAddress => kind == FieldValueKind.Address,
        FieldType.Bytes => kind == FieldValueKind.Bytes,
        FieldType.String => kind == FieldValueKind.String,
        FieldType.AbsoluteTime => kind == FieldValueKind.Timestamp,
        FieldType.RelativeTime => kind == FieldValueKind.Duration,
        _ => false,
    };
}

/// <summary>Montagem manual de pacotes, byte a byte, para casos que o oráculo não cobre.</summary>
internal static class Build
{
    public static readonly byte[] MacA = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    public static readonly byte[] MacB = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
    public static readonly byte[] Ip4A = [192, 168, 0, 10];
    public static readonly byte[] Ip4B = [8, 8, 8, 8];
    public static readonly byte[] Ip6A = Convert.FromHexString("fe800000000000000211 22fffe334455".Replace(" ", string.Empty, StringComparison.Ordinal));
    public static readonly byte[] Ip6B = Convert.FromHexString("20014860486000000000000000008888");

    public static byte[] Hex(string text) =>
        Convert.FromHexString(new string(text.Where(Uri.IsHexDigit).ToArray()));

    public static byte[] Concat(params byte[][] parts) => parts.SelectMany(p => p).ToArray();

    public static byte[] U16(int value) => [(byte)(value >> 8), (byte)value];

    public static byte[] U32(uint value)
    {
        var bytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        return bytes;
    }

    public static byte[] Ascii(string text) => System.Text.Encoding.ASCII.GetBytes(text);

    public static byte[] Ethernet(int etherType, byte[] payload, byte[]? destination = null, byte[]? source = null) =>
        Concat(destination ?? MacB, source ?? MacA, U16(etherType), payload);

    public static byte[] IPv4(int protocol, byte[] payload, byte[]? source = null, byte[]? destination = null,
        byte ttl = 64, ushort flagsAndOffset = 0x4000, byte[]? options = null, int? totalLength = null)
    {
        options ??= [];
        var headerLength = 20 + options.Length;
        var header = new byte[20];
        header[0] = (byte)(0x40 | (headerLength / 4));
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(2), (ushort)(totalLength ?? headerLength + payload.Length));
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(4), 0x1234);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(6), flagsAndOffset);
        header[8] = ttl;
        header[9] = (byte)protocol;
        (source ?? Ip4A).CopyTo(header, 12);
        (destination ?? Ip4B).CopyTo(header, 16);
        return Concat(header, options, payload);
    }

    public static byte[] IPv6(int nextHeader, byte[] payload, byte[]? source = null, byte[]? destination = null)
    {
        var header = new byte[40];
        header[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(4), (ushort)payload.Length);
        header[6] = (byte)nextHeader;
        header[7] = 64;
        (source ?? Ip6A).CopyTo(header, 8);
        (destination ?? Ip6B).CopyTo(header, 24);
        return Concat(header, payload);
    }

    public static byte[] Udp(int sourcePort, int destinationPort, byte[] payload) =>
        Concat(U16(sourcePort), U16(destinationPort), U16(8 + payload.Length), U16(0xabcd), payload);

    public static byte[] Tcp(int sourcePort, int destinationPort, uint sequence, uint acknowledgment, int flags,
        byte[]? options = null, byte[]? payload = null, int window = 64240)
    {
        options ??= [];
        payload ??= [];
        Assert.True(options.Length % 4 == 0, "Opções TCP precisam ser múltiplas de 4 bytes.");
        var headerLength = 20 + options.Length;
        return Concat(U16(sourcePort), U16(destinationPort), U32(sequence), U32(acknowledgment),
            U16(((headerLength / 4) << 12) | flags), U16(window), U16(0x1111), U16(0), options, payload);
    }

    public static byte[] EthIPv4Udp(int sourcePort, int destinationPort, byte[] payload) =>
        Ethernet(0x0800, IPv4(17, Udp(sourcePort, destinationPort, payload)));

    public static byte[] EthIPv4Tcp(int sourcePort, int destinationPort, byte[] payload, int flags = 0x018, uint sequence = 1000, uint acknowledgment = 2000) =>
        Ethernet(0x0800, IPv4(6, Tcp(sourcePort, destinationPort, sequence, acknowledgment, flags, payload: payload)));

    public static string Invariant(FormattableString text) => text.ToString(CultureInfo.InvariantCulture);

    public static EndpointAddress Address(AddressKind kind, byte[] bytes) => EndpointAddress.FromBytes(kind, bytes);
}
