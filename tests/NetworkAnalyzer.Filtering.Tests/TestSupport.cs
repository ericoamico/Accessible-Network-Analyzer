using System.Buffers.Binary;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using NetworkAnalyzer.Core.Filtering;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Decoding.Engine;
using NetworkAnalyzer.Filtering.Evaluation;

namespace NetworkAnalyzer.Filtering.Tests;

internal static class Filters
{
    public static DissectorRegistry Registry { get; } = DissectorRegistry.CreateDefault();

    public static PacketDissector Dissector { get; } = new(Registry, NullLogger<PacketDissector>.Instance);

    public static DisplayFilterCompiler Compiler { get; } = new(Registry);

    public static IDisplayFilter Compile(string expression)
    {
        var result = Compiler.Compile(expression);
        Assert.True(result.Success, $"“{expression}” deveria compilar: {string.Join(" | ", result.Diagnostics.Select(d => d.Describe()))}");
        return result.Filter!;
    }

    public static FilterDiagnostic Error(string expression)
    {
        var result = Compiler.Compile(expression);
        Assert.False(result.Success, $"“{expression}” não deveria compilar.");
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(FilterDiagnosticSeverity.Error, diagnostic.Severity);
        return diagnostic;
    }

    public static bool Matches(string expression, byte[] packet, LinkType link = LinkType.Ethernet, long number = 1) =>
        new PacketFilter(Dissector, Compile(expression)).Matches(Frame(packet, link, number));

    public static FrameView Frame(byte[] data, LinkType link = LinkType.Ethernet, long number = 1, long timestampNs = 1_700_000_000_000_000_000) =>
        new(number, new PacketTimestamp(timestampNs), link, 0, data.Length, data);
}

/// <summary>Montagem de pacotes byte a byte.</summary>
internal static class Packets
{
    public static readonly byte[] MacA = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    public static readonly byte[] MacB = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
    public static readonly byte[] Ip4A = [192, 168, 0, 10];
    public static readonly byte[] Ip4B = [8, 8, 8, 8];
    public static readonly byte[] Ip6A = Convert.FromHexString("fe800000000000000211" + "22fffe334455");
    public static readonly byte[] Ip6B = Convert.FromHexString("20014860486000000000000000008888");

    public static byte[] Concat(params byte[][] parts) => parts.SelectMany(p => p).ToArray();

    public static byte[] U16(int value) => [(byte)(value >> 8), (byte)value];

    public static byte[] Ethernet(int etherType, byte[] payload) => Concat(MacB, MacA, U16(etherType), payload);

    public static byte[] IPv4(int protocol, byte[] payload, byte[]? source = null, byte[]? destination = null, byte ttl = 64)
    {
        var header = new byte[20];
        header[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(2), (ushort)(20 + payload.Length));
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(6), 0x4000);
        header[8] = ttl;
        header[9] = (byte)protocol;
        (source ?? Ip4A).CopyTo(header, 12);
        (destination ?? Ip4B).CopyTo(header, 16);
        return Concat(header, payload);
    }

    public static byte[] IPv6(int nextHeader, byte[] payload)
    {
        var header = new byte[40];
        header[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(4), (ushort)payload.Length);
        header[6] = (byte)nextHeader;
        header[7] = 64;
        Ip6A.CopyTo(header, 8);
        Ip6B.CopyTo(header, 24);
        return Concat(header, payload);
    }

    public static byte[] Udp(int sourcePort, int destinationPort, byte[] payload) =>
        Concat(U16(sourcePort), U16(destinationPort), U16(8 + payload.Length), U16(0), payload);

    public static byte[] Tcp(int sourcePort, int destinationPort, int flags, byte[]? payload = null) =>
        Concat(U16(sourcePort), U16(destinationPort), [0, 0, 0x03, 0xe8], [0, 0, 0x07, 0xd0], U16((5 << 12) | flags), U16(64240), U16(0), U16(0), payload ?? []);

    public static byte[] DnsQuery(string name, ushort id = 0x1234)
    {
        var labels = name.Split('.').SelectMany(l => new[] { (byte)l.Length }.Concat(Encoding.ASCII.GetBytes(l))).ToArray();
        return Concat(U16(id), U16(0x0100), U16(1), U16(0), U16(0), U16(0), labels, [0], U16(1), U16(1));
    }

    /// <summary>UDP 192.168.0.10:53000 → 8.8.8.8:53, consulta DNS por exemplo.com.</summary>
    public static byte[] Dns(string name = "exemplo.com", byte ttl = 64) =>
        Ethernet(0x0800, IPv4(17, Udp(53000, 53, DnsQuery(name)), ttl: ttl));

    /// <summary>TCP 192.168.0.10:50000 → 8.8.8.8:80 com SYN.</summary>
    public static byte[] TcpSyn(int destinationPort = 80) => Ethernet(0x0800, IPv4(6, Tcp(50000, destinationPort, 0x002)));

    public static byte[] Http(string request = "GET /index.html HTTP/1.1\r\nHost: exemplo.com\r\n\r\n") =>
        Ethernet(0x0800, IPv4(6, Tcp(50000, 80, 0x018, Encoding.ASCII.GetBytes(request))));

    public static byte[] Arp() => Ethernet(0x0806, Concat(
        U16(1), U16(0x0800), [6, 4], U16(1), MacA, Ip4A, new byte[6], Ip4B));

    public static byte[] Udp6() => Ethernet(0x86DD, IPv6(17, Udp(5000, 6000, [1, 2, 3, 4])));
}
