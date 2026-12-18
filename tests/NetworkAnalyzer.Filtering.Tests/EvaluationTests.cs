using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Filtering.Evaluation;

namespace NetworkAnalyzer.Filtering.Tests;

public class EvaluationTests
{
    [Theory]
    [InlineData("dns", true)]
    [InlineData("udp && dns", true)]
    [InlineData("tcp", false)]
    [InlineData("!tcp", true)]
    [InlineData("not tcp and not arp", true)]
    [InlineData("dns.qry.name == \"exemplo.com\"", true)]
    [InlineData("dns.qry.name == \"Exemplo.com\"", false)]
    [InlineData("dns.qry.name contains \"emplo\"", true)]
    [InlineData("dns.id == 0x1234", true)]
    [InlineData("dns.flags.response == 0", true)]
    [InlineData("dns.flags.response == true", false)]
    [InlineData("ip.ttl > 63 && ip.ttl < 65", true)]
    [InlineData("ip.ttl ge 65", false)]
    [InlineData("ip.proto == udp", true)]
    [InlineData("ip.proto == UDP", true)]
    [InlineData("ip.proto == 17", true)]
    [InlineData("udp.port == 53", true)]
    [InlineData("udp.port == 53000", true)]
    [InlineData("udp.srcport == 53", false)]
    [InlineData("udp.port in {80 443 52000..54000}", true)]
    [InlineData("udp.port in {1 2 3}", false)]
    [InlineData("ip.src == 192.168.0.10", true)]
    [InlineData("ip.addr == 8.8.8.8", true)]
    [InlineData("ip.addr == 192.168.0.0/16", true)]
    [InlineData("ip.dst == 192.168.0.0/16", false)]
    [InlineData("ip.addr in {10.0.0.0/8 8.8.0.0/16}", true)]
    [InlineData("ip.src > 192.168.0.9", true)]
    [InlineData("eth.src == 00:11:22:33:44:55", true)]
    [InlineData("eth.addr == 66-77-88-99-AA-BB", true)]
    [InlineData("eth.type == 0x0800", true)]
    [InlineData("frame.number == 7", true)]
    [InlineData("frame.len > 50", true)]
    [InlineData("frame.protocols contains \"dns\"", true)]
    [InlineData("frame contains \"exemplo\"", true)]
    [InlineData("udp contains 07:65:78", true)]
    [InlineData("ip.src == ip.dst", false)]
    [InlineData("ip.src != ip.dst", true)]
    [InlineData("udp.srcport > udp.dstport", true)]
    [InlineData("dns xor udp", false)]
    public void DnsQuery(string expression, bool expected) =>
        Assert.Equal(expected, Filters.Matches(expression, Packets.Dns(), number: 7));

    [Theory]
    [InlineData("ip.addr != 8.8.8.8", false)]
    [InlineData("!(ip.addr == 8.8.8.8)", false)]
    [InlineData("ip.addr ~= 8.8.8.8", true)]
    [InlineData("ip.addr != 1.1.1.1", true)]
    [InlineData("udp.port != 53", false)]
    [InlineData("udp.port ~= 53", true)]
    public void NotEqual_FollowsWireshark4Semantics(string expression, bool expected) =>
        Assert.Equal(expected, Filters.Matches(expression, Packets.Dns()));

    [Theory]
    [InlineData("ip.addr != 8.8.8.8", true)]
    [InlineData("ip.addr == 8.8.8.8", false)]
    [InlineData("tcp.port > 0", false)]
    [InlineData("arp", true)]
    public void AbsentFields_MatchOnlyNegations(string expression, bool expected) =>
        Assert.Equal(expected, Filters.Matches(expression, Packets.Arp()));

    [Theory]
    [InlineData("tcp.flags.syn == 1", true)]
    [InlineData("tcp.flags.ack == 1", false)]
    [InlineData("tcp.flags.syn == 1 && tcp.flags.ack == 0", true)]
    [InlineData("tcp.flags.ack", true)]
    [InlineData("tcp.dstport == 80 and tcp.srcport >= 49152", true)]
    [InlineData("tcp.port == 80 || udp.port == 80", true)]
    public void TcpSyn(string expression, bool expected) =>
        Assert.Equal(expected, Filters.Matches(expression, Packets.TcpSyn()));

    [Theory]
    [InlineData("http", true)]
    [InlineData("http.request.method == \"GET\"", true)]
    [InlineData("http.host == \"exemplo.com\"", true)]
    [InlineData("http.request.uri contains \"index\"", true)]
    [InlineData("tcp contains \"GET\"", true)]
    [InlineData("tcp contains 47:45:54", true)]
    [InlineData("http.request.method == \"POST\"", false)]
    public void HttpRequest(string expression, bool expected) =>
        Assert.Equal(expected, Filters.Matches(expression, Packets.Http()));

    [Theory]
    [InlineData("ipv6", true)]
    [InlineData("ip", false)]
    [InlineData("ipv6.src == fe80::211:22ff:fe33:4455", true)]
    [InlineData("ipv6.addr == 2001:4860:4860::8888", true)]
    [InlineData("ipv6.addr == fe80::/10", true)]
    [InlineData("ipv6.dst == fe80::/10", false)]
    [InlineData("udp.port in {6000}", true)]
    public void Ipv6(string expression, bool expected) =>
        Assert.Equal(expected, Filters.Matches(expression, Packets.Udp6()));

    [Fact]
    public void FrameTime_ComparesWithUtcAndLocalLiterals()
    {
        // 1_700_000_000 s = 2023-11-14 22:13:20 UTC.
        var frame = Packets.Dns();
        Assert.True(Filters.Matches("frame.time == \"2023-11-14 22:13:20Z\"", frame));
        Assert.True(Filters.Matches("frame.time > \"2023-11-14T22:13:19.999Z\"", frame));
        Assert.False(Filters.Matches("frame.time < \"2023-11-14 22:13:20Z\"", frame));
        var local = new DateTimeOffset(2023, 11, 14, 22, 13, 20, TimeSpan.Zero).ToLocalTime();
        Assert.True(Filters.Matches($"frame.time == \"{local:yyyy-MM-dd HH:mm:ss}\"", frame));
    }

    [Fact]
    public void TruncatedPacket_IsFilteredByWhatWasCaptured()
    {
        var full = Packets.Dns();
        var truncated = full[..40]; // Corta no meio do UDP: IPv4 completo, sem DNS.
        var frame = new FrameView(1, new PacketTimestamp(0), LinkType.Ethernet, 0, full.Length, truncated);
        var filter = new PacketFilter(Filters.Dissector, Filters.Compile("ip.src == 192.168.0.10 && !dns"));

        Assert.True(filter.Matches(frame));
    }

    [Fact]
    public void Evaluator_IsReusableAcrossPackets()
    {
        var filter = new PacketFilter(Filters.Dissector, Filters.Compile("dns.qry.name contains \"b\""));

        Assert.True(filter.Matches(Filters.Frame(Packets.Dns("abc.com"))));
        Assert.False(filter.Matches(Filters.Frame(Packets.TcpSyn())));
        Assert.False(filter.Matches(Filters.Frame(Packets.Dns("xyz.com"))));
        Assert.True(filter.Matches(Filters.Frame(Packets.Dns("b.com"))));
    }

    [Fact]
    public void CompiledFilter_IsSafeForConcurrentUse()
    {
        var compiled = Filters.Compile("udp.port == 53 && dns.qry.name contains \"7\"");
        var packets = Enumerable.Range(0, 200).Select(i => Packets.Dns($"n{i}.com")).ToArray();
        var expected = Enumerable.Range(0, 200).Count(i => i.ToString(System.Globalization.CultureInfo.InvariantCulture).Contains('7', StringComparison.Ordinal));

        var counts = new int[8];
        Parallel.For(0, 8, worker =>
        {
            var filter = new PacketFilter(Filters.Dissector, compiled);
            counts[worker] = packets.Count(p => filter.Matches(Filters.Frame(p)));
        });

        Assert.All(counts, c => Assert.Equal(expected, c));
    }

    [Fact]
    public void RandomBytes_NeverThrow()
    {
        var random = new Random(4);
        var filter = new PacketFilter(Filters.Dissector, Filters.Compile("ip.addr == 10.0.0.0/8 || tcp.port in {80 443} || dns.qry.name contains \"a\" || frame contains 00:00"));
        for (var i = 0; i < 2000; i++)
        {
            var data = new byte[random.Next(0, 200)];
            random.NextBytes(data);
            filter.Matches(Filters.Frame(data, random.Next(0, 2) == 0 ? LinkType.Ethernet : LinkType.Raw));
        }
    }
}
