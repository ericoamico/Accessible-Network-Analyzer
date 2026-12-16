using NetworkAnalyzer.Core.Analysis;
using NetworkAnalyzer.Core.Network;
using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.Core.Tests.Analysis;

public class ConversationKeyTests
{
    private static EndpointAddress Ip(string text) =>
        EndpointAddress.TryParse(text, out var a) ? a : throw new ArgumentException(text);

    [Fact]
    public void Create_BothDirections_ProduceSameKey()
    {
        var forward = ConversationKey.Create(TransportProtocol.Tcp, Ip("192.168.1.10"), 50000, Ip("8.8.8.8"), 443, out var d1);
        var reverse = ConversationKey.Create(TransportProtocol.Tcp, Ip("8.8.8.8"), 443, Ip("192.168.1.10"), 50000, out var d2);

        Assert.Equal(forward, reverse);
        Assert.Equal(forward.GetHashCode(), reverse.GetHashCode());
        Assert.NotEqual(d1, d2);
    }

    [Fact]
    public void Create_OrdersEndpointsByAddressThenPort()
    {
        var key = ConversationKey.Create(TransportProtocol.Udp, Ip("10.0.0.5"), 53, Ip("10.0.0.5"), 1024, out var direction);

        Assert.Equal((ushort)53, key.PortA);
        Assert.Equal((ushort)1024, key.PortB);
        Assert.Equal(FlowDirection.AToB, direction);
    }

    [Fact]
    public void DirectionOf_IdentifiesSender()
    {
        var key = ConversationKey.Create(TransportProtocol.Tcp, Ip("8.8.8.8"), 443, Ip("192.168.1.10"), 50000);

        Assert.Equal(FlowDirection.AToB, key.DirectionOf(Ip("8.8.8.8"), 443));
        Assert.Equal(FlowDirection.BToA, key.DirectionOf(Ip("192.168.1.10"), 50000));
        Assert.Throws<ArgumentException>(() => key.DirectionOf(Ip("1.1.1.1"), 443));
    }

    [Fact]
    public void Create_DifferentProtocols_ProduceDifferentKeys()
    {
        var tcp = ConversationKey.Create(TransportProtocol.Tcp, Ip("1.1.1.1"), 53, Ip("2.2.2.2"), 5353);
        var udp = ConversationKey.Create(TransportProtocol.Udp, Ip("1.1.1.1"), 53, Ip("2.2.2.2"), 5353);

        Assert.NotEqual(tcp, udp);
    }

    [Fact]
    public void Create_MixedAddressFamilies_Throws()
    {
        Assert.Throws<ArgumentException>(() =>
            ConversationKey.Create(TransportProtocol.Tcp, Ip("1.1.1.1"), 1, Ip("::1"), 2));
    }

    [Fact]
    public void ToString_FormatsIPv6WithBrackets()
    {
        var key = ConversationKey.Create(TransportProtocol.Tcp, Ip("2001:db8::1"), 443, Ip("2001:db8::2"), 50000);

        Assert.Equal("TCP [2001:db8::1]:443 ↔ [2001:db8::2]:50000", key.ToString());
    }

    [Fact]
    public void ConversationStats_ComputesTotalsAndDuration()
    {
        var key = ConversationKey.Create(TransportProtocol.Tcp, Ip("1.1.1.1"), 1, Ip("2.2.2.2"), 2);
        var stats = new ConversationStats(key, 3, 300, 2, 1200,
            new PacketTimestamp(1_000_000_000), new PacketTimestamp(4_250_000_000), FlowDirection.AToB);

        Assert.Equal(5, stats.TotalPackets);
        Assert.Equal(1500, stats.TotalBytes);
        Assert.Equal(TimeSpan.FromSeconds(3.25), stats.Duration);
    }
}
