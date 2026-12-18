using NetworkAnalyzer.Core.Network;

namespace NetworkAnalyzer.Decoding.Tests;

/// <summary>Campos combinados do Wireshark (ip.addr, tcp.port…): emitidos para filtros, ocultos na árvore.</summary>
public class HiddenFieldTests
{
    [Fact]
    public void CombinedFields_AreEmittedForSourceAndDestination()
    {
        var decoded = Decoder.Decode(Build.EthIPv4Udp(53000, 53, [1, 2]));

        Assert.Equal(
            [Build.Address(AddressKind.Mac, Build.MacA), Build.Address(AddressKind.Mac, Build.MacB)],
            decoded.All("eth.addr").Select(f => f.Value.AddressValue));
        Assert.Equal(
            [Build.Address(AddressKind.IPv4, Build.Ip4A), Build.Address(AddressKind.IPv4, Build.Ip4B)],
            decoded.All("ip.addr").Select(f => f.Value.AddressValue));
        Assert.Equal([53000UL, 53UL], decoded.All("udp.port").Select(f => f.Value.UnsignedValue));
        Assert.Equal([(14 + 12, 4), (14 + 16, 4)], decoded.All("ip.addr").Select(f => (f.Offset, f.Length)));
    }

    [Fact]
    public void CombinedFields_DoNotAppearInTheTree()
    {
        var decoded = Decoder.Decode(Build.EthIPv4Tcp(50000, 80, [], flags: 0x002));

        Assert.Equal(2, decoded.All("tcp.port").Count());
        Assert.DoesNotContain(decoded.Nodes(), n => n.Field?.Abbreviation is "tcp.port" or "ip.addr" or "eth.addr");
    }

    [Fact]
    public void Ipv6Address_IsCombinedToo()
    {
        var decoded = Decoder.Decode(Build.Ethernet(0x86DD, Build.IPv6(17, Build.Udp(1, 2, []))));

        Assert.Equal(
            [Build.Address(AddressKind.IPv6, Build.Ip6A), Build.Address(AddressKind.IPv6, Build.Ip6B)],
            decoded.All("ipv6.addr").Select(f => f.Value.AddressValue));
    }

    [Fact]
    public void ProtocolField_CoversHeaderAndPayloadForFilters_ButTheTreeShowsTheHeader()
    {
        var decoded = Decoder.Decode(Build.EthIPv4Udp(5000, 6000, [1, 2, 3, 4]));

        var udp = decoded.Single("udp");
        Assert.Equal((34, 12), (udp.Offset, udp.Length));
        var node = decoded.Nodes().Single(n => n.Field?.Abbreviation == "udp");
        Assert.Equal((34, 8), (node.Offset, node.Length));
    }
}
