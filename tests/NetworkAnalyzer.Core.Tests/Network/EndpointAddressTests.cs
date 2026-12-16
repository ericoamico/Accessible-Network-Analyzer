using System.Net;
using System.Net.NetworkInformation;
using NetworkAnalyzer.Core.Network;

namespace NetworkAnalyzer.Core.Tests.Network;

public class EndpointAddressTests
{
    [Theory]
    [InlineData("192.168.1.10", AddressKind.IPv4, "192.168.1.10")]
    [InlineData("2001:0db8:0000:0000:0000:0000:0000:0001", AddressKind.IPv6, "2001:db8::1")]
    [InlineData("::1", AddressKind.IPv6, "::1")]
    [InlineData("AA:BB:CC:DD:EE:FF", AddressKind.Mac, "aa:bb:cc:dd:ee:ff")]
    [InlineData("00-1a-2b-3c-4d-5e", AddressKind.Mac, "00:1a:2b:3c:4d:5e")]
    public void TryParse_ValidText_ParsesAndFormatsCanonically(string text, AddressKind kind, string expected)
    {
        Assert.True(EndpointAddress.TryParse(text, out var address));
        Assert.Equal(kind, address.Kind);
        Assert.Equal(expected, address.ToString());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("1")]
    [InlineData("1.2")]
    [InlineData("300.1.1.1")]
    [InlineData("aa:bb:cc:dd:ee")]
    [InlineData("aa:bb-cc:dd:ee:ff")]
    [InlineData("zz:bb:cc:dd:ee:ff")]
    public void TryParse_InvalidText_ReturnsFalse(string? text)
    {
        Assert.False(EndpointAddress.TryParse(text, out _));
    }

    [Fact]
    public void FromIPAddress_MappedIPv4_IsNormalizedToIPv4()
    {
        var address = EndpointAddress.FromIPAddress(IPAddress.Parse("::ffff:10.0.0.1"));

        Assert.Equal(AddressKind.IPv4, address.Kind);
        Assert.Equal("10.0.0.1", address.ToString());
    }

    [Fact]
    public void FromIPv4_UsesNetworkOrder()
    {
        var address = EndpointAddress.FromIPv4(0xC0A8010A);

        Assert.Equal("192.168.1.10", address.ToString());
        Assert.Equal(new byte[] { 192, 168, 1, 10 }, address.GetBytes());
    }

    [Fact]
    public void FromPhysicalAddress_RoundTrips()
    {
        var mac = PhysicalAddress.Parse("00-11-22-33-44-55");

        var address = EndpointAddress.FromPhysicalAddress(mac);

        Assert.Equal("00:11:22:33:44:55", address.ToString());
        Assert.Equal(6, address.ByteLength);
    }

    [Fact]
    public void FromBytes_WrongLength_Throws()
    {
        Assert.Throws<ArgumentException>(() => EndpointAddress.FromBytes(AddressKind.IPv4, new byte[5]));
        Assert.Throws<ArgumentException>(() => EndpointAddress.FromBytes(AddressKind.None, ReadOnlySpan<byte>.Empty));
    }

    [Fact]
    public void Equality_DependsOnKindAndBytes()
    {
        var ipv4 = EndpointAddress.FromBytes(AddressKind.IPv4, new byte[] { 0, 0, 0, 0 });
        var ipv6 = EndpointAddress.FromBytes(AddressKind.IPv6, new byte[16]);

        Assert.NotEqual(ipv4, ipv6);
        Assert.Equal(ipv4, EndpointAddress.FromIPv4(0));
        Assert.Equal(ipv4.GetHashCode(), EndpointAddress.FromIPv4(0).GetHashCode());
    }

    [Fact]
    public void CompareTo_FollowsNumericOrder()
    {
        Assert.True(EndpointAddress.TryParse("10.0.0.2", out var low));
        Assert.True(EndpointAddress.TryParse("10.0.0.10", out var high));
        Assert.True(EndpointAddress.TryParse("2001:db8::1", out var v6));

        Assert.True(low < high);
        Assert.True(high < v6, "IPv4 ordena antes de IPv6.");
    }

    [Fact]
    public void ToIPAddress_ForMac_IsNull()
    {
        Assert.True(EndpointAddress.TryParse("aa:bb:cc:dd:ee:ff", out var mac));

        Assert.Null(mac.ToIPAddress());
        Assert.Equal(string.Empty, EndpointAddress.None.ToString());
    }
}
