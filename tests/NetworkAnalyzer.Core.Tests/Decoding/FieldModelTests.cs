using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Network;
using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.Core.Tests.Decoding;

public class FieldModelTests
{
    [Theory]
    [InlineData("tcp")]
    [InlineData("tcp.srcport")]
    [InlineData("tcp.flags.syn")]
    [InlineData("http2.header_name")]
    [InlineData("ipv6.dst-host")]
    public void FieldDefinition_ValidAbbreviations_AreAccepted(string abbreviation)
    {
        Assert.True(FieldDefinition.IsValidAbbreviation(abbreviation));
    }

    [Theory]
    [InlineData("")]
    [InlineData("Tcp.port")]
    [InlineData("1tcp")]
    [InlineData("tcp..port")]
    [InlineData("tcp.")]
    [InlineData(".tcp")]
    [InlineData("tcp port")]
    public void FieldDefinition_InvalidAbbreviations_AreRejected(string abbreviation)
    {
        Assert.False(FieldDefinition.IsValidAbbreviation(abbreviation));
    }

    [Fact]
    public void FieldDefinition_DerivesProtocolId()
    {
        var field = new FieldDefinition("tcp.flags.syn", "SYN", FieldType.Boolean, bitmask: 0x002);

        Assert.Equal("tcp", field.ProtocolId);
        Assert.Equal(0x002UL, field.Bitmask);
    }

    [Fact]
    public void FieldDefinition_BitmaskOnString_Throws()
    {
        Assert.Throws<ArgumentException>(() => new FieldDefinition("http.host", "Host", FieldType.String, bitmask: 1));
    }

    [Fact]
    public void FieldValue_EqualityAndAccessors()
    {
        Assert.Equal(FieldValue.FromUnsigned(443), FieldValue.FromUnsigned(443));
        Assert.NotEqual(FieldValue.FromUnsigned(443), FieldValue.FromSigned(443));
        Assert.Equal(FieldValue.FromBytes(new byte[] { 1, 2 }), FieldValue.FromBytes(new byte[] { 1, 2 }));
        Assert.Equal(FieldValue.FromString("a").GetHashCode(), FieldValue.FromString("a").GetHashCode());
        Assert.Equal(-5, FieldValue.FromSigned(-5).SignedValue);
        Assert.True(FieldValue.FromBoolean(true).BooleanValue);
        Assert.Throws<InvalidOperationException>(() => FieldValue.FromString("x").UnsignedValue);
    }

    [Fact]
    public void FieldValue_ToString_IsInvariant()
    {
        Assert.True(EndpointAddress.TryParse("10.0.0.1", out var ip));

        Assert.Equal("10.0.0.1", FieldValue.FromAddress(ip).ToString());
        Assert.Equal("0aff", FieldValue.FromBytes(new byte[] { 0x0a, 0xff }).ToString());
        Assert.Equal("1.500000000 s", FieldValue.FromDuration(1_500_000_000).ToString());
        Assert.Equal("1970-01-01T00:00:01.000000000Z", FieldValue.FromTimestamp(new PacketTimestamp(1_000_000_000)).ToString());
    }

    [Fact]
    public void FieldValue_Detach_CopiesBytes()
    {
        var buffer = new byte[] { 1, 2, 3 };
        var detached = FieldValue.FromBytes(buffer.AsMemory(0, 2)).Detach();
        buffer[0] = 9;

        Assert.Equal(new byte[] { 1, 2 }, detached.BytesValue.ToArray());
    }

    [Fact]
    public void FieldInterest_ContainsByReferenceAndProtocol()
    {
        var port = new FieldDefinition("tcp.port", "Porta", FieldType.UInt16);
        var samePortDifferentInstance = new FieldDefinition("tcp.port", "Porta", FieldType.UInt16);
        var interest = new FieldInterest([port]);

        Assert.True(interest.Contains(port));
        Assert.False(interest.Contains(samePortDifferentInstance));
        Assert.True(interest.ContainsAnyFieldOf("tcp"));
        Assert.False(interest.ContainsAnyFieldOf("udp"));
        Assert.True(FieldInterest.All.Contains(samePortDifferentInstance));
        Assert.False(FieldInterest.Empty.ContainsAnyFieldOf("tcp"));
    }

    [Fact]
    public void ProtocolPath_PushContainsAndOverflow()
    {
        var path = new ProtocolPath();
        for (ushort i = 1; i <= ProtocolPath.MaxDepth + 2; i++)
        {
            path.Push(i);
        }

        Assert.Equal(ProtocolPath.MaxDepth, path.Count);
        Assert.True(path.Overflowed);
        Assert.Equal((ushort)ProtocolPath.MaxDepth, path.Top);
        Assert.True(path.Contains(3));
        Assert.False(path.Contains(ProtocolPath.MaxDepth + 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => path[ProtocolPath.MaxDepth]);
    }

    [Fact]
    public void ProtocolPath_Equality()
    {
        var a = new ProtocolPath();
        a.Push(1);
        a.Push(2);
        var b = new ProtocolPath();
        b.Push(1);
        b.Push(2);
        var c = new ProtocolPath();
        c.Push(1);

        Assert.Equal(a, b);
        Assert.Equal(a.GetHashCode(), b.GetHashCode());
        Assert.NotEqual(a, c);
        Assert.Equal(new ushort[] { 1, 2 }, a.ToArray());
        Assert.Equal((ushort)0, new ProtocolPath().Top);
    }
}
