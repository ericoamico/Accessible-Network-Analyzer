using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.Core.Tests.Packets;

public class PacketTimestampTests
{
    [Fact]
    public void FromSecondsAndFraction_Microseconds_ConvertsToNanoseconds()
    {
        var ts = PacketTimestamp.FromSecondsAndFraction(1_700_000_000, 123_456, 1_000_000);

        Assert.Equal(1_700_000_000_123_456_000L, ts.UnixNanoseconds);
        Assert.Equal(1_700_000_000L, ts.Seconds);
        Assert.Equal(123_456_000L, ts.NanosecondOfSecond);
    }

    [Fact]
    public void FromSecondsAndFraction_Nanoseconds_IsExact()
    {
        var ts = PacketTimestamp.FromSecondsAndFraction(1, 999_999_999, 1_000_000_000);

        Assert.Equal(1_999_999_999L, ts.UnixNanoseconds);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(1_000_000)]
    public void FromSecondsAndFraction_FractionOutOfRange_Throws(long fraction)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => PacketTimestamp.FromSecondsAndFraction(0, fraction, 1_000_000));
    }

    [Fact]
    public void ToString_FormatsIso8601WithNanoseconds()
    {
        var ts = PacketTimestamp.FromSecondsAndFraction(0, 5, 1_000_000_000);

        Assert.Equal("1970-01-01T00:00:00.000000005Z", ts.ToString());
    }

    [Fact]
    public void DateTimeOffset_RoundTrip_PreservesTicks()
    {
        var original = new DateTimeOffset(2026, 12, 16, 10, 41, 2, TimeSpan.Zero).AddTicks(1234567);

        var ts = PacketTimestamp.FromDateTimeOffset(original);

        Assert.Equal(original, ts.ToDateTimeOffset());
    }

    [Fact]
    public void BeforeEpoch_SecondsAndFractionAreNormalized()
    {
        var ts = new PacketTimestamp(-1);

        Assert.Equal(-1L, ts.Seconds);
        Assert.Equal(999_999_999L, ts.NanosecondOfSecond);
        Assert.Equal("1969-12-31T23:59:59.999999999Z", ts.ToString());
    }

    [Fact]
    public void Subtract_ReturnsElapsedTime()
    {
        var a = new PacketTimestamp(1_000_000_000);
        var b = new PacketTimestamp(3_500_000_000);

        Assert.Equal(TimeSpan.FromSeconds(2.5), b.Subtract(a));
        Assert.Equal(2_500_000_000L, b.NanosecondsSince(a));
        Assert.True(a < b);
        Assert.Equal(-1, a.CompareTo(b));
    }
}
