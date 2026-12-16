using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.Core.Tests.Packets;

public class RawFrameTests
{
    [Fact]
    public void Create_CopiesDataAndMetadata()
    {
        byte[] source = [1, 2, 3, 4];
        using var frame = RawFrame.Create(source, new PacketTimestamp(42), LinkType.Ethernet, interfaceId: 2, originalLength: 60);
        source[0] = 99;

        Assert.Equal(new byte[] { 1, 2, 3, 4 }, frame.Data.ToArray());
        Assert.Equal(4, frame.CapturedLength);
        Assert.Equal(60, frame.OriginalLength);
        Assert.True(frame.IsTruncated);
        Assert.Equal(2, frame.InterfaceId);
        Assert.Equal(LinkType.Ethernet, frame.LinkType);
    }

    [Fact]
    public void Create_OriginalLengthSmallerThanCaptured_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            RawFrame.Create(new byte[10], default, LinkType.Ethernet, originalLength: 5));
    }

    [Fact]
    public void Dispose_IsIdempotentAndBlocksAccess()
    {
        var frame = RawFrame.Create(new byte[] { 1 }, default, LinkType.Raw);

        frame.Dispose();
        frame.Dispose();

        Assert.True(frame.IsDisposed);
        Assert.Throws<ObjectDisposedException>(() => frame.Data);
    }

    [Fact]
    public void AsView_ExposesSameBytesWithFrameNumber()
    {
        using var frame = RawFrame.Create(new byte[] { 7, 8 }, new PacketTimestamp(5), LinkType.Ethernet);

        var view = frame.AsView(152);

        Assert.Equal(152, view.FrameNumber);
        Assert.Equal(2, view.CapturedLength);
        Assert.False(view.IsTruncated);
        Assert.Equal(new byte[] { 7, 8 }, view.Data.ToArray());
    }

    [Fact]
    public void Create_EmptyPayload_IsAllowed()
    {
        using var frame = RawFrame.Create(ReadOnlySpan<byte>.Empty, default, LinkType.Ethernet);

        Assert.Equal(0, frame.CapturedLength);
        Assert.True(frame.Data.IsEmpty);
    }
}
