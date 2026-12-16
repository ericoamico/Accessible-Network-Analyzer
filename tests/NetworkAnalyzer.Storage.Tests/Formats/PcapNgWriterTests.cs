using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Storage.Formats;

namespace NetworkAnalyzer.Storage.Tests.Formats;

public class PcapNgWriterTests
{
    [Fact]
    public async Task WrittenFile_RoundTripsThroughReader()
    {
        using var stream = new MemoryStream();
        long offset1, offset2;
        using (var writer = new PcapNgWriter(stream, "teste", leaveOpen: true))
        {
            var eth = writer.AddInterface(LinkType.Ethernet, 0, "eth0", "Placa de rede");
            var loop = writer.AddInterface(LinkType.Null, 65535, "loopback");
            offset1 = writer.WriteEnhancedPacket(eth, new PacketTimestamp(1_700_000_000_123_456_789), [1, 2, 3, 4, 5], 1514);
            offset2 = writer.WriteEnhancedPacket(loop, new PacketTimestamp(2), [], 0);
            Assert.Equal(stream.Length, writer.Position);
        }

        var frames = await ReadHelper.ReadAllAsync(stream.ToArray());

        Assert.Equal(2, frames.Count);
        Assert.Equal(offset1, frames[0].FileOffset);
        Assert.Equal(1_700_000_000_123_456_789L, frames[0].Timestamp.UnixNanoseconds);
        Assert.Equal(new byte[] { 1, 2, 3, 4, 5 }, frames[0].Data);
        Assert.Equal(1514, frames[0].OriginalLength);
        Assert.Equal(LinkType.Ethernet, frames[0].LinkType);
        Assert.Equal(offset2, frames[1].FileOffset);
        Assert.Equal(LinkType.Null, frames[1].LinkType);
        Assert.Equal(1, frames[1].InterfaceId);
        Assert.Empty(frames[1].Data);
    }

    [Fact]
    public void Blocks_AreFourByteAligned()
    {
        using var stream = new MemoryStream();
        using var writer = new PcapNgWriter(stream, "x", leaveOpen: true);
        var i = writer.AddInterface(LinkType.Ethernet, 0, "nome com acentuação");

        for (var length = 0; length < 9; length++)
        {
            var offset = writer.WriteEnhancedPacket(i, default, new byte[length], length);
            Assert.Equal(0, offset % 4);
        }

        Assert.Equal(0, writer.Position % 4);
    }

    [Fact]
    public void WriteEnhancedPacket_UnknownInterface_Throws()
    {
        using var writer = new PcapNgWriter(new MemoryStream());

        Assert.Throws<ArgumentOutOfRangeException>(() => writer.WriteEnhancedPacket(0, default, [1], 1));
    }

    [Fact]
    public void WriteEnhancedPacket_OriginalShorterThanCaptured_Throws()
    {
        using var writer = new PcapNgWriter(new MemoryStream());
        var i = writer.AddInterface(LinkType.Ethernet, 0);

        Assert.Throws<ArgumentOutOfRangeException>(() => writer.WriteEnhancedPacket(i, default, [1, 2], 1));
    }
}
