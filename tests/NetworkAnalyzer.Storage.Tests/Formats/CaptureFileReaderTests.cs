using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Core.Storage;
using NetworkAnalyzer.Storage.Formats;

namespace NetworkAnalyzer.Storage.Tests.Formats;

public class CaptureFileReaderTests
{
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task Pcap_ReadsRecords_InBothByteOrdersAndResolutions(bool bigEndian, bool nanoseconds)
    {
        var fraction = nanoseconds ? 123_456_789u : 123_456u;
        var file = new PcapBuilder(bigEndian, nanoseconds, linkType: 1)
            .Record(1_700_000_000, fraction, [1, 2, 3], originalLength: 60)
            .Record(1_700_000_001, 0, [4, 5])
            .Build();

        var frames = await ReadHelper.ReadAllAsync(file);

        Assert.Equal(2, frames.Count);
        Assert.Equal(1, frames[0].FrameNumber);
        Assert.Equal(PcapReader.GlobalHeaderLength, frames[0].FileOffset);
        Assert.Equal(new byte[] { 1, 2, 3 }, frames[0].Data);
        Assert.Equal(60, frames[0].OriginalLength);
        Assert.Equal(LinkType.Ethernet, frames[0].LinkType);
        var expectedNs = nanoseconds ? 123_456_789L : 123_456_000L;
        Assert.Equal(1_700_000_000L * 1_000_000_000 + expectedNs, frames[0].Timestamp.UnixNanoseconds);
        Assert.Equal(2, frames[1].FrameNumber);
        Assert.Equal(PcapReader.GlobalHeaderLength + 16 + 3, frames[1].FileOffset);
    }

    [Fact]
    public async Task Pcap_TruncatedRecord_ThrowsAfterValidFrames()
    {
        var full = new PcapBuilder(false, false).Record(1, 0, [1, 2, 3, 4]).Record(2, 0, [5, 6, 7, 8]).Build();
        var truncated = full[..^2];
        var delivered = new List<long>();

        var ex = await Assert.ThrowsAsync<CaptureFileFormatException>(async () =>
        {
            using var stream = new MemoryStream(truncated);
            await foreach (var f in new CaptureFileReader().ReadAsync(stream, TestContext.Current.CancellationToken))
            {
                delivered.Add(f.Frame.FrameNumber);
            }
        });

        Assert.Equal([1L], delivered);
        Assert.Contains("truncado", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Pcap_AbsurdCapturedLength_IsRejected()
    {
        var file = new PcapBuilder(false, false).RawRecordHeader(1, 0, captured: 0x7FFFFFFF, original: 10).Build();

        var ex = await Assert.ThrowsAsync<CaptureFileFormatException>(() => ReadHelper.ReadAllAsync(file));
        Assert.Equal(PcapReader.GlobalHeaderLength, ex.Offset);
    }

    [Fact]
    public async Task Pcap_InvalidMicrosecondFraction_IsRejected()
    {
        var file = new PcapBuilder(false, false).Record(1, 1_000_000, [1]).Build();

        await Assert.ThrowsAsync<CaptureFileFormatException>(() => ReadHelper.ReadAllAsync(file));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PcapNg_ReadsEnhancedAndSimplePackets_WithDefaultMicrosecondResolution(bool bigEndian)
    {
        var file = new PcapNgBuilder(bigEndian)
            .Section()
            .Interface(1, snapLength: 3)
            .Custom(0x00000BAD, [1, 2, 3, 4]) // bloco desconhecido: ignorado
            .Enhanced(0, 1_500_000, [0xAA, 0xBB, 0xCC], originalLength: 100)
            .Simple([1, 2, 3], originalLength: 64)
            .Build();

        var frames = await ReadHelper.ReadAllAsync(file);

        Assert.Equal(2, frames.Count);
        Assert.Equal(1_500_000_000L, frames[0].Timestamp.UnixNanoseconds);
        Assert.Equal(new byte[] { 0xAA, 0xBB, 0xCC }, frames[0].Data);
        Assert.Equal(100, frames[0].OriginalLength);
        Assert.Equal(new byte[] { 1, 2, 3 }, frames[1].Data);
        Assert.Equal(64, frames[1].OriginalLength);
        Assert.Equal(PacketTimestamp.Zero, frames[1].Timestamp);
        Assert.Equal(2, frames[1].FrameNumber);
    }

    [Fact]
    public async Task PcapNg_HonorsTsResolAndTsOffset_AndMultipleInterfaces()
    {
        var file = new PcapNgBuilder(false)
            .Section()
            .Interface(1, tsResol: 9)
            .Interface(0, tsResol: 0x80 | 10, tsOffset: 100) // 2^-10 s, deslocamento de 100 s
            .Enhanced(0, 5_000_000_001, [1])
            .Enhanced(1, 1024 + 512, [2])
            .Build();

        var frames = await ReadHelper.ReadAllAsync(file);

        Assert.Equal(5_000_000_001L, frames[0].Timestamp.UnixNanoseconds);
        Assert.Equal(LinkType.Ethernet, frames[0].LinkType);
        Assert.Equal(101_500_000_000L, frames[1].Timestamp.UnixNanoseconds);
        Assert.Equal(LinkType.Null, frames[1].LinkType);
        Assert.Equal(1, frames[1].InterfaceId);
    }

    [Fact]
    public async Task PcapNg_NewSection_ResetsInterfaces_AndMayChangeByteOrder()
    {
        var first = new PcapNgBuilder(false).Section().Interface(1).Enhanced(0, 0, [1]).Build();
        var second = new PcapNgBuilder(true).Section().Interface(101).Enhanced(0, 0, [2]).Build();

        var frames = await ReadHelper.ReadAllAsync([.. first, .. second]);

        Assert.Equal([LinkType.Ethernet, LinkType.Raw], frames.Select(f => f.LinkType));
        Assert.Equal([1L, 2L], frames.Select(f => f.FrameNumber));
    }

    [Fact]
    public async Task PcapNg_PacketForUndescribedInterface_IsRejected()
    {
        var file = new PcapNgBuilder(false).Section().Interface(1).Enhanced(3, 0, [1]).Build();

        var ex = await Assert.ThrowsAsync<CaptureFileFormatException>(() => ReadHelper.ReadAllAsync(file));
        Assert.Contains("interface 3", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task PcapNg_MismatchedTrailer_IsRejected()
    {
        var file = new PcapNgBuilder(false).Section().Interface(1).Enhanced(0, 0, [1, 2, 3, 4]).Build();
        file[^1] ^= 0xFF;

        await Assert.ThrowsAsync<CaptureFileFormatException>(() => ReadHelper.ReadAllAsync(file));
    }

    [Fact]
    public async Task PcapNg_WithoutSectionHeader_IsRejected()
    {
        var section = new PcapNgBuilder(false).Section().Build();
        var withoutSection = new PcapNgBuilder(false).Interface(1).Build();

        // Começa com SHB válido, mas o arquivo recortado não deve ser aceito sem ele.
        Assert.Equal(CaptureFileFormat.Unknown, new CaptureFileReader().DetectFormat(new MemoryStream(withoutSection)));
        Assert.Equal(CaptureFileFormat.PcapNg, new CaptureFileReader().DetectFormat(new MemoryStream(section)));
    }

    [Fact]
    public void DetectFormat_DoesNotMoveStream_AndRecognizesFormats()
    {
        var reader = new CaptureFileReader();
        using var pcap = new MemoryStream(new PcapBuilder(true, true).Build());
        using var garbage = new MemoryStream([1, 2, 3, 4, 5]);
        using var tiny = new MemoryStream([1]);

        Assert.Equal(CaptureFileFormat.Pcap, reader.DetectFormat(pcap));
        Assert.Equal(0, pcap.Position);
        Assert.Equal(CaptureFileFormat.Unknown, reader.DetectFormat(garbage));
        Assert.Equal(CaptureFileFormat.Unknown, reader.DetectFormat(tiny));
        Assert.Throws<CaptureFileFormatException>(() => reader.ReadAsync(garbage, TestContext.Current.CancellationToken));
    }
}
