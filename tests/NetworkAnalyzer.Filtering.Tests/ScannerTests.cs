using NetworkAnalyzer.Core.Common;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Core.Storage;
using NetworkAnalyzer.Filtering.Evaluation;

namespace NetworkAnalyzer.Filtering.Tests;

/// <summary>Armazenamento em memória com pacotes reais; índices em <see cref="Broken"/> falham na leitura.</summary>
internal sealed class MemoryPacketStore(IReadOnlyList<byte[]> frames) : IPacketStore
{
    public HashSet<long> Broken { get; } = [];

    public long Count => frames.Count;

    public PacketRecord GetRecord(long index) =>
        new(index + 1, index * 100, new PacketTimestamp(index * 1_000_000), frames[(int)index].Length, frames[(int)index].Length,
            0, LinkType.Ethernet, 0, 0, 0, 0, PacketRecordFlags.None);

    public int ReadFrame(long index, Span<byte> destination)
    {
        if (Broken.Contains(index))
        {
            throw new IOException("Falha simulada de leitura.");
        }

        frames[(int)index].CopyTo(destination);
        return frames[(int)index].Length;
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}

internal sealed class RecordingProgress : IProgress<OperationProgress>
{
    public List<OperationProgress> Reports { get; } = [];

    public void Report(OperationProgress value)
    {
        lock (Reports)
        {
            Reports.Add(value);
        }
    }
}

public class ScannerTests
{
    /// <summary>A cada três pacotes, um é DNS; os demais são TCP SYN.</summary>
    private static MemoryPacketStore Store(int count) =>
        new(Enumerable.Range(0, count).Select(i => i % 3 == 0 ? Packets.Dns($"n{i}.com") : Packets.TcpSyn(1000 + i)).ToArray());

    private static readonly DisplayFilterScanner Scanner = new(Filters.Dissector);

    [Fact]
    public async Task Scan_ReturnsMatchesInOrder_AcrossManyChunks()
    {
        var count = (DisplayFilterScanner.ChunkSize * 3) + 17;
        var store = Store(count);
        var progress = new RecordingProgress();

        var result = await Scanner.ScanAsync(store, Filters.Compile("dns"), 0, count, progress, CancellationToken.None);

        Assert.Equal(Enumerable.Range(0, count).Where(i => i % 3 == 0).Select(i => (long)i), result.Matches);
        Assert.Equal((0L, (long)count, 0L), (result.Start, result.End, result.Unreadable));
        Assert.Equal(new OperationProgress(DisplayFilterScanner.OperationName, 0, count), progress.Reports[0]);
        Assert.Equal(new OperationProgress(DisplayFilterScanner.OperationName, count, count), progress.Reports[^1]);
    }

    [Fact]
    public async Task Scan_CoversOnlyTheRequestedRange()
    {
        var store = Store(30);

        var result = await Scanner.ScanAsync(store, Filters.Compile("tcp.dstport >= 1010"), 9, 15, null, CancellationToken.None);

        Assert.Equal([10L, 11L, 13L, 14L], result.Matches);
        Assert.Equal(6, result.Scanned);
    }

    [Fact]
    public async Task EmptyRange_IsValid()
    {
        var result = await Scanner.ScanAsync(Store(3), Filters.Compile("dns"), 3, 3, null, CancellationToken.None);
        Assert.Empty(result.Matches);
    }

    [Fact]
    public async Task UnreadablePackets_AreCountedAndSkipped()
    {
        var store = Store(9);
        store.Broken.Add(3);

        var result = await Scanner.ScanAsync(store, Filters.Compile("dns"), 0, 9, null, CancellationToken.None);

        Assert.Equal([0L, 6L], result.Matches);
        Assert.Equal(1, result.Unreadable);
    }

    [Fact]
    public async Task Cancellation_StopsTheScan()
    {
        var store = Store(DisplayFilterScanner.ChunkSize * 4);
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            Scanner.ScanAsync(store, Filters.Compile("dns"), 0, store.Count, null, cancellation.Token));
    }
}
