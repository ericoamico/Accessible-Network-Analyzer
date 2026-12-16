using Microsoft.Extensions.Logging.Abstractions;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Storage.PacketStore;
using NetworkAnalyzer.Storage.Tests.Formats;

namespace NetworkAnalyzer.Storage.Tests.PacketStore;

public class SpillPacketStoreTests
{
    private static SpillPacketStore Create(TempDirectory dir) =>
        new(dir.Combine("spill.pcapng"), "eth0", "testes", NullLogger<SpillPacketStore>.Instance);

    private static RawFrame Frame(byte fill, int length, long ns = 0, LinkType linkType = LinkType.Ethernet, int interfaceId = 0, int? original = null) =>
        RawFrame.Create(Enumerable.Repeat(fill, length).ToArray(), new PacketTimestamp(ns), linkType, interfaceId, original);

    [Fact]
    public async Task Append_IsInvisibleUntilFlush()
    {
        using var dir = new TempDirectory();
        await using var store = Create(dir);
        using var frame = Frame(1, 10);

        var record = store.Append(frame);

        Assert.Equal(1, record.FrameNumber);
        Assert.Equal(0, store.Count);
        Assert.Throws<ArgumentOutOfRangeException>(() => store.GetRecord(0));

        store.Flush();
        Assert.Equal(1, store.Count);
        Assert.Equal(record, store.GetRecord(0));
    }

    [Fact]
    public async Task ReadFrame_ReturnsStoredBytes()
    {
        using var dir = new TempDirectory();
        await using var store = Create(dir);
        for (byte i = 0; i < 20; i++)
        {
            using var frame = Frame(i, i * 7, ns: i * 1000L, original: i * 7 + 3);
            store.Append(frame);
        }

        store.Flush();
        var buffer = new byte[200];
        for (byte i = 0; i < 20; i++)
        {
            var record = store.GetRecord(i);
            var read = store.ReadFrame(i, buffer);

            Assert.Equal(i + 1, record.FrameNumber);
            Assert.Equal(i * 7, read);
            Assert.All(buffer[..read], b => Assert.Equal(i, b));
            Assert.Equal(i * 1000L, record.Timestamp.UnixNanoseconds);
            Assert.Equal(PacketRecordFlags.Truncated, record.Flags);
        }

        Assert.Throws<ArgumentException>(() => store.ReadFrame(19, new byte[1]));
    }

    [Fact]
    public async Task SpillFile_IsValidPcapNg_WithInterfacesPerLinkType()
    {
        using var dir = new TempDirectory();
        var store = Create(dir);
        using (var a = Frame(1, 4, linkType: LinkType.Ethernet))
        using (var b = Frame(2, 4, linkType: LinkType.Null))
        using (var c = Frame(3, 4, linkType: LinkType.Ethernet))
        {
            store.Append(a);
            store.Append(b);
            store.Append(c);
        }

        store.Flush();
        // O armazenamento mantém o arquivo aberto para escrita: no Windows, a leitura precisa compartilhar escrita.
        byte[] copy;
        await using (var file = new FileStream(store.FilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        {
            copy = new byte[file.Length];
            await file.ReadExactlyAsync(copy, TestContext.Current.CancellationToken);
        }

        await store.DisposeAsync();

        var frames = await ReadHelper.ReadAllAsync(copy);
        Assert.Equal([LinkType.Ethernet, LinkType.Null, LinkType.Ethernet], frames.Select(f => f.LinkType));
        Assert.Equal([0, 1, 0], frames.Select(f => f.InterfaceId));
    }

    [Fact]
    public async Task Dispose_DeletesFile_ButKeepsIndexReadable()
    {
        using var dir = new TempDirectory();
        var store = Create(dir);
        using (var frame = Frame(9, 3))
        {
            store.Append(frame);
        }

        store.Flush();
        await store.DisposeAsync();
        await store.DisposeAsync();

        Assert.False(File.Exists(store.FilePath));
        Assert.Equal(1, store.GetRecord(0).FrameNumber);
        Assert.Throws<ObjectDisposedException>(() => store.ReadFrame(0, new byte[10]));
        using var another = Frame(1, 1);
        Assert.Throws<ObjectDisposedException>(() => store.Append(another));
    }

    [Fact]
    public async Task ConcurrentReaders_NeverSeeUnflushedRecords()
    {
        using var dir = new TempDirectory();
        await using var store = Create(dir);
        const int total = 20_000;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        var failures = 0;

        var readers = Enumerable.Range(0, 3).Select(_ => Task.Run(() =>
        {
            var buffer = new byte[64];
            while (!cts.IsCancellationRequested)
            {
                var count = store.Count;
                if (count == 0)
                {
                    continue;
                }

                var index = Random.Shared.NextInt64(count);
                var read = store.ReadFrame(index, buffer);
                var expected = (byte)(index % 251);
                if (read != 16 || buffer[0] != expected || buffer[15] != expected)
                {
                    Interlocked.Increment(ref failures);
                }
            }
        })).ToArray();

        for (var i = 0; i < total; i++)
        {
            using var frame = Frame((byte)(i % 251), 16);
            store.Append(frame);
            if (i % 100 == 99)
            {
                store.Flush();
            }
        }

        store.Flush();
        await cts.CancelAsync();
        await Task.WhenAll(readers);

        Assert.Equal(0, failures);
        Assert.Equal(total, store.Count);
    }

    [Fact]
    public void PacketIndex_SpansMultipleChunks()
    {
        var index = new PacketIndex();
        var count = PacketIndex.ChunkSize + 10;
        for (var i = 0; i < count; i++)
        {
            index.Add(new PacketRecord(i + 1, i, default, 0, 0, 0, LinkType.Ethernet, -1, -1, 0, -1, PacketRecordFlags.None));
        }

        Assert.Equal(count, index.Count);
        Assert.Equal(PacketIndex.ChunkSize + 1, index.Get(PacketIndex.ChunkSize).FrameNumber);
        Assert.Equal(count, index.Get(count - 1).FrameNumber);
        Assert.True(index.ApproximateMemoryBytes > 0);
    }
}
