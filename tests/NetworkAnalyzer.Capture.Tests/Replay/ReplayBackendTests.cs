using System.Collections.Concurrent;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using NetworkAnalyzer.Capture.Replay;
using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Storage.Formats;

namespace NetworkAnalyzer.Capture.Tests.Replay;

public sealed class ReplayBackendTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("ana-replay-").FullName;
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero));
    private readonly ConcurrentQueue<(byte First, int Length, PacketTimestamp Timestamp, int Original)> _frames = new();
    private readonly TaskCompletionSource<CaptureError?> _stopped = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private string WriteCapture(params (long Ns, byte Fill, int Length)[] packets)
    {
        var path = Path.Combine(_directory, $"{Guid.NewGuid():N}.pcapng");
        using var stream = File.Create(path);
        using var writer = new PcapNgWriter(stream);
        var iface = writer.AddInterface(LinkType.Ethernet, 65535);
        foreach (var (ns, fill, length) in packets)
        {
            var data = Enumerable.Repeat(fill, length).ToArray();
            writer.WriteEnhancedPacket(iface, new PacketTimestamp(ns), data, length + 4);
        }

        return path;
    }

    private ReplayBackend Create(string path, double? rate = null, bool loop = false) =>
        new(new ReplayOptions { FilePath = path, PacketsPerSecond = rate, Loop = loop }, new CaptureFileReader(), _time, NullLogger.Instance);

    private void Start(ReplayBackend backend) =>
        backend.Start(
            (data, ts, original, _, _) => _frames.Enqueue((data.Length > 0 ? data[0] : (byte)0, data.Length, ts, original)),
            error => _stopped.TrySetResult(error));

    [Fact]
    public async Task OriginalIntervals_AreRespected_AndTimestampsUseCurrentTime()
    {
        var path = WriteCapture((1_000_000_000, 1, 10), (3_000_000_000, 2, 20));
        using var backend = Create(path);
        backend.Open();
        Start(backend);

        await TestWait.UntilAsync(() => _frames.Count == 1, "primeiro pacote");
        await Task.Delay(50, TestContext.Current.CancellationToken);
        Assert.Single(_frames); // O segundo só sai depois de 2 s (tempo simulado).

        _time.Advance(TimeSpan.FromSeconds(2));
        await TestWait.UntilAsync(() => _frames.Count == 2, "segundo pacote");
        Assert.Null(await _stopped.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));

        var frames = _frames.ToArray();
        Assert.Equal((byte)1, frames[0].First);
        Assert.Equal(14, frames[0].Original);
        Assert.Equal(20, frames[1].Length);
        Assert.Equal(PacketTimestamp.FromDateTimeOffset(_time.GetUtcNow()), frames[1].Timestamp);
        Assert.Equal(TimeSpan.FromSeconds(2), frames[1].Timestamp.Subtract(frames[0].Timestamp));
    }

    [Fact]
    public async Task FixedRate_IgnoresFileIntervals()
    {
        var path = WriteCapture((0, 1, 10), (0, 2, 10), (0, 3, 10));
        using var backend = Create(path, rate: 10);
        backend.Open();
        Start(backend);

        await TestWait.UntilAsync(() => _frames.Count == 1, "primeiro pacote");
        await Task.Delay(50, TestContext.Current.CancellationToken);
        Assert.Single(_frames);

        _time.Advance(TimeSpan.FromMilliseconds(100));
        await TestWait.UntilAsync(() => _frames.Count == 2, "segundo pacote");
        _time.Advance(TimeSpan.FromMilliseconds(100));
        await TestWait.UntilAsync(() => _frames.Count == 3, "terceiro pacote");
        Assert.Null(await _stopped.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Loop_RepeatsUntilStopped()
    {
        var path = WriteCapture((0, 1, 10), (0, 2, 10));
        using var backend = Create(path, loop: true);
        backend.Open();
        Start(backend);

        await TestWait.UntilAsync(() => _frames.Count >= 6, "três voltas");
        backend.Stop();
        var count = _frames.Count;
        await Task.Delay(50, TestContext.Current.CancellationToken);

        Assert.Equal(count, _frames.Count);
        Assert.False(_stopped.Task.IsCompleted); // Parada solicitada não é notificada como término da origem.
    }

    [Fact]
    public async Task EmptyFile_StopsWithError_InsteadOfLoopingForever()
    {
        var path = WriteCapture();
        using var backend = Create(path, loop: true);
        backend.Open();
        Start(backend);

        var error = await _stopped.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);

        Assert.Equal(CaptureErrorKind.InvalidSourceFile, error?.Kind);
        Assert.Empty(_frames);
    }

    [Fact]
    public async Task TruncatedFile_DeliversValidPackets_ThenReportsError()
    {
        var path = WriteCapture((0, 1, 10), (0, 2, 10));
        var bytes = await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken);
        await File.WriteAllBytesAsync(path, bytes[..^10], TestContext.Current.CancellationToken);
        using var backend = Create(path);
        backend.Open();
        Start(backend);

        var error = await _stopped.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);

        Assert.Equal(CaptureErrorKind.InvalidSourceFile, error?.Kind);
        Assert.Single(_frames);
    }

    [Fact]
    public void Open_RejectsMissingFile()
    {
        using var backend = Create(Path.Combine(_directory, "inexistente.pcap"));

        var ex = Assert.Throws<CaptureException>(backend.Open);

        Assert.Equal(CaptureErrorKind.InvalidSourceFile, ex.Error.Kind);
    }

    [Fact]
    public void Open_RejectsNonCaptureFile()
    {
        var path = Path.Combine(_directory, "texto.pcap");
        File.WriteAllText(path, "isto não é uma captura");
        using var backend = Create(path);

        var ex = Assert.Throws<CaptureException>(backend.Open);

        Assert.Equal(CaptureErrorKind.InvalidSourceFile, ex.Error.Kind);
        Assert.Contains("texto.pcap", ex.Error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-5)]
    [InlineData(double.NaN)]
    public void Open_RejectsInvalidRate(double rate)
    {
        var path = WriteCapture((0, 1, 10));
        using var backend = Create(path, rate: rate);

        Assert.Throws<CaptureException>(backend.Open);
    }

    [Fact]
    public void SourceName_DescribesTheFile()
    {
        using var backend = Create(Path.Combine(_directory, "exemplo.pcapng"));

        Assert.Equal("exemplo.pcapng", backend.SourceName);
    }
}
