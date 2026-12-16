using System.Collections.Concurrent;
using System.Diagnostics;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Storage;
using NetworkAnalyzer.Core.Workspace;
using NetworkAnalyzer.Infrastructure.Workspace;
using NetworkAnalyzer.Storage.PacketStore;

namespace NetworkAnalyzer.Infrastructure.Tests.Workspace;

public sealed class CaptureWorkspaceTests : IAsyncDisposable
{
    private readonly FakeSessionFactory _sessions = new();
    private readonly MemoryStoreFactory _stores = new();
    private readonly FakeTimeProvider _time = new();
    private readonly ConcurrentQueue<WorkspaceSnapshot> _snapshots = new();
    private readonly CaptureWorkspace _workspace;

    public CaptureWorkspaceTests()
    {
        _workspace = Create(_stores);
    }

    private CaptureWorkspace Create(IPacketStoreFactory stores)
    {
        var workspace = new CaptureWorkspace(_sessions, stores, _time, NullLogger<CaptureWorkspace>.Instance);
        workspace.SnapshotPublished += (_, s) => _snapshots.Enqueue(s);
        return workspace;
    }

    public ValueTask DisposeAsync() => _workspace.DisposeAsync();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static CaptureOptions Live(string id = "eth0") => new() { InterfaceId = id, DisplayName = "Ethernet" };

    private FakeSession Enqueue(string name = "Ethernet")
    {
        var session = new FakeSession(name);
        _sessions.Next.Enqueue(session);
        return session;
    }

    [Fact]
    public void InitialState_IsEmpty()
    {
        Assert.Same(WorkspaceSnapshot.Empty, _workspace.Current);
        Assert.Equal(0, _workspace.Packets.Count);
    }

    [Fact]
    public async Task Start_PublishesNewGeneration_AndIngestsFrames()
    {
        var session = Enqueue();

        await _workspace.StartLiveCaptureAsync(Live(), Ct);
        session.Emit(10);

        await TestWait.UntilAsync(() => _workspace.Packets.Count == 10, "10 pacotes armazenados");
        Assert.Equal(1, _workspace.Current.Generation);
        Assert.Equal(WorkspaceSource.LiveCapture, _workspace.Current.Source);
        Assert.Equal("Ethernet", _workspace.Current.SourceName);
        Assert.Equal(CaptureState.Running, _workspace.Current.CaptureState);
        Assert.True(_workspace.Current.IsCapturing);
        Assert.Equal(_stores.Created[0], _workspace.Packets);
    }

    [Fact]
    public async Task Snapshots_ArePublishedPeriodically_NotPerPacket()
    {
        var session = Enqueue();
        await _workspace.StartLiveCaptureAsync(Live(), Ct);
        var afterStart = _snapshots.Count;

        session.Emit(5000);
        await TestWait.UntilAsync(() => _workspace.Packets.Count == 5000, "5000 pacotes armazenados");
        Assert.Equal(afterStart, _snapshots.Count); // Sem avanço do relógio, nenhum snapshot por pacote.

        _time.Advance(CaptureWorkspace.SnapshotInterval);
        await TestWait.UntilAsync(() => _snapshots.Count > afterStart, "snapshot periódico");
        Assert.Equal(5000, _snapshots.Last().TotalPackets);
        Assert.Equal(5000, _snapshots.Last().CaptureStatistics.PacketsReceived);
    }

    [Fact]
    public async Task Stop_WaitsForAllFramesToBeStored()
    {
        var session = Enqueue();
        await _workspace.StartLiveCaptureAsync(Live(), Ct);
        session.Emit(20_000);

        await _workspace.StopCaptureAsync(Ct);

        Assert.Equal(20_000, _workspace.Packets.Count);
        Assert.Equal(CaptureState.Stopped, _workspace.Current.CaptureState);
        Assert.Equal(20_000, _workspace.Current.TotalPackets);
        Assert.False(_workspace.Current.IsCapturing);
    }

    [Fact]
    public async Task PauseAndResume_AreForwarded_AndPublished()
    {
        Enqueue();
        await _workspace.StartLiveCaptureAsync(Live(), Ct);

        _workspace.PauseCapture();
        Assert.Equal(CaptureState.Paused, _workspace.Current.CaptureState);

        _workspace.ResumeCapture();
        Assert.Equal(CaptureState.Running, _workspace.Current.CaptureState);
    }

    [Fact]
    public async Task SessionFault_IsReported_AfterPendingFramesAreStored()
    {
        var session = Enqueue();
        await _workspace.StartLiveCaptureAsync(Live(), Ct);
        session.Emit(3);
        var error = new CaptureError(CaptureErrorKind.InterfaceUnavailable, "Interface desconectada.");

        session.Fail(error);

        await TestWait.UntilAsync(() => _workspace.Current.CaptureState == CaptureState.Faulted, "estado de falha");
        Assert.Same(error, _workspace.Current.Error);
        Assert.Equal(3, _workspace.Current.TotalPackets);
    }

    [Fact]
    public async Task StorageFailure_StopsCapture_AndReportsStorageError()
    {
        _stores.Next.Enqueue(new MemoryStore { FailAfter = 5 });
        var session = Enqueue();
        await _workspace.StartLiveCaptureAsync(Live(), Ct);

        session.Emit(10);

        await TestWait.UntilAsync(() => _workspace.Current.CaptureState == CaptureState.Faulted, "falha de armazenamento");
        Assert.Equal(CaptureErrorKind.StorageFailure, _workspace.Current.Error?.Kind);
        Assert.Equal(5, _workspace.Packets.Count); // O que foi gravado continua disponível.
        Assert.Equal(CaptureState.Stopped, session.State);
        Assert.False(session.Frames.TryRead(out _)); // Frames restantes liberados.
    }

    [Fact]
    public async Task FailedStart_KeepsPreviousCaptureVisible()
    {
        var first = Enqueue();
        await _workspace.StartLiveCaptureAsync(Live(), Ct);
        first.Emit(4);
        await TestWait.UntilAsync(() => _workspace.Packets.Count == 4, "primeira captura");
        var failing = new FakeSession("Wi-Fi")
        {
            StartFailure = new CaptureException(new CaptureError(CaptureErrorKind.InsufficientPrivileges, "Sem permissão.")),
        };
        _sessions.Next.Enqueue(failing);

        await Assert.ThrowsAsync<CaptureException>(() => _workspace.StartLiveCaptureAsync(Live("wlan0"), Ct));

        Assert.Equal(1, _workspace.Current.Generation);
        Assert.Equal(CaptureState.Stopped, _workspace.Current.CaptureState); // A anterior foi parada antes da tentativa.
        Assert.Equal(4, _workspace.Packets.Count);
        Assert.True(failing.Disposed);
    }

    [Fact]
    public async Task StoreCreationFailure_IsTranslated_AndSessionDisposed()
    {
        _stores.Failure = new IOException("Disco cheio.");
        var session = Enqueue();

        var ex = await Assert.ThrowsAsync<CaptureException>(() => _workspace.StartLiveCaptureAsync(Live(), Ct));

        Assert.Equal(CaptureErrorKind.StorageFailure, ex.Error.Kind);
        Assert.True(session.Disposed);
        Assert.Same(WorkspaceSnapshot.Empty, _workspace.Current);
    }

    [Fact]
    public async Task NewCapture_RetiresPreviousStore_UntilTheNextOne()
    {
        Enqueue();
        Enqueue();
        Enqueue();
        await _workspace.StartLiveCaptureAsync(Live(), Ct);
        await _workspace.StartReplayAsync(new ReplayOptions { FilePath = "a.pcap" }, Ct);

        Assert.Equal(2, _workspace.Current.Generation);
        Assert.Equal(WorkspaceSource.Replay, _workspace.Current.Source);
        Assert.False(_stores.Created[0].Disposed); // Ainda pode estar sendo lido pela interface.

        await _workspace.StartLiveCaptureAsync(Live(), Ct);

        Assert.True(_stores.Created[0].Disposed);
        Assert.False(_stores.Created[1].Disposed);
        Assert.Equal(3, _workspace.Current.Generation);
    }

    [Fact]
    public async Task StaleSessions_DoNotPublish()
    {
        var first = Enqueue();
        Enqueue();
        await _workspace.StartLiveCaptureAsync(Live(), Ct);
        await _workspace.StartLiveCaptureAsync(Live(), Ct);
        var count = _snapshots.Count;

        first.Resume(); // Evento tardio da sessão anterior.

        Assert.Equal(count, _snapshots.Count);
        Assert.Equal(2, _workspace.Current.Generation);
    }

    [Fact]
    public async Task Dispose_StopsAndReleasesEverything()
    {
        var session = Enqueue();
        var workspace = Create(_stores);
        await workspace.StartLiveCaptureAsync(Live(), Ct);

        await workspace.DisposeAsync();

        Assert.True(session.Disposed);
        Assert.True(_stores.Created[0].Disposed);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => workspace.StartLiveCaptureAsync(Live(), Ct));
    }

    [Fact]
    [Trait("Category", "Load")]
    public async Task Load_200kFrames_ThroughRealSpillStore()
    {
        var directory = Directory.CreateTempSubdirectory("ana-load-").FullName;
        try
        {
            var factory = new DirectoryStoreFactory(directory);
            await using var workspace = Create(factory);
            var session = Enqueue();
            await workspace.StartLiveCaptureAsync(Live(), Ct);

            var stopwatch = Stopwatch.StartNew();
            session.Emit(200_000, length: 200);
            await workspace.StopCaptureAsync(Ct);
            stopwatch.Stop();

            Assert.Equal(200_000, workspace.Packets.Count);
            Assert.Equal(200_000, workspace.Packets.GetRecord(199_999).FrameNumber);
            var buffer = new byte[256];
            Assert.Equal(200, workspace.Packets.ReadFrame(123_456, buffer));
            Assert.Equal((byte)(123_456 % 256), buffer[0]);
            TestContext.Current.SendDiagnosticMessage($"200 mil frames armazenados em {stopwatch.ElapsedMilliseconds} ms.");
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(30), $"Ingestão lenta demais: {stopwatch.Elapsed}.");
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private sealed class DirectoryStoreFactory(string directory) : IPacketStoreFactory
    {
        public IWritablePacketStore CreateSpillStore(string sourceName) =>
            new SpillPacketStore(
                Path.Combine(directory, $"{Guid.NewGuid():N}.pcapng"),
                sourceName,
                "testes",
                NullLogger<SpillPacketStore>.Instance);
    }
}
