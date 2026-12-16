using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using NetworkAnalyzer.Capture.Sessions;
using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.Capture.Tests.Sessions;

public class CaptureSessionTests
{
    private readonly FakeCaptureBackend _backend = new();
    private readonly FakeTimeProvider _time = new();

    private CaptureSession CreateSession(int capacity = 16) => new(_backend, capacity, _time, NullLogger.Instance);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Start_OpensBackend_AndTransitionsToRunning()
    {
        await using var session = CreateSession();
        var states = new List<CaptureState>();
        session.StateChanged += (_, e) => states.Add(e.Current);

        await session.StartAsync(Ct);

        Assert.True(_backend.Opened);
        Assert.True(_backend.Started);
        Assert.Equal(CaptureState.Running, session.State);
        Assert.Equal([CaptureState.Starting, CaptureState.Running], states);
    }

    [Fact]
    public async Task Frames_AreCopiedIntoTheChannel_WithCountersUpdated()
    {
        await using var session = CreateSession();
        await session.StartAsync(Ct);

        _backend.Emit(60);
        _backend.Emit(100, originalLength: 1500);

        Assert.True(session.Frames.TryRead(out var first));
        Assert.True(session.Frames.TryRead(out var second));
        using (first)
        using (second)
        {
            Assert.Equal(60, first.AsView(1).CapturedLength);
            Assert.Equal(1500, second.AsView(2).OriginalLength);
            Assert.Equal(100, second.AsView(2).CapturedLength);
            Assert.Equal(LinkType.Ethernet, first.LinkType);
        }

        var stats = session.GetStatistics();
        Assert.Equal(2, stats.PacketsReceived);
        Assert.Equal(60 + 1500, stats.BytesReceived);
        Assert.Equal(0, stats.DroppedByApplication);
    }

    [Fact]
    public async Task FullChannel_DropsAndCounts_WithoutBlocking()
    {
        await using var session = CreateSession(capacity: 2);
        await session.StartAsync(Ct);

        for (var i = 0; i < 5; i++)
        {
            _backend.Emit(10);
        }

        var stats = session.GetStatistics();
        Assert.Equal(5, stats.PacketsReceived);
        Assert.Equal(3, stats.DroppedByApplication);
    }

    [Fact]
    public async Task Pause_KeepsReading_ButDiscardsAndCounts()
    {
        await using var session = CreateSession();
        await session.StartAsync(Ct);

        session.Pause();
        Assert.Equal(CaptureState.Paused, session.State);
        _backend.Emit(10);
        _backend.Emit(10);
        Assert.False(session.Frames.TryRead(out _));

        session.Resume();
        Assert.Equal(CaptureState.Running, session.State);
        _backend.Emit(10);
        Assert.True(session.Frames.TryRead(out var frame));
        frame.Dispose();

        var stats = session.GetStatistics();
        Assert.Equal(3, stats.PacketsReceived);
        Assert.Equal(2, stats.IgnoredWhilePaused);
    }

    [Fact]
    public async Task Stop_CompletesChannel_AfterDeliveringPendingFrames()
    {
        await using var session = CreateSession();
        await session.StartAsync(Ct);
        _backend.Emit(10);

        await session.StopAsync(Ct);

        Assert.Equal(CaptureState.Stopped, session.State);
        Assert.Equal(1, _backend.StopCalls);
        var frames = new List<RawFrame>();
        await foreach (var frame in session.Frames.ReadAllAsync(Ct))
        {
            frames.Add(frame);
            frame.Dispose();
        }

        Assert.Single(frames);
    }

    [Fact]
    public async Task OpenFailure_WithCaptureException_FaultsAndRethrows()
    {
        var error = new CaptureError(CaptureErrorKind.InsufficientPrivileges, "Sem permissão.");
        _backend.OpenFailure = new CaptureException(error);
        await using var session = CreateSession();
        CaptureStateChangedEventArgs? last = null;
        session.StateChanged += (_, e) => last = e;

        var thrown = await Assert.ThrowsAsync<CaptureException>(() => session.StartAsync(Ct));

        Assert.Same(error, thrown.Error);
        Assert.Equal(CaptureState.Faulted, session.State);
        Assert.Same(error, last?.Error);
        Assert.True(session.Frames.Completion.IsCompleted);
    }

    [Fact]
    public async Task OpenFailure_WithUnexpectedException_IsTranslated()
    {
        _backend.OpenFailure = new InvalidOperationException("falha interna");
        await using var session = CreateSession();

        var thrown = await Assert.ThrowsAsync<CaptureException>(() => session.StartAsync(Ct));

        Assert.Equal(CaptureErrorKind.Unexpected, thrown.Error.Kind);
        Assert.Contains("falha interna", thrown.Error.Message, StringComparison.Ordinal);
        Assert.Equal(CaptureState.Faulted, session.State);
    }

    [Fact]
    public async Task BackendError_FaultsSession_AndCompletesChannel()
    {
        await using var session = CreateSession();
        await session.StartAsync(Ct);
        var error = new CaptureError(CaptureErrorKind.InterfaceUnavailable, "Interface desconectada.");

        _backend.SimulateStop(error);

        Assert.Equal(CaptureState.Faulted, session.State);
        Assert.Same(error, session.Error);
        Assert.True(session.Frames.Completion.IsCompleted);
    }

    [Fact]
    public async Task BackendEnd_WithoutError_StopsSession()
    {
        await using var session = CreateSession();
        await session.StartAsync(Ct);

        _backend.SimulateStop(null);

        Assert.Equal(CaptureState.Stopped, session.State);
        Assert.Null(session.Error);
    }

    [Fact]
    public async Task StartTwice_Throws()
    {
        await using var session = CreateSession();
        await session.StartAsync(Ct);

        await Assert.ThrowsAsync<InvalidOperationException>(() => session.StartAsync(Ct));
    }

    [Fact]
    public async Task Statistics_IncludeKernelCounters_AndElapsedTime_FrozenAfterStop()
    {
        _backend.Kernel = new KernelStatistics(100, 7, 2);
        await using var session = CreateSession();
        await session.StartAsync(Ct);
        _time.Advance(TimeSpan.FromSeconds(3));

        var running = session.GetStatistics();
        Assert.Equal(7, running.DroppedByKernel);
        Assert.Equal(2, running.DroppedByInterface);
        Assert.Equal(TimeSpan.FromSeconds(3), running.Elapsed);

        await session.StopAsync(Ct);
        _time.Advance(TimeSpan.FromSeconds(10));
        var stopped = session.GetStatistics();
        Assert.Equal(TimeSpan.FromSeconds(3), stopped.Elapsed);
        Assert.Equal(7, stopped.DroppedByKernel);
    }

    [Fact]
    public async Task StatisticsBeforeStart_AreEmpty_WithUnknownKernelCounters()
    {
        await using var session = CreateSession();

        var stats = session.GetStatistics();

        Assert.Equal(0, stats.PacketsReceived);
        Assert.Null(stats.DroppedByKernel);
        Assert.Equal(TimeSpan.Zero, stats.Elapsed);
    }

    [Fact]
    public async Task Dispose_StopsRunningSession_AndDisposesBackend()
    {
        var session = CreateSession();
        await session.StartAsync(Ct);
        _backend.Emit(10);

        await session.DisposeAsync();

        Assert.Equal(1, _backend.StopCalls);
        Assert.True(_backend.Disposed);
        Assert.False(session.Frames.TryRead(out _));
    }
}
