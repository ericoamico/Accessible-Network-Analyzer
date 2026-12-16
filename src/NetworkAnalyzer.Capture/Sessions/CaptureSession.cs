using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.Capture.Sessions;

/// <summary>
/// Sessão de captura: máquina de estados, contadores e canal limitado entre a thread da origem e a ingestão.
/// A thread da origem nunca bloqueia: com o canal cheio, o pacote é descartado e contado.
/// </summary>
internal sealed class CaptureSession : ICaptureSession
{
    private readonly ICaptureBackend _backend;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger _logger;
    private readonly Channel<RawFrame> _channel;
    private readonly Lock _stateLock = new();

    private CaptureState _state = CaptureState.Idle;
    private volatile bool _paused;
    private long _received;
    private long _bytes;
    private long _droppedByApplication;
    private long _ignoredWhilePaused;
    private long _startTimestamp;
    private TimeSpan? _finalElapsed;
    private KernelStatistics? _lastKernelStatistics;
    private CaptureError? _error;

    public CaptureSession(ICaptureBackend backend, int channelCapacity, TimeProvider timeProvider, ILogger logger)
    {
        ArgumentNullException.ThrowIfNull(backend);
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentNullException.ThrowIfNull(logger);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(channelCapacity);
        _backend = backend;
        _timeProvider = timeProvider;
        _logger = logger;
        _channel = Channel.CreateBounded<RawFrame>(new BoundedChannelOptions(channelCapacity)
        {
            FullMode = BoundedChannelFullMode.Wait, // TryWrite retorna false quando cheio; nunca bloqueia.
            SingleReader = true,
            SingleWriter = false,
            AllowSynchronousContinuations = false,
        });
    }

    public CaptureState State
    {
        get
        {
            lock (_stateLock)
            {
                return _state;
            }
        }
    }

    public string SourceName => _backend.SourceName;

    public ChannelReader<RawFrame> Frames => _channel.Reader;

    /// <summary>Erro que levou ao estado <see cref="CaptureState.Faulted"/>.</summary>
    public CaptureError? Error => _error;

    public event EventHandler<CaptureStateChangedEventArgs>? StateChanged;

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        TransitionOrThrow(CaptureState.Idle, CaptureState.Starting);
        try
        {
            await Task.Run(_backend.Open, cancellationToken).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            _startTimestamp = _timeProvider.GetTimestamp();
            _backend.Start(OnFrame, OnBackendStopped);
            SetState(CaptureState.Running);
            _logger.LogInformation("Captura iniciada em {Source}.", SourceName);
        }
        catch (CaptureException ex)
        {
            Complete(CaptureState.Faulted, ex.Error);
            throw;
        }
        catch (OperationCanceledException)
        {
            SafeStopBackend();
            Complete(CaptureState.Stopped, null);
            throw;
        }
        catch (Exception ex)
        {
            var error = new CaptureError(
                CaptureErrorKind.Unexpected,
                $"Falha inesperada ao iniciar a captura: {ex.Message}",
                TechnicalDetails: ex.ToString());
            SafeStopBackend();
            Complete(CaptureState.Faulted, error);
            throw new CaptureException(error, ex);
        }
    }

    public void Pause()
    {
        lock (_stateLock)
        {
            if (_state != CaptureState.Running)
            {
                return;
            }

            _paused = true;
        }

        SetState(CaptureState.Paused);
    }

    public void Resume()
    {
        lock (_stateLock)
        {
            if (_state != CaptureState.Paused)
            {
                return;
            }

            _paused = false;
        }

        SetState(CaptureState.Running);
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        lock (_stateLock)
        {
            if (_state is CaptureState.Idle or CaptureState.Stopped or CaptureState.Faulted or CaptureState.Stopping)
            {
                if (_state == CaptureState.Idle)
                {
                    _channel.Writer.TryComplete();
                }

                return;
            }
        }

        SetState(CaptureState.Stopping);
        try
        {
            await Task.Run(_backend.Stop, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            Complete(CaptureState.Stopped, null);
        }

        _logger.LogInformation(
            "Captura em {Source} parada: {Received} recebidos, {Dropped} descartados pela aplicação, {Ignored} ignorados em pausa.",
            SourceName,
            Interlocked.Read(ref _received),
            Interlocked.Read(ref _droppedByApplication),
            Interlocked.Read(ref _ignoredWhilePaused));
    }

    public CaptureStatistics GetStatistics()
    {
        var kernel = RefreshKernelStatistics();
        var elapsed = _finalElapsed ?? (_startTimestamp == 0 ? TimeSpan.Zero : _timeProvider.GetElapsedTime(_startTimestamp));
        return new CaptureStatistics(
            Interlocked.Read(ref _received),
            Interlocked.Read(ref _bytes),
            kernel?.Dropped,
            kernel?.InterfaceDropped,
            Interlocked.Read(ref _droppedByApplication),
            Interlocked.Read(ref _ignoredWhilePaused),
            elapsed);
    }

    public async ValueTask DisposeAsync()
    {
        var state = State;
        if (state is CaptureState.Starting or CaptureState.Running or CaptureState.Paused)
        {
            try
            {
                await StopAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Falha ao parar a captura durante a liberação.");
            }
        }

        _channel.Writer.TryComplete();
        while (_channel.Reader.TryRead(out var frame))
        {
            frame.Dispose();
        }

        _backend.Dispose();
    }

    private void OnFrame(ReadOnlySpan<byte> data, PacketTimestamp timestamp, int originalLength, LinkType linkType, int interfaceId)
    {
        var wireLength = Math.Max(originalLength, data.Length);
        Interlocked.Increment(ref _received);
        Interlocked.Add(ref _bytes, wireLength);
        if (_paused)
        {
            Interlocked.Increment(ref _ignoredWhilePaused);
            return;
        }

        var frame = RawFrame.Create(data, timestamp, linkType, interfaceId, wireLength);
        if (!_channel.Writer.TryWrite(frame))
        {
            frame.Dispose();
            Interlocked.Increment(ref _droppedByApplication);
        }
    }

    private void OnBackendStopped(CaptureError? error)
    {
        lock (_stateLock)
        {
            if (_state is not (CaptureState.Running or CaptureState.Paused))
            {
                return; // Parada solicitada pelo usuário: StopAsync conclui o ciclo.
            }
        }

        if (error is null)
        {
            _logger.LogInformation("A origem {Source} terminou.", SourceName);
            Complete(CaptureState.Stopped, null);
        }
        else
        {
            _logger.LogError("A captura em {Source} falhou: {Message} {Details}", SourceName, error.Message, error.TechnicalDetails);
            Complete(CaptureState.Faulted, error);
        }
    }

    private KernelStatistics? RefreshKernelStatistics()
    {
        if (State is CaptureState.Running or CaptureState.Paused)
        {
            _lastKernelStatistics = SafeKernelStatistics() ?? _lastKernelStatistics;
        }

        return _lastKernelStatistics;
    }

    private KernelStatistics? SafeKernelStatistics()
    {
        try
        {
            return _backend.GetKernelStatistics();
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Estatísticas do driver indisponíveis no momento.");
            return null;
        }
    }

    private void SafeStopBackend()
    {
        try
        {
            _backend.Stop();
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Falha ao interromper a origem após erro de inicialização.");
        }
    }

    private void Complete(CaptureState finalState, CaptureError? error)
    {
        if (_startTimestamp != 0 && _finalElapsed is null)
        {
            _lastKernelStatistics = SafeKernelStatistics() ?? _lastKernelStatistics;
            _finalElapsed = _timeProvider.GetElapsedTime(_startTimestamp);
        }

        _error = error;
        _paused = false;
        _channel.Writer.TryComplete();
        SetState(finalState, error);
    }

    private void TransitionOrThrow(CaptureState expected, CaptureState next)
    {
        lock (_stateLock)
        {
            if (_state != expected)
            {
                throw new InvalidOperationException(
                    $"A sessão está no estado {_state}; esperado {expected}. Uma sessão só pode ser iniciada uma vez.");
            }
        }

        SetState(next);
    }

    private void SetState(CaptureState next, CaptureError? error = null)
    {
        CaptureState previous;
        lock (_stateLock)
        {
            previous = _state;
            if (previous == next || previous is CaptureState.Stopped or CaptureState.Faulted)
            {
                return;
            }

            _state = next;
        }

        StateChanged?.Invoke(this, new CaptureStateChangedEventArgs(previous, next, error));
    }
}
