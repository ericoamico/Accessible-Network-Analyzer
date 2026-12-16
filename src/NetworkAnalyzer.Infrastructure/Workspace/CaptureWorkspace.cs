using Microsoft.Extensions.Logging;
using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Storage;
using NetworkAnalyzer.Core.Workspace;

namespace NetworkAnalyzer.Infrastructure.Workspace;

/// <summary>
/// Orquestra a captura: inicia a sessão, ingere os frames no armazenamento em lotes e publica snapshots coalescidos.
/// </summary>
/// <remarks>
/// <para>
/// Ingestão: uma tarefa drena o canal da sessão em lotes de até <see cref="MaxBatchSize"/> frames; cada lote termina com
/// <see cref="IWritablePacketStore.Flush"/>, que publica os registros para leitores concorrentes (a interface).
/// </para>
/// <para>
/// Publicação: snapshots a cada <see cref="SnapshotInterval"/> enquanto a captura está ativa e a cada mudança de estado,
/// nunca por pacote. <see cref="SnapshotPublished"/> é disparado em threads do pool, em ordem; os assinantes devem
/// apenas encaminhar o snapshot (p.ex. ao dispatcher), sem chamar operações da área de trabalho.
/// </para>
/// <para>
/// O armazenamento de uma captura substituída é mantido até a captura seguinte, porque a interface pode ainda estar
/// lendo dele enquanto processa o snapshot da nova geração.
/// </para>
/// </remarks>
public sealed class CaptureWorkspace : ICaptureWorkspace, IDisposable
{
    public static readonly TimeSpan SnapshotInterval = TimeSpan.FromMilliseconds(250);

    internal const int MaxBatchSize = 4096;

    private readonly ICaptureSessionFactory _sessionFactory;
    private readonly IPacketStoreFactory _storeFactory;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<CaptureWorkspace> _logger;
    private readonly SemaphoreSlim _operations = new(1, 1);
    private readonly Lock _publishLock = new();
    private readonly CancellationTokenSource _disposal = new();

    private ActiveCapture? _active;
    private IPacketStore _packets = EmptyPacketStore.Instance;
    private IPacketStore? _retired;
    private volatile WorkspaceSnapshot _current = WorkspaceSnapshot.Empty;
    private int _generation;
    private bool _disposed;

    public CaptureWorkspace(
        ICaptureSessionFactory sessionFactory,
        IPacketStoreFactory storeFactory,
        TimeProvider timeProvider,
        ILogger<CaptureWorkspace> logger)
    {
        ArgumentNullException.ThrowIfNull(sessionFactory);
        ArgumentNullException.ThrowIfNull(storeFactory);
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentNullException.ThrowIfNull(logger);
        _sessionFactory = sessionFactory;
        _storeFactory = storeFactory;
        _timeProvider = timeProvider;
        _logger = logger;
    }

    public WorkspaceSnapshot Current => _current;

    public IPacketStore Packets => Volatile.Read(ref _packets);

    public event EventHandler<WorkspaceSnapshot>? SnapshotPublished;

    public Task StartLiveCaptureAsync(CaptureOptions options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        return StartAsync(WorkspaceSource.LiveCapture, () => _sessionFactory.Create(options), cancellationToken);
    }

    public Task StartReplayAsync(ReplayOptions options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        return StartAsync(WorkspaceSource.Replay, () => _sessionFactory.CreateReplay(options), cancellationToken);
    }

    public void PauseCapture() => Volatile.Read(ref _active)?.Session.Pause();

    public void ResumeCapture() => Volatile.Read(ref _active)?.Session.Resume();

    public async Task StopCaptureAsync(CancellationToken cancellationToken)
    {
        await _operations.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_active is { } capture)
            {
                await StopAsync(capture).ConfigureAwait(false);
            }
        }
        finally
        {
            _operations.Release();
        }
    }

    /// <summary>
    /// Liberação síncrona, para contêineres de injeção de dependência liberados de forma síncrona.
    /// Seguro na thread da interface: as continuações internas não dependem do contexto de sincronização.
    /// </summary>
    public void Dispose() => Task.Run(() => DisposeAsync().AsTask()).GetAwaiter().GetResult();

    public async ValueTask DisposeAsync()
    {
        await _operations.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            if (_active is { } capture)
            {
                await StopAsync(capture).ConfigureAwait(false);
                await capture.Session.DisposeAsync().ConfigureAwait(false);
            }

            await _disposal.CancelAsync().ConfigureAwait(false);
            await _packets.DisposeAsync().ConfigureAwait(false);
            if (_retired is not null)
            {
                await _retired.DisposeAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            _operations.Release();
        }
    }

    private async Task StartAsync(WorkspaceSource source, Func<ICaptureSession> createSession, CancellationToken cancellationToken)
    {
        await _operations.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            // A captura anterior é parada (seus pacotes continuam disponíveis) antes de abrir a nova origem.
            // Se a nova origem falhar, a captura anterior permanece visível.
            var previous = _active;
            if (previous is not null)
            {
                await StopAsync(previous).ConfigureAwait(false);
            }

            var session = createSession();
            try
            {
                await session.StartAsync(cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                await session.DisposeAsync().ConfigureAwait(false);
                throw;
            }

            IWritablePacketStore store;
            try
            {
                store = _storeFactory.CreateSpillStore(session.SourceName);
            }
            catch (Exception ex)
            {
                await session.DisposeAsync().ConfigureAwait(false);
                var error = StorageError(ex);
                _logger.LogError(ex, "Falha ao criar o armazenamento da captura.");
                throw new CaptureException(error, ex);
            }

            var capture = new ActiveCapture(++_generation, source, session, store);
            var toDispose = _retired;
            _retired = _packets is EmptyPacketStore ? null : _packets;
            Volatile.Write(ref _packets, store);
            Volatile.Write(ref _active, capture);

            session.StateChanged += (_, _) => Publish(capture);
            capture.Ingestion = Task.Run(() => IngestAsync(capture), CancellationToken.None);
            // O temporizador é criado aqui, e não dentro da tarefa, para que nenhum intervalo seja perdido.
            var timer = new PeriodicTimer(SnapshotInterval, _timeProvider);
            _ = Task.Run(() => PublishPeriodicallyAsync(capture, timer), CancellationToken.None);
            Publish(capture);

            if (previous is not null)
            {
                await previous.Session.DisposeAsync().ConfigureAwait(false);
            }

            if (toDispose is not null)
            {
                await toDispose.DisposeAsync().ConfigureAwait(false);
            }

            _logger.LogInformation("Captura {Generation} iniciada: {Source} ({Kind}).", capture.Generation, session.SourceName, source);
        }
        finally
        {
            _operations.Release();
        }
    }

    /// <summary>Para a sessão e aguarda a gravação de todos os frames já recebidos.</summary>
    private async Task StopAsync(ActiveCapture capture)
    {
        try
        {
            await capture.Session.StopAsync(CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Falha ao parar a sessão de captura.");
        }

        if (capture.Ingestion is { } ingestion)
        {
            await ingestion.ConfigureAwait(false);
        }

        Publish(capture);
    }

    private async Task IngestAsync(ActiveCapture capture)
    {
        var reader = capture.Session.Frames;
        try
        {
            while (await reader.WaitToReadAsync().ConfigureAwait(false))
            {
                var count = 0;
                while (count < MaxBatchSize && reader.TryRead(out var frame))
                {
                    using (frame)
                    {
                        capture.Store.Append(frame);
                    }

                    count++;
                }

                capture.Store.Flush();
            }
        }
        catch (Exception ex)
        {
            capture.StorageError = StorageError(ex);
            _logger.LogError(ex, "Falha ao gravar pacotes da captura {Generation}; a captura será interrompida.", capture.Generation);
            await StopAfterStorageFailureAsync(capture).ConfigureAwait(false);
        }
        finally
        {
            capture.IngestionCompleted = true;
            Publish(capture);
        }
    }

    private async Task StopAfterStorageFailureAsync(ActiveCapture capture)
    {
        try
        {
            capture.Store.Flush(); // Publica o que já foi gravado com sucesso, se possível.
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Falha ao publicar os pacotes pendentes após erro de armazenamento.");
        }

        try
        {
            await capture.Session.StopAsync(CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Falha ao parar a sessão após erro de armazenamento.");
        }

        while (capture.Session.Frames.TryRead(out var frame))
        {
            frame.Dispose();
        }
    }

    private async Task PublishPeriodicallyAsync(ActiveCapture capture, PeriodicTimer timer)
    {
        using var ownedTimer = timer;
        try
        {
            while (await timer.WaitForNextTickAsync(_disposal.Token).ConfigureAwait(false))
            {
                if (capture.IngestionCompleted || !ReferenceEquals(Volatile.Read(ref _active), capture))
                {
                    return;
                }

                Publish(capture);
            }
        }
        catch (OperationCanceledException)
        {
            // Área de trabalho liberada.
        }
    }

    private void Publish(ActiveCapture capture)
    {
        lock (_publishLock)
        {
            if (!ReferenceEquals(Volatile.Read(ref _active), capture))
            {
                return; // Snapshot de uma captura já substituída.
            }

            var snapshot = BuildSnapshot(capture);
            _current = snapshot;
            try
            {
                SnapshotPublished?.Invoke(this, snapshot);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Assinante de snapshots lançou uma exceção.");
            }
        }
    }

    private static WorkspaceSnapshot BuildSnapshot(ActiveCapture capture)
    {
        var session = capture.Session;
        var sessionState = session.State;
        var ingestionCompleted = capture.IngestionCompleted;
        var storageError = capture.StorageError;

        // "Parado" só é informado quando todos os pacotes recebidos já estão no armazenamento.
        var state = (sessionState, storageError) switch
        {
            (_, not null) => ingestionCompleted ? CaptureState.Faulted : CaptureState.Stopping,
            (CaptureState.Stopped or CaptureState.Faulted, _) when !ingestionCompleted => CaptureState.Stopping,
            _ => sessionState,
        };

        return new WorkspaceSnapshot(
            capture.Generation,
            capture.Source,
            session.SourceName,
            state,
            capture.Store.Count,
            session.GetStatistics(),
            storageError ?? (state == CaptureState.Faulted ? session.Error : null));
    }

    private static CaptureError StorageError(Exception ex) =>
        ex is IOException or UnauthorizedAccessException
            ? new CaptureError(
                CaptureErrorKind.StorageFailure,
                $"Não foi possível gravar os pacotes capturados: {ex.Message}",
                "Verifique se há espaço livre em disco na pasta temporária do aplicativo.",
                ex.ToString())
            : new CaptureError(
                CaptureErrorKind.Unexpected,
                $"Falha inesperada ao gravar os pacotes capturados: {ex.Message}",
                null,
                ex.ToString());

    private sealed class ActiveCapture(int generation, WorkspaceSource source, ICaptureSession session, IWritablePacketStore store)
    {
        private volatile CaptureError? _storageError;
        private volatile bool _ingestionCompleted;

        public int Generation { get; } = generation;

        public WorkspaceSource Source { get; } = source;

        public ICaptureSession Session { get; } = session;

        public IWritablePacketStore Store { get; } = store;

        public Task? Ingestion { get; set; }

        public CaptureError? StorageError
        {
            get => _storageError;
            set => _storageError = value;
        }

        public bool IngestionCompleted
        {
            get => _ingestionCompleted;
            set => _ingestionCompleted = value;
        }
    }
}
