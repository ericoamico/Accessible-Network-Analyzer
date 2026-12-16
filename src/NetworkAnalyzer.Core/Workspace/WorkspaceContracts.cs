using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Storage;

namespace NetworkAnalyzer.Core.Workspace;

public enum WorkspaceSource
{
    Empty,
    LiveCapture,
    Replay,
}

/// <summary>Estado agregado da área de trabalho, publicado de forma coalescida para a interface.</summary>
/// <param name="Generation">Incrementado a cada nova captura; indica que <see cref="ICaptureWorkspace.Packets"/> mudou.</param>
/// <param name="SourceName">Nome da interface ou arquivo de origem.</param>
/// <param name="TotalPackets">Pacotes armazenados e visíveis em <see cref="ICaptureWorkspace.Packets"/>.</param>
/// <param name="Error">Erro que encerrou a captura, quando <see cref="CaptureState"/> é <see cref="Capture.CaptureState.Faulted"/>.</param>
public sealed record WorkspaceSnapshot(
    int Generation,
    WorkspaceSource Source,
    string? SourceName,
    CaptureState CaptureState,
    long TotalPackets,
    CaptureStatistics CaptureStatistics,
    CaptureError? Error)
{
    public static WorkspaceSnapshot Empty { get; } =
        new(0, WorkspaceSource.Empty, null, CaptureState.Idle, 0, CaptureStatistics.Empty, null);

    public bool IsCapturing => CaptureState is CaptureState.Starting or CaptureState.Running or CaptureState.Paused;

    /// <summary>Total de pacotes perdidos por qualquer motivo conhecido (kernel, interface, fila da aplicação).</summary>
    public long TotalDropped =>
        (CaptureStatistics.DroppedByKernel ?? 0) + (CaptureStatistics.DroppedByInterface ?? 0) + CaptureStatistics.DroppedByApplication;
}

/// <summary>
/// Orquestra a captura em andamento: sessão, armazenamento e publicação de estado.
/// Etapas futuras acrescentam decodificação, análise e filtros.
/// </summary>
public interface ICaptureWorkspace : IAsyncDisposable
{
    WorkspaceSnapshot Current { get; }

    /// <summary>Pacotes da captura atual. Substituído (nova <see cref="WorkspaceSnapshot.Generation"/>) a cada nova captura.</summary>
    IPacketStore Packets { get; }

    /// <summary>Inicia uma captura ao vivo, descartando a captura anterior. Lança <see cref="CaptureException"/> em caso de falha.</summary>
    Task StartLiveCaptureAsync(CaptureOptions options, CancellationToken cancellationToken);

    /// <summary>Inicia a reprodução de um arquivo, descartando a captura anterior.</summary>
    Task StartReplayAsync(ReplayOptions options, CancellationToken cancellationToken);

    void PauseCapture();

    void ResumeCapture();

    /// <summary>Para a captura e aguarda o armazenamento de todos os pacotes já recebidos.</summary>
    Task StopCaptureAsync(CancellationToken cancellationToken);

    /// <summary>Publicado no máximo algumas vezes por segundo (nunca por pacote) e a cada mudança de estado.</summary>
    event EventHandler<WorkspaceSnapshot>? SnapshotPublished;
}
