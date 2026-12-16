using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Common;
using NetworkAnalyzer.Core.Filtering;
using NetworkAnalyzer.Core.Storage;

namespace NetworkAnalyzer.Core.Workspace;

public enum WorkspaceSource
{
    Empty,
    LiveCapture,
    File,
}

/// <summary>Estado agregado da área de trabalho, publicado de forma coalescida para a interface.</summary>
/// <param name="TotalPackets">Pacotes armazenados.</param>
/// <param name="DisplayedPackets">Pacotes visíveis com o filtro atual (igual ao total sem filtro).</param>
public sealed record WorkspaceSnapshot(
    WorkspaceSource Source,
    string? SourceName,
    CaptureState CaptureState,
    long TotalPackets,
    long DisplayedPackets,
    string? DisplayFilter,
    CaptureStatistics CaptureStatistics)
{
    public static WorkspaceSnapshot Empty { get; } =
        new(WorkspaceSource.Empty, null, CaptureState.Idle, 0, 0, null, CaptureStatistics.Empty);
}

/// <summary>
/// Orquestra captura, armazenamento, decodificação, análise e filtragem de uma captura aberta.
/// </summary>
public interface ICaptureWorkspace : IAsyncDisposable
{
    WorkspaceSnapshot Current { get; }

    IPacketStore Packets { get; }

    Task StartLiveCaptureAsync(CaptureOptions options, CancellationToken cancellationToken);

    Task OpenFileAsync(string path, IProgress<OperationProgress>? progress, CancellationToken cancellationToken);

    /// <summary>Aplica (ou remove, com <c>null</c>) um filtro de exibição em segundo plano.</summary>
    Task ApplyDisplayFilterAsync(IDisplayFilter? filter, IProgress<OperationProgress>? progress, CancellationToken cancellationToken);

    /// <summary>Publicado no máximo algumas vezes por segundo, nunca por pacote.</summary>
    event EventHandler<WorkspaceSnapshot>? SnapshotPublished;
}
