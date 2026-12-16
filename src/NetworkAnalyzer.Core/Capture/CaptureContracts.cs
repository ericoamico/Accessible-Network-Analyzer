using System.Threading.Channels;
using NetworkAnalyzer.Core.Filtering;
using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.Core.Capture;

public interface ICaptureDeviceProvider
{
    /// <summary>Verifica a presença e a configuração do driver de captura.</summary>
    CaptureEnvironmentStatus GetEnvironmentStatus();

    Task<IReadOnlyList<NetworkInterfaceInfo>> GetInterfacesAsync(CancellationToken cancellationToken);
}

/// <summary>
/// Sessão de captura ao vivo. Produz <see cref="RawFrame"/> em um canal limitado; a thread do driver
/// nunca bloqueia: se o canal estiver cheio, o pacote é descartado e contado em
/// <see cref="CaptureStatistics.DroppedByApplication"/>.
/// </summary>
public interface ICaptureSession : IAsyncDisposable
{
    CaptureState State { get; }

    /// <summary>Erro que levou ao estado <see cref="CaptureState.Faulted"/>; nulo nos demais estados.</summary>
    CaptureError? Error { get; }

    /// <summary>Descrição da origem para o usuário (nome da interface ou do arquivo reproduzido).</summary>
    string SourceName { get; }

    /// <summary>Frames capturados. O consumidor é responsável por liberar cada <see cref="RawFrame"/>.</summary>
    ChannelReader<RawFrame> Frames { get; }

    /// <summary>Abre a origem e começa a produzir frames. Lança <see cref="CaptureException"/> em caso de falha.</summary>
    Task StartAsync(CancellationToken cancellationToken);

    /// <summary>Mantém a interface aberta, mas descarta (e conta) os pacotes recebidos até <see cref="Resume"/>.</summary>
    void Pause();

    void Resume();

    /// <summary>Encerra a captura e completa o canal <see cref="Frames"/>.</summary>
    Task StopAsync(CancellationToken cancellationToken);

    /// <summary>Snapshot barato, consultável a qualquer momento.</summary>
    CaptureStatistics GetStatistics();

    event EventHandler<CaptureStateChangedEventArgs>? StateChanged;
}

public interface ICaptureSessionFactory
{
    /// <summary>Sessão de captura ao vivo em uma interface de rede.</summary>
    ICaptureSession Create(CaptureOptions options);

    /// <summary>Sessão que reproduz um arquivo de captura (ver <see cref="ReplayOptions"/>).</summary>
    ICaptureSession CreateReplay(ReplayOptions options);
}

/// <summary>Valida filtros de captura (BPF) antes de iniciar a captura.</summary>
public interface ICaptureFilterValidator
{
    FilterValidationResult Validate(string expression, LinkType linkType);
}
