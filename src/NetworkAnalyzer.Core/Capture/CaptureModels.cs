using System.Net;
using System.Net.NetworkInformation;
using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.Core.Capture;

[Flags]
public enum InterfaceCapabilities
{
    None = 0,
    Loopback = 1 << 0,
    Up = 1 << 1,
    Running = 1 << 2,
    Wireless = 1 << 3,
}

/// <summary>Interface de rede disponível para captura.</summary>
/// <param name="Id">Identificador estável usado para abrir a captura (p.ex. <c>\Device\NPF_{GUID}</c>).</param>
/// <param name="FriendlyName">Nome amigável do Windows (p.ex. "Ethernet", "Wi-Fi").</param>
/// <param name="LinkType">Tipo de enlace, quando conhecido sem abrir a interface; nulo caso contrário.</param>
public sealed record NetworkInterfaceInfo(
    string Id,
    string FriendlyName,
    string Description,
    LinkType? LinkType,
    IReadOnlyList<IPAddress> Addresses,
    PhysicalAddress? MacAddress,
    InterfaceCapabilities Capabilities)
{
    public bool IsLoopback => Capabilities.HasFlag(InterfaceCapabilities.Loopback);

    public bool IsUp => Capabilities.HasFlag(InterfaceCapabilities.Up);
}

public sealed record CaptureOptions
{
    public const int DefaultSnapLength = 262_144;

    public required string InterfaceId { get; init; }

    /// <summary>Nome da interface apresentado ao usuário; nulo usa <see cref="InterfaceId"/>.</summary>
    public string? DisplayName { get; init; }

    /// <summary>Filtro de captura em sintaxe BPF/pcap-filter; nulo ou vazio captura tudo.</summary>
    public string? CaptureFilter { get; init; }

    public bool Promiscuous { get; init; } = true;

    /// <summary>Quantidade máxima de bytes capturados por pacote.</summary>
    public int SnapLength { get; init; } = DefaultSnapLength;

    /// <summary>Tamanho do buffer do kernel em bytes; nulo usa o padrão do driver.</summary>
    public int? KernelBufferBytes { get; init; }

    /// <summary>Entrega imediata de pacotes (menor latência, mais chamadas ao driver).</summary>
    public bool ImmediateMode { get; init; } = true;
}

public enum CaptureState
{
    Idle,
    Starting,
    Running,
    Paused,
    Stopping,
    Stopped,
    Faulted,
}

/// <summary>Snapshot das estatísticas de uma sessão de captura.</summary>
/// <param name="DroppedByKernel">Descartes informados pelo driver; nulo quando a infraestrutura não fornece.</param>
/// <param name="DroppedByInterface">Descartes informados pela interface; nulo quando a infraestrutura não fornece.</param>
/// <param name="DroppedByApplication">Pacotes descartados porque a fila interna da aplicação estava cheia.</param>
/// <param name="IgnoredWhilePaused">Pacotes recebidos e descartados enquanto a captura estava pausada.</param>
public sealed record CaptureStatistics(
    long PacketsReceived,
    long BytesReceived,
    long? DroppedByKernel,
    long? DroppedByInterface,
    long DroppedByApplication,
    long IgnoredWhilePaused,
    TimeSpan Elapsed)
{
    public static CaptureStatistics Empty { get; } = new(0, 0, null, null, 0, 0, TimeSpan.Zero);
}

public sealed class CaptureStateChangedEventArgs(CaptureState previous, CaptureState current, CaptureError? error = null) : EventArgs
{
    public CaptureState Previous { get; } = previous;

    public CaptureState Current { get; } = current;

    /// <summary>Preenchido quando <see cref="Current"/> é <see cref="CaptureState.Faulted"/>.</summary>
    public CaptureError? Error { get; } = error;
}

public enum CaptureErrorKind
{
    CaptureDriverMissing,
    InsufficientPrivileges,
    InterfaceNotFound,
    InterfaceUnavailable,
    InvalidCaptureFilter,
    /// <summary>Arquivo de reprodução ausente, ilegível ou inválido.</summary>
    InvalidSourceFile,
    /// <summary>Falha ao gravar os pacotes recebidos (p.ex. disco cheio).</summary>
    StorageFailure,
    Unexpected,
}

/// <summary>Erro de captura com mensagem compreensível e ação sugerida, pronto para ser apresentado e anunciado.</summary>
public sealed record CaptureError(CaptureErrorKind Kind, string Message, string? SuggestedAction = null, string? TechnicalDetails = null)
{
    /// <summary>Mensagem completa para exibição: descrição e, se houver, a ação sugerida.</summary>
    public string Describe() => SuggestedAction is null ? Message : $"{Message} {SuggestedAction}";
}

/// <summary>Falha ao iniciar ou manter uma captura, com o erro já traduzido para o usuário.</summary>
public sealed class CaptureException(CaptureError error, Exception? innerException = null)
    : Exception(error.Message, innerException)
{
    public CaptureError Error { get; } = error;
}

/// <summary>
/// Reprodução de um arquivo de captura como se fosse uma captura ao vivo. Ferramenta de teste de carga e de
/// acessibilidade: os pacotes recebem o horário do momento da reprodução, não o horário original.
/// </summary>
public sealed record ReplayOptions
{
    public required string FilePath { get; init; }

    /// <summary>Taxa fixa em pacotes por segundo; nulo reproduz com os intervalos originais do arquivo.</summary>
    public double? PacketsPerSecond { get; init; }

    /// <summary>Recomeça do início ao chegar ao fim do arquivo, até a captura ser parada.</summary>
    public bool Loop { get; init; }
}

public enum CaptureDriverState
{
    /// <summary>Driver de captura instalado e utilizável.</summary>
    Available,
    /// <summary>Npcap não encontrado.</summary>
    NotInstalled,
    /// <summary>Npcap instalado no modo "somente administradores" e o processo não está elevado.</summary>
    RequiresElevation,
    /// <summary>A plataforma atual não oferece captura ao vivo.</summary>
    UnsupportedPlatform,
}

/// <summary>Estado do ambiente de captura, com mensagem acessível para o usuário.</summary>
public sealed record CaptureEnvironmentStatus(
    CaptureDriverState State,
    string? DriverVersion,
    string Message,
    string? SuggestedAction)
{
    /// <summary>Página oficial de download do Npcap.</summary>
    public const string NpcapDownloadUrl = "https://npcap.com/#download";

    public bool CanCapture => State == CaptureDriverState.Available;
}
