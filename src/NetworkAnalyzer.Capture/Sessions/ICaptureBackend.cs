using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.Capture.Sessions;

/// <summary>Recebe um pacote da origem. Os bytes são válidos apenas durante a chamada.</summary>
internal delegate void FrameCallback(ReadOnlySpan<byte> data, PacketTimestamp timestamp, int originalLength, LinkType linkType, int interfaceId);

/// <summary>Estatísticas fornecidas pelo driver de captura.</summary>
internal readonly record struct KernelStatistics(long Received, long Dropped, long InterfaceDropped);

/// <summary>
/// Origem concreta de pacotes de uma <see cref="CaptureSession"/> (driver de captura ou arquivo reproduzido).
/// Separar a origem permite testar a lógica da sessão (estados, pausa, contrapressão) sem driver.
/// </summary>
internal interface ICaptureBackend : IDisposable
{
    string SourceName { get; }

    /// <summary>Abre a origem. Lança <see cref="CaptureException"/> com erro traduzido para o usuário.</summary>
    void Open();

    /// <summary>
    /// Começa a entregar pacotes em <paramref name="onFrame"/> (em uma thread da origem).
    /// <paramref name="onStopped"/> é chamado se a origem terminar por conta própria: com erro, ou nulo ao fim de um arquivo.
    /// </summary>
    void Start(FrameCallback onFrame, Action<CaptureError?> onStopped);

    /// <summary>Interrompe a entrega e aguarda o término da thread da origem.</summary>
    void Stop();

    /// <summary>Estatísticas do driver, ou nulo quando a origem não as fornece.</summary>
    KernelStatistics? GetKernelStatistics();
}
