using Microsoft.Extensions.Logging;
using NetworkAnalyzer.Capture.LibPcap;
using NetworkAnalyzer.Capture.Replay;
using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Storage;

namespace NetworkAnalyzer.Capture.Sessions;

internal sealed class CaptureSessionFactory(
    ICaptureFileReader fileReader,
    TimeProvider timeProvider,
    ILoggerFactory loggerFactory) : ICaptureSessionFactory
{
    /// <summary>
    /// Capacidade do canal entre a origem e a ingestão: cerca de 6,5 s a 5000 pacotes/s, absorvendo pausas da ingestão
    /// (p.ex. coleta de lixo ou disco lento) sem descartes.
    /// </summary>
    internal const int ChannelCapacity = 32_768;

    public ICaptureSession Create(CaptureOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var displayName = string.IsNullOrWhiteSpace(options.DisplayName) ? options.InterfaceId : options.DisplayName;
        var backend = new SharpPcapBackend(options, displayName, loggerFactory.CreateLogger<SharpPcapBackend>());
        return new CaptureSession(backend, ChannelCapacity, timeProvider, loggerFactory.CreateLogger<CaptureSession>());
    }

    public ICaptureSession CreateReplay(ReplayOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var backend = new ReplayBackend(options, fileReader, timeProvider, loggerFactory.CreateLogger<ReplayBackend>());
        return new CaptureSession(backend, ChannelCapacity, timeProvider, loggerFactory.CreateLogger<CaptureSession>());
    }

}
