using Microsoft.Extensions.Logging;
using NetworkAnalyzer.Capture.Sessions;
using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Packets;
using SharpPcap;
using SharpPcap.LibPcap;

namespace NetworkAnalyzer.Capture.LibPcap;

/// <summary>Origem de pacotes ao vivo via SharpPcap (Npcap no Windows, libpcap em outros sistemas).</summary>
internal sealed class SharpPcapBackend(CaptureOptions options, string displayName, ILogger logger) : ICaptureBackend
{
    private const int ReadTimeoutMilliseconds = 250;

    private LibPcapLiveDevice? _device;
    private LinkType _linkType;
    private FrameCallback? _onFrame;
    private Action<CaptureError?>? _onStopped;
    private volatile bool _stopping;

    public string SourceName { get; } = displayName;

    public void Open()
    {
        LibPcapLiveDevice device;
        try
        {
            device = LibPcapLiveDeviceList.New().FirstOrDefault(d => d.Name == options.InterfaceId)
                ?? throw new CaptureException(new CaptureError(
                    CaptureErrorKind.InterfaceNotFound,
                    $"A interface \"{SourceName}\" não foi encontrada. Ela pode ter sido desconectada.",
                    "Atualize a lista de interfaces e escolha outra."));
        }
        catch (Exception ex) when (IsNativeLibraryFailure(ex))
        {
            throw new CaptureException(CaptureErrorTranslator.DriverMissing(OperatingSystem.IsWindows(), ex.Message), ex);
        }

        var configuration = new DeviceConfiguration
        {
            Mode = options.Promiscuous ? DeviceModes.Promiscuous : DeviceModes.None,
            Snaplen = options.SnapLength,
            ReadTimeout = ReadTimeoutMilliseconds,
            Immediate = options.ImmediateMode,
            KernelBufferSize = options.KernelBufferBytes,
            TimestampResolution = TimestampResolution.Nanosecond,
        };

        // Configurações opcionais não suportadas pelo adaptador (p.ex. resolução de nanossegundos) geram aviso, não falha.
        configuration.ConfigurationFailed += (_, e) =>
            logger.LogWarning("Configuração não aplicada em {Interface}: {Property} — {Message}", SourceName, e.Property, e.Error);

        try
        {
            device.Open(configuration);
        }
        catch (PcapException ex)
        {
            device.Dispose();
            throw new CaptureException(
                CaptureErrorTranslator.Translate(ex.Error.ToString(), ex.Message, SourceName, OperatingSystem.IsWindows()), ex);
        }
        catch (Exception ex) when (IsNativeLibraryFailure(ex))
        {
            device.Dispose();
            throw new CaptureException(CaptureErrorTranslator.DriverMissing(OperatingSystem.IsWindows(), ex.Message), ex);
        }

        if (!string.IsNullOrWhiteSpace(options.CaptureFilter))
        {
            try
            {
                device.Filter = options.CaptureFilter;
            }
            catch (PcapException ex)
            {
                device.Close();
                device.Dispose();
                throw new CaptureException(CaptureErrorTranslator.InvalidFilter(options.CaptureFilter, ex.Message), ex);
            }
        }

        _linkType = (LinkType)(ushort)device.LinkType;
        _device = device;
        logger.LogInformation("Interface {Interface} aberta (enlace {LinkType}).", SourceName, _linkType);
    }

    public void Start(FrameCallback onFrame, Action<CaptureError?> onStopped)
    {
        var device = _device ?? throw new InvalidOperationException("A interface não foi aberta.");
        _onFrame = onFrame;
        _onStopped = onStopped;
        device.OnPacketArrival += OnPacketArrival;
        device.OnCaptureStopped += OnCaptureStopped;
        device.StartCapture();
    }

    public void Stop()
    {
        var device = _device;
        if (device is null)
        {
            return;
        }

        _stopping = true;
        if (device.Started)
        {
            device.StopCapture();
        }
    }

    public KernelStatistics? GetKernelStatistics()
    {
        var device = _device;
        if (device is null || !device.Opened)
        {
            return null;
        }

        var stats = device.Statistics;
        return stats is null ? null : new KernelStatistics(stats.ReceivedPackets, stats.DroppedPackets, stats.InterfaceDroppedPackets);
    }

    public void Dispose()
    {
        var device = Interlocked.Exchange(ref _device, null);
        if (device is null)
        {
            return;
        }

        device.OnPacketArrival -= OnPacketArrival;
        device.OnCaptureStopped -= OnCaptureStopped;
        try
        {
            if (device.Started)
            {
                device.StopCapture();
            }

            device.Close();
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Falha ao fechar a interface {Interface}.", SourceName);
        }

        device.Dispose();
    }

    private void OnPacketArrival(object sender, PacketCapture e)
    {
        var data = e.Data;
        var header = e.Header;
        var originalLength = header is PcapHeader pcapHeader ? (int)Math.Min(int.MaxValue, pcapHeader.PacketLength) : data.Length;
        var timestamp = new PacketTimestamp((long)(header.Timeval.Value * 1_000_000_000m));
        _onFrame?.Invoke(data, timestamp, originalLength, _linkType, 0);
    }

    private void OnCaptureStopped(object sender, CaptureStoppedEventStatus status)
    {
        if (_stopping)
        {
            return;
        }

        var error = status == CaptureStoppedEventStatus.ErrorWhileCapturing
            ? new CaptureError(
                CaptureErrorKind.InterfaceUnavailable,
                $"A captura em \"{SourceName}\" foi interrompida por um erro do driver.",
                "Verifique se a interface continua conectada e inicie uma nova captura.",
                _device?.LastError)
            : new CaptureError(
                CaptureErrorKind.InterfaceUnavailable,
                $"A captura em \"{SourceName}\" terminou inesperadamente.",
                "Inicie uma nova captura.");
        _onStopped?.Invoke(error);
    }

    internal static bool IsNativeLibraryFailure(Exception ex) =>
        ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException
        || (ex is TypeInitializationException { InnerException: { } inner } && IsNativeLibraryFailure(inner));
}
