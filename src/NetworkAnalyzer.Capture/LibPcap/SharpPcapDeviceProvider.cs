using Microsoft.Extensions.Logging;
using NetworkAnalyzer.Capture.Environment;
using NetworkAnalyzer.Core.Capture;
using SharpPcap.LibPcap;

namespace NetworkAnalyzer.Capture.LibPcap;

/// <summary>Enumera as interfaces de captura via SharpPcap, sem abri-las (não exige privilégios).</summary>
internal sealed class SharpPcapDeviceProvider(CaptureEnvironmentProbe probe, ILogger<SharpPcapDeviceProvider> logger) : ICaptureDeviceProvider
{
    // Flags de pcap_if_t (pcap/pcap.h).
    private const uint PcapIfLoopback = 0x1;
    private const uint PcapIfUp = 0x2;
    private const uint PcapIfRunning = 0x4;
    private const uint PcapIfWireless = 0x8;

    public CaptureEnvironmentStatus GetEnvironmentStatus() => probe.Probe();

    public Task<IReadOnlyList<NetworkInterfaceInfo>> GetInterfacesAsync(CancellationToken cancellationToken) =>
        Task.Run<IReadOnlyList<NetworkInterfaceInfo>>(() =>
        {
            try
            {
                var interfaces = PcapInterface.GetAllPcapInterfaces()
                    .Select(Map)
                    .OrderByDescending(i => i.IsUp && i.Capabilities.HasFlag(InterfaceCapabilities.Running))
                    .ThenBy(i => i.IsLoopback)
                    .ThenBy(i => i.FriendlyName, StringComparer.CurrentCultureIgnoreCase)
                    .ToList();
                logger.LogInformation("{Count} interface(s) de captura encontrada(s).", interfaces.Count);
                return interfaces;
            }
            catch (Exception ex) when (SharpPcapBackend.IsNativeLibraryFailure(ex))
            {
                throw new CaptureException(CaptureErrorTranslator.DriverMissing(OperatingSystem.IsWindows(), ex.Message), ex);
            }
        }, cancellationToken);

    internal static InterfaceCapabilities MapFlags(uint flags)
    {
        var capabilities = InterfaceCapabilities.None;
        if ((flags & PcapIfLoopback) != 0)
        {
            capabilities |= InterfaceCapabilities.Loopback;
        }

        if ((flags & PcapIfUp) != 0)
        {
            capabilities |= InterfaceCapabilities.Up;
        }

        if ((flags & PcapIfRunning) != 0)
        {
            capabilities |= InterfaceCapabilities.Running;
        }

        if ((flags & PcapIfWireless) != 0)
        {
            capabilities |= InterfaceCapabilities.Wireless;
        }

        return capabilities;
    }

    private static NetworkInterfaceInfo Map(PcapInterface pcap)
    {
        var addresses = pcap.Addresses
            .Select(a => a.Addr?.ipAddress)
            .OfType<System.Net.IPAddress>()
            .ToList();

        var friendly = !string.IsNullOrWhiteSpace(pcap.FriendlyName) ? pcap.FriendlyName
            : !string.IsNullOrWhiteSpace(pcap.Description) ? pcap.Description
            : pcap.Name;

        return new NetworkInterfaceInfo(
            pcap.Name,
            friendly,
            pcap.Description ?? string.Empty,
            LinkType: null,
            addresses,
            pcap.MacAddress,
            MapFlags(pcap.Flags));
    }
}
