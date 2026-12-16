using NetworkAnalyzer.Capture.LibPcap;
using NetworkAnalyzer.Core.Capture;

namespace NetworkAnalyzer.Capture.Tests.LibPcap;

public class SharpPcapDeviceProviderTests
{
    [Theory]
    [InlineData(0u, InterfaceCapabilities.None)]
    [InlineData(0x1u, InterfaceCapabilities.Loopback)]
    [InlineData(0x6u, InterfaceCapabilities.Up | InterfaceCapabilities.Running)]
    [InlineData(0xEu, InterfaceCapabilities.Up | InterfaceCapabilities.Running | InterfaceCapabilities.Wireless)]
    [InlineData(0x37u, InterfaceCapabilities.Loopback | InterfaceCapabilities.Up | InterfaceCapabilities.Running)]
    public void MapFlags_TranslatesPcapIfFlags(uint flags, InterfaceCapabilities expected) =>
        Assert.Equal(expected, SharpPcapDeviceProvider.MapFlags(flags));
}
