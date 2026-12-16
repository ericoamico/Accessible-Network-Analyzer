using NetworkAnalyzer.Capture.LibPcap;
using NetworkAnalyzer.Core.Capture;

namespace NetworkAnalyzer.Capture.Tests.LibPcap;

public class CaptureErrorTranslatorTests
{
    [Theory]
    [InlineData("PermissionDenied", "", false)]
    [InlineData("PromiscuousPermissionDenied", "", true)]
    [InlineData("Generic", "socket: Operation not permitted", false)]
    [InlineData(null, "Error opening adapter: Access is denied. (5)", false)]
    public void PermissionProblems_BecomeInsufficientPrivileges(string? code, string message, bool promiscuous)
    {
        var error = CaptureErrorTranslator.Translate(code, message, "Wi-Fi", isWindows: true);

        Assert.Equal(CaptureErrorKind.InsufficientPrivileges, error.Kind);
        Assert.Contains("Wi-Fi", error.Message, StringComparison.Ordinal);
        Assert.Equal(promiscuous, error.Message.Contains("promíscuo", StringComparison.Ordinal));
        Assert.Contains("Npcap", error.SuggestedAction, StringComparison.Ordinal);
    }

    [Fact]
    public void PermissionProblem_OnLinux_SuggestsCapability()
    {
        var error = CaptureErrorTranslator.Translate("PermissionDenied", "", "eth0", isWindows: false);

        Assert.Contains("CAP_NET_RAW", error.SuggestedAction, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("NoSuchDevice", CaptureErrorKind.InterfaceNotFound)]
    [InlineData("InterfaceNotUp", CaptureErrorKind.InterfaceUnavailable)]
    [InlineData("Generic", CaptureErrorKind.InterfaceUnavailable)]
    public void OtherErrors_AreClassified(string code, CaptureErrorKind expected)
    {
        var error = CaptureErrorTranslator.Translate(code, "detalhe técnico", "Ethernet", isWindows: true);

        Assert.Equal(expected, error.Kind);
        Assert.NotNull(error.SuggestedAction);
        Assert.Contains("detalhe técnico", error.TechnicalDetails, StringComparison.Ordinal);
    }

    [Fact]
    public void InvalidFilter_KeepsLibpcapMessage_AndGivesExample()
    {
        var error = CaptureErrorTranslator.InvalidFilter("tcp port abc", "illegal port number");

        Assert.Equal(CaptureErrorKind.InvalidCaptureFilter, error.Kind);
        Assert.Contains("illegal port number", error.Message, StringComparison.Ordinal);
        Assert.Contains("tcp port 443", error.SuggestedAction, StringComparison.Ordinal);
    }
}
