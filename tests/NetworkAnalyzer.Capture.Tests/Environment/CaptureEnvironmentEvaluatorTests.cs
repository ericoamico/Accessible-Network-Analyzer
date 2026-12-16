using NetworkAnalyzer.Capture.Environment;
using NetworkAnalyzer.Core.Capture;

namespace NetworkAnalyzer.Capture.Tests.Environment;

public class CaptureEnvironmentEvaluatorTests
{
    [Fact]
    public void MissingLibrary_OnWindows_PointsToNpcapSite()
    {
        var status = CaptureEnvironmentEvaluator.Evaluate(isWindows: true, libraryVersion: null, adminOnly: null, isElevated: false);

        Assert.Equal(CaptureDriverState.NotInstalled, status.State);
        Assert.False(status.CanCapture);
        Assert.Contains("Npcap", status.Message, StringComparison.Ordinal);
        Assert.Contains("npcap.com", status.SuggestedAction, StringComparison.Ordinal);
        Assert.Contains("arquivos", status.Message, StringComparison.Ordinal); // Informa o que continua funcionando.
    }

    [Fact]
    public void AdminOnly_WithoutElevation_RequiresElevation()
    {
        var status = CaptureEnvironmentEvaluator.Evaluate(true, "Npcap version 1.80", adminOnly: true, isElevated: false);

        Assert.Equal(CaptureDriverState.RequiresElevation, status.State);
        Assert.Equal("Npcap version 1.80", status.DriverVersion);
        Assert.Contains("administrador", status.SuggestedAction, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(null, false)]
    public void Available_WhenNoElevationIsNeeded(bool? adminOnly, bool isElevated)
    {
        var status = CaptureEnvironmentEvaluator.Evaluate(true, "Npcap version 1.80", adminOnly, isElevated);

        Assert.Equal(CaptureDriverState.Available, status.State);
        Assert.True(status.CanCapture);
        Assert.Null(status.SuggestedAction);
    }

    [Fact]
    public void NonWindows_WithLibrary_IsAvailable()
    {
        var status = CaptureEnvironmentEvaluator.Evaluate(false, "libpcap version 1.10.4", adminOnly: true, isElevated: false);

        Assert.Equal(CaptureDriverState.Available, status.State);
    }
}
