using System.Windows;
using NetworkAnalyzer.App.Accessibility;
using NetworkAnalyzer.App.Services;
using NetworkAnalyzer.Core.Accessibility;

namespace NetworkAnalyzer.App.Tests;

public class AccessibilityLogicTests
{
    private sealed class ManualTimeProvider : TimeProvider
    {
        public long Ticks { get; set; }

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => Ticks;

        public void Advance(TimeSpan by) => Ticks += by.Ticks;
    }

    [Theory]
    [InlineData(-1, 4, true, 0)]
    [InlineData(-1, 4, false, 3)]
    [InlineData(0, 4, true, 1)]
    [InlineData(3, 4, true, 0)]
    [InlineData(0, 4, false, 3)]
    [InlineData(0, 1, true, 0)]
    public void PaneNavigator_NextIndex_Cycles(int current, int count, bool forward, int expected)
    {
        Assert.Equal(expected, PaneNavigator.NextIndex(current, count, forward));
    }

    [Fact]
    public void PaneNavigator_NextIndex_InvalidArguments_Throw()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => PaneNavigator.NextIndex(0, 0, true));
        Assert.Throws<ArgumentOutOfRangeException>(() => PaneNavigator.NextIndex(4, 4, true));
        Assert.Throws<ArgumentOutOfRangeException>(() => PaneNavigator.NextIndex(-2, 4, true));
    }

    [Theory]
    [InlineData(AnnouncementVerbosity.Minimal, AnnouncementImportance.Important, true)]
    [InlineData(AnnouncementVerbosity.Minimal, AnnouncementImportance.Normal, false)]
    [InlineData(AnnouncementVerbosity.Essential, AnnouncementImportance.Normal, true)]
    [InlineData(AnnouncementVerbosity.Essential, AnnouncementImportance.Informational, false)]
    [InlineData(AnnouncementVerbosity.Detailed, AnnouncementImportance.Informational, true)]
    public void AnnouncementPolicy_FiltersByVerbosity(AnnouncementVerbosity verbosity, AnnouncementImportance importance, bool expected)
    {
        var policy = new AnnouncementPolicy(new ManualTimeProvider(), TimeSpan.FromSeconds(5));

        Assert.Equal(expected, policy.ShouldAnnounce(verbosity, importance, "categoria"));
    }

    [Fact]
    public void AnnouncementPolicy_ThrottlesInformationalPerCategory()
    {
        var time = new ManualTimeProvider();
        var policy = new AnnouncementPolicy(time, TimeSpan.FromSeconds(5));
        const AnnouncementVerbosity detailed = AnnouncementVerbosity.Detailed;

        Assert.True(policy.ShouldAnnounce(detailed, AnnouncementImportance.Informational, "progresso"));
        Assert.False(policy.ShouldAnnounce(detailed, AnnouncementImportance.Informational, "progresso"));
        Assert.True(policy.ShouldAnnounce(detailed, AnnouncementImportance.Informational, "outra"));
        Assert.True(policy.ShouldAnnounce(detailed, AnnouncementImportance.Normal, "progresso"), "Anúncios normais não são limitados.");

        time.Advance(TimeSpan.FromSeconds(5));
        Assert.True(policy.ShouldAnnounce(detailed, AnnouncementImportance.Informational, "progresso"));
    }

    [Theory]
    [InlineData(100, 100, 800, 600, true)]
    [InlineData(100, 100, 500, 600, false)]
    [InlineData(100, 100, 800, 400, false)]
    [InlineData(5000, 100, 800, 600, false)]
    [InlineData(-750, 100, 800, 600, false)]
    [InlineData(-650, 100, 800, 600, true)]
    [InlineData(100, -20, 800, 600, true)]
    [InlineData(double.NaN, 100, 800, 600, false)]
    public void WindowPlacement_IsUsable_RequiresMinimumSizeAndVisibleTitleBar(double left, double top, double width, double height, bool expected)
    {
        var screen = new Rect(0, 0, 1920, 1080);

        Assert.Equal(expected, WindowPlacementService.IsUsable(new WindowPlacement(left, top, width, height, false), screen));
    }
}
