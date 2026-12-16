using NetworkAnalyzer.Infrastructure.Platform;

namespace NetworkAnalyzer.Infrastructure.Tests;

public class ApplicationPathsTests
{
    [Fact]
    public void Constructor_DerivesSubdirectories()
    {
        var root = Path.Combine(Path.GetTempPath(), "ana-root");
        var paths = new ApplicationPaths(root);

        Assert.Equal(Path.GetFullPath(root), paths.DataDirectory);
        Assert.Equal(Path.Combine(paths.DataDirectory, "logs"), paths.LogsDirectory);
        Assert.Equal(Path.Combine(paths.DataDirectory, "temp"), paths.TemporaryDirectory);
        Assert.Equal(Path.Combine(paths.DataDirectory, "settings.db"), paths.SettingsDatabasePath);
    }

    [Fact]
    public void CreateDefault_HonorsEnvironmentOverride()
    {
        var root = Path.Combine(Path.GetTempPath(), "ana-override");

        var paths = ApplicationPaths.CreateDefault(name =>
            name == ApplicationPaths.DataDirectoryEnvironmentVariable ? root : null);

        Assert.Equal(Path.GetFullPath(root), paths.DataDirectory);
    }

    [Fact]
    public void CreateDefault_WithoutOverride_UsesLocalApplicationData()
    {
        var paths = ApplicationPaths.CreateDefault(_ => null);

        Assert.EndsWith(ApplicationPaths.ApplicationFolderName, paths.DataDirectory, StringComparison.Ordinal);
    }
}
