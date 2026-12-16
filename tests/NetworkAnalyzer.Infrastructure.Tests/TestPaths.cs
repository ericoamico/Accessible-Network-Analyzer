using NetworkAnalyzer.Infrastructure.Platform;

namespace NetworkAnalyzer.Infrastructure.Tests;

internal sealed class TestPaths : IDisposable
{
    public TestPaths()
    {
        Paths = new ApplicationPaths(Path.Combine(Path.GetTempPath(), "ana-tests", Guid.NewGuid().ToString("N")));
    }

    public ApplicationPaths Paths { get; }

    public void Dispose()
    {
        try
        {
            Directory.Delete(Paths.DataDirectory, recursive: true);
        }
        catch (DirectoryNotFoundException)
        {
        }
        catch (IOException)
        {
        }
    }
}
