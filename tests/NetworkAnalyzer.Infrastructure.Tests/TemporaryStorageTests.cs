using Microsoft.Extensions.Logging.Abstractions;
using NetworkAnalyzer.Infrastructure.Platform;

namespace NetworkAnalyzer.Infrastructure.Tests;

public class TemporaryStorageTests
{
    private static TemporaryStorage Create(TestPaths paths) => new(paths.Paths, NullLogger<TemporaryStorage>.Instance);

    [Fact]
    public void Constructor_CreatesSessionDirectoryWithLock()
    {
        using var paths = new TestPaths();
        using var storage = Create(paths);

        Assert.True(Directory.Exists(storage.SessionDirectory));
        Assert.True(File.Exists(Path.Combine(storage.SessionDirectory, TemporaryStorage.LockFileName)));
        Assert.StartsWith(paths.Paths.TemporaryDirectory, storage.SessionDirectory, StringComparison.Ordinal);
    }

    [Fact]
    public void Dispose_RemovesSessionDirectory()
    {
        using var paths = new TestPaths();
        var storage = Create(paths);
        var directory = storage.SessionDirectory;

        storage.Dispose();
        storage.Dispose();

        Assert.False(Directory.Exists(directory));
        Assert.Throws<ObjectDisposedException>(() => storage.CreateFilePath("capture", ".pcapng"));
    }

    [Fact]
    public void Constructor_RemovesOrphanedSessions_ButKeepsLiveOnes()
    {
        using var paths = new TestPaths();
        var orphan = Path.Combine(paths.Paths.TemporaryDirectory, TemporaryStorage.SessionPrefix + "999-orphan");
        Directory.CreateDirectory(orphan);
        File.WriteAllText(Path.Combine(orphan, TemporaryStorage.LockFileName), string.Empty);
        File.WriteAllText(Path.Combine(orphan, "spill.pcapng"), "dados antigos");
        var unrelated = Path.Combine(paths.Paths.TemporaryDirectory, "outro-diretorio");
        Directory.CreateDirectory(unrelated);

        using var live = Create(paths);
        using var second = Create(paths);

        Assert.False(Directory.Exists(orphan));
        Assert.True(Directory.Exists(unrelated));
        Assert.True(Directory.Exists(live.SessionDirectory), "A sessão viva não pode ser removida por outra instância.");
        Assert.NotEqual(live.SessionDirectory, second.SessionDirectory);
    }

    [Theory]
    [InlineData(".pcapng", ".pcapng")]
    [InlineData("pcapng", ".pcapng")]
    [InlineData("", "")]
    public void CreateFilePath_IsUniqueAndInsideSession(string extension, string expectedSuffix)
    {
        using var paths = new TestPaths();
        using var storage = Create(paths);

        var a = storage.CreateFilePath("spill", extension);
        var b = storage.CreateFilePath("spill", extension);

        Assert.NotEqual(a, b);
        Assert.Equal(storage.SessionDirectory, Path.GetDirectoryName(a));
        Assert.StartsWith("spill-", Path.GetFileName(a), StringComparison.Ordinal);
        Assert.EndsWith(expectedSuffix, a, StringComparison.Ordinal);
        Assert.False(File.Exists(a));
    }

    [Fact]
    public void CreateFilePath_InvalidPrefix_Throws()
    {
        using var paths = new TestPaths();
        using var storage = Create(paths);

        Assert.Throws<ArgumentException>(() => storage.CreateFilePath("a/b", ".tmp"));
    }
}
