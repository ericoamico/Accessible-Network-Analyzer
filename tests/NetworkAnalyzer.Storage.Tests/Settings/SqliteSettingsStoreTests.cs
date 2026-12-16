using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using NetworkAnalyzer.Core.Storage;
using NetworkAnalyzer.Storage.Settings;

namespace NetworkAnalyzer.Storage.Tests.Settings;

public class SqliteSettingsStoreTests
{
    private sealed record Placement(double Left, double Top, bool Maximized);

    private static readonly SettingKey<int> Counter = new("test.counter", 7);
    private static readonly SettingKey<Placement?> PlacementKey = new("test.placement", null);
    private static readonly SettingKey<string> Name = new("test.name", "padrão");

    private static SqliteSettingsStore Open(string path) => new(path, NullLogger<SqliteSettingsStore>.Instance);

    [Fact]
    public void Get_WhenMissing_ReturnsDefault()
    {
        using var dir = new TempDirectory();
        using var store = Open(dir.Combine("settings.db"));

        Assert.Equal(7, store.Get(Counter));
        Assert.Null(store.Get(PlacementKey));
    }

    [Fact]
    public async Task SetAsync_PersistsAcrossInstances()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("settings.db");
        var ct = TestContext.Current.CancellationToken;

        using (var store = Open(path))
        {
            await store.SetAsync(Counter, 42, ct);
            await store.SetAsync(PlacementKey, new Placement(10.5, 20, true), ct);
            await store.SetAsync(Name, "olá, mundo", ct);
            Assert.Equal(42, store.Get(Counter));
        }

        using (var reopened = Open(path))
        {
            Assert.Equal(42, reopened.Get(Counter));
            Assert.Equal(new Placement(10.5, 20, true), reopened.Get(PlacementKey));
            Assert.Equal("olá, mundo", reopened.Get(Name));
        }
    }

    [Fact]
    public async Task RemoveAsync_RestoresDefault()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("settings.db");
        var ct = TestContext.Current.CancellationToken;

        using (var store = Open(path))
        {
            await store.SetAsync(Counter, 1, ct);
            await store.RemoveAsync(Counter, ct);
            Assert.Equal(7, store.Get(Counter));
        }

        using var reopened = Open(path);
        Assert.Equal(7, reopened.Get(Counter));
    }

    [Fact]
    public async Task Get_IncompatibleStoredValue_ReturnsDefault()
    {
        using var dir = new TempDirectory();
        using var store = Open(dir.Combine("settings.db"));
        await store.SetAsync(new SettingKey<string>(Counter.Name, ""), "não é número", TestContext.Current.CancellationToken);

        Assert.Equal(7, store.Get(Counter));
    }

    [Fact]
    public async Task SetAsync_ConcurrentWrites_AllPersist()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("settings.db");
        var ct = TestContext.Current.CancellationToken;

        using (var store = Open(path))
        {
            await Task.WhenAll(Enumerable.Range(0, 50).Select(i =>
                Task.Run(() => store.SetAsync(new SettingKey<int>($"test.concurrent.{i}", -1), i, ct), ct)));
        }

        using var reopened = Open(path);
        for (var i = 0; i < 50; i++)
        {
            Assert.Equal(i, reopened.Get(new SettingKey<int>($"test.concurrent.{i}", -1)));
        }
    }

    [Fact]
    public void Open_CreatesSchemaVersion()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("nested", "settings.db");
        using (Open(path))
        {
        }

        using var connection = new SqliteConnection($"Data Source={path};Pooling=False");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "PRAGMA user_version;";
        Assert.Equal((long)SqliteSettingsStore.CurrentSchemaVersion, (long)command.ExecuteScalar()!);
    }

    [Fact]
    public void Open_NewerSchema_ThrowsExplanatoryException()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("settings.db");
        using (var connection = new SqliteConnection($"Data Source={path};Pooling=False"))
        {
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = $"PRAGMA user_version = {SqliteSettingsStore.CurrentSchemaVersion + 1};";
            command.ExecuteNonQuery();
        }

        var ex = Assert.Throws<SettingsStoreException>(() => Open(path));
        Assert.Contains("versão mais nova", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Open_CorruptFile_IsPreservedAndReplaced()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("settings.db");
        await File.WriteAllTextAsync(path, new string('x', 4096), TestContext.Current.CancellationToken);

        using var store = Open(path);

        Assert.Equal(7, store.Get(Counter));
        Assert.Single(Directory.GetFiles(dir.Path, "settings.db.corrompido-*"));
    }
}
