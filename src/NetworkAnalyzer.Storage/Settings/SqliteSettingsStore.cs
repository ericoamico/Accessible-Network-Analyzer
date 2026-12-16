using System.Collections.Concurrent;
using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using NetworkAnalyzer.Core.Storage;

namespace NetworkAnalyzer.Storage.Settings;

/// <summary>
/// Configurações persistidas em SQLite. Os valores são serializados em JSON e mantidos em cache de memória;
/// leituras não tocam o disco. Escritas são serializadas por um semáforo e gravadas imediatamente.
/// </summary>
public sealed class SqliteSettingsStore : ISettingsStore, IDisposable
{
    /// <summary>Versão de esquema produzida por esta versão do código (<c>PRAGMA user_version</c>).</summary>
    internal const int CurrentSchemaVersion = 1;

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private readonly ConcurrentDictionary<string, string> _cache = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly SqliteConnection _connection;
    private readonly ILogger<SqliteSettingsStore> _logger;
    private bool _disposed;

    public SqliteSettingsStore(string databasePath, ILogger<SqliteSettingsStore> logger)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        ArgumentNullException.ThrowIfNull(logger);
        _logger = logger;
        DatabasePath = Path.GetFullPath(databasePath);
        Directory.CreateDirectory(Path.GetDirectoryName(DatabasePath)!);

        _connection = OpenOrRecover();
        LoadCache();
    }

    public string DatabasePath { get; }

    public T Get<T>(SettingKey<T> key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (!_cache.TryGetValue(key.Name, out var json))
        {
            return key.DefaultValue;
        }

        try
        {
            var value = JsonSerializer.Deserialize<T>(json, JsonOptions);
            return value is null && key.DefaultValue is not null ? key.DefaultValue : value!;
        }
        catch (JsonException ex)
        {
            _logger.LogWarning(ex, "Valor ilegível para a configuração {SettingName}; usando o valor padrão.", key.Name);
            return key.DefaultValue;
        }
    }

    public async Task SetAsync<T>(SettingKey<T> key, T value, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        var json = JsonSerializer.Serialize(value, JsonOptions);

        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            await using var command = _connection.CreateCommand();
            command.CommandText =
                """
                INSERT INTO settings (name, value, updated_utc) VALUES ($name, $value, $updated)
                ON CONFLICT(name) DO UPDATE SET value = excluded.value, updated_utc = excluded.updated_utc;
                """;
            command.Parameters.AddWithValue("$name", key.Name);
            command.Parameters.AddWithValue("$value", json);
            command.Parameters.AddWithValue("$updated", DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture));
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            _cache[key.Name] = json;
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task RemoveAsync<T>(SettingKey<T> key, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            await using var command = _connection.CreateCommand();
            command.CommandText = "DELETE FROM settings WHERE name = $name;";
            command.Parameters.AddWithValue("$name", key.Name);
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            _cache.TryRemove(key.Name, out _);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public void Dispose()
    {
        _writeLock.Wait();
        try
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _connection.Dispose();
        }
        finally
        {
            _writeLock.Release();
        }

        _writeLock.Dispose();
    }

    /// <summary>
    /// Abre o banco e aplica migrações. Se o arquivo estiver corrompido, ele é preservado com outro nome
    /// para diagnóstico e um banco novo é criado: configurações perdidas não devem impedir o uso da aplicação.
    /// </summary>
    private SqliteConnection OpenOrRecover()
    {
        try
        {
            return OpenAndMigrate();
        }
        catch (SqliteException ex) when (ex.SqliteErrorCode is 11 /* SQLITE_CORRUPT */ or 26 /* SQLITE_NOTADB */)
        {
            var backup = $"{DatabasePath}.corrompido-{DateTime.UtcNow:yyyyMMddHHmmss}";
            _logger.LogError(ex, "Banco de configurações corrompido. Preservado em {BackupPath}; um novo banco será criado.", backup);
            SqliteConnection.ClearAllPools();
            File.Move(DatabasePath, backup);
            return OpenAndMigrate();
        }
    }

    private SqliteConnection OpenAndMigrate()
    {
        var connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = DatabasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
        }.ToString();

        var connection = new SqliteConnection(connectionString);
        try
        {
            connection.Open();
            Execute(connection, "PRAGMA journal_mode = WAL;");

            var version = Convert.ToInt32(Scalar(connection, "PRAGMA user_version;"), CultureInfo.InvariantCulture);
            if (version > CurrentSchemaVersion)
            {
                throw new SettingsStoreException(
                    $"O arquivo de configurações '{DatabasePath}' foi criado por uma versão mais nova da aplicação " +
                    $"(esquema {version}; esta versão entende até {CurrentSchemaVersion}). Atualize a aplicação.");
            }

            Migrate(connection, version);
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    private void Migrate(SqliteConnection connection, int fromVersion)
    {
        if (fromVersion >= CurrentSchemaVersion)
        {
            return;
        }

        using var transaction = connection.BeginTransaction();
        if (fromVersion < 1)
        {
            Execute(
                connection,
                """
                CREATE TABLE IF NOT EXISTS settings (
                    name        TEXT NOT NULL PRIMARY KEY,
                    value       TEXT NOT NULL,
                    updated_utc TEXT NOT NULL
                );
                """,
                transaction);
        }

        Execute(connection, $"PRAGMA user_version = {CurrentSchemaVersion};", transaction);
        transaction.Commit();
        _logger.LogInformation("Banco de configurações migrado do esquema {From} para {To}.", fromVersion, CurrentSchemaVersion);
    }

    private void LoadCache()
    {
        using var command = _connection.CreateCommand();
        command.CommandText = "SELECT name, value FROM settings;";
        using var reader = command.ExecuteReader();
        while (reader.Read())
        {
            _cache[reader.GetString(0)] = reader.GetString(1);
        }
    }

    private static void Execute(SqliteConnection connection, string sql, SqliteTransaction? transaction = null)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    private static object? Scalar(SqliteConnection connection, string sql)
    {
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        return command.ExecuteScalar();
    }
}

/// <summary>Falha que impede o uso do armazenamento de configurações.</summary>
public sealed class SettingsStoreException(string message, Exception? innerException = null) : Exception(message, innerException);
