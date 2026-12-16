using System.Globalization;
using Microsoft.Extensions.Logging;
using NetworkAnalyzer.Core.Common;

namespace NetworkAnalyzer.Infrastructure.Platform;

/// <summary>
/// Diretório temporário exclusivo por execução. Um arquivo de trava mantido aberto com acesso exclusivo
/// indica que a sessão está viva; diretórios cuja trava pode ser adquirida pertencem a execuções encerradas
/// (inclusive por falha) e são removidos na inicialização.
/// </summary>
public sealed class TemporaryStorage : ITemporaryStorage, IDisposable
{
    internal const string SessionPrefix = "session-";
    internal const string LockFileName = ".lock";

    private readonly ILogger<TemporaryStorage> _logger;
    private readonly FileStream _lock;
    private bool _disposed;

    public TemporaryStorage(IApplicationPaths paths, ILogger<TemporaryStorage> logger)
    {
        ArgumentNullException.ThrowIfNull(paths);
        ArgumentNullException.ThrowIfNull(logger);
        _logger = logger;

        RootDirectory = paths.TemporaryDirectory;
        Directory.CreateDirectory(RootDirectory);
        RemoveOrphanedSessions();

        var name = string.Create(CultureInfo.InvariantCulture, $"{SessionPrefix}{Environment.ProcessId}-{Guid.NewGuid():N}");
        SessionDirectory = Path.Combine(RootDirectory, name);
        Directory.CreateDirectory(SessionDirectory);
        _lock = new FileStream(Path.Combine(SessionDirectory, LockFileName), FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
    }

    public string RootDirectory { get; }

    public string SessionDirectory { get; }

    public string CreateFilePath(string prefix, string extension)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(prefix);
        ArgumentNullException.ThrowIfNull(extension);
        if (prefix.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || extension.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
        {
            throw new ArgumentException("Prefixo ou extensão contém caracteres inválidos para nome de arquivo.");
        }

        var normalizedExtension = extension.Length == 0 || extension.StartsWith('.') ? extension : "." + extension;
        return Path.Combine(SessionDirectory, $"{prefix}-{Guid.NewGuid():N}{normalizedExtension}");
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _lock.Dispose();
        TryDeleteDirectory(SessionDirectory);
    }

    /// <summary>Remove diretórios de sessões anteriores que não estão mais em uso. Retorna a quantidade removida.</summary>
    internal int RemoveOrphanedSessions()
    {
        var removed = 0;
        foreach (var directory in Directory.EnumerateDirectories(RootDirectory, SessionPrefix + "*"))
        {
            if (IsInUse(directory))
            {
                continue;
            }

            if (TryDeleteDirectory(directory))
            {
                removed++;
            }
        }

        if (removed > 0)
        {
            _logger.LogInformation("{Count} diretório(s) temporário(s) de execuções anteriores removido(s).", removed);
        }

        return removed;
    }

    private static bool IsInUse(string sessionDirectory)
    {
        var lockPath = Path.Combine(sessionDirectory, LockFileName);
        if (!File.Exists(lockPath))
        {
            return false;
        }

        try
        {
            using var probe = new FileStream(lockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            return false;
        }
        catch (IOException)
        {
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return true;
        }
    }

    private bool TryDeleteDirectory(string directory)
    {
        try
        {
            Directory.Delete(directory, recursive: true);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogWarning(ex, "Não foi possível remover o diretório temporário {Directory}.", directory);
            return false;
        }
    }
}
