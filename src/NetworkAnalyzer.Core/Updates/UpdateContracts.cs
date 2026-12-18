using NetworkAnalyzer.Core.Common;

namespace NetworkAnalyzer.Core.Updates;

/// <summary>Versão publicada que pode ser instalada: pacote compactado e arquivo com o SHA-256 dele.</summary>
public sealed record UpdateRelease(
    SemanticVersion Version,
    string Tag,
    string Title,
    string Notes,
    Uri PageUrl,
    Uri PackageUrl,
    string PackageName,
    long PackageSize,
    Uri ChecksumUrl,
    bool IsPrerelease,
    DateTimeOffset? PublishedAt);

/// <summary>Resultado de uma verificação: a versão em uso e a mais recente encontrada, se for mais nova.</summary>
public sealed record UpdateCheckResult(SemanticVersion CurrentVersion, UpdateRelease? Available)
{
    public bool IsUpdateAvailable => Available is not null;
}

/// <summary>Atualização baixada, conferida e extraída, pronta para substituir os arquivos da aplicação.</summary>
public sealed record PreparedUpdate(UpdateRelease Release, string StagingDirectory);

/// <summary>Motivo pelo qual esta cópia da aplicação não pode se atualizar sozinha.</summary>
public enum UpdateInstallBlocker
{
    None,

    /// <summary>Compilação local (não veio de uma release): atualize pelo repositório.</summary>
    DevelopmentBuild,

    /// <summary>A pasta da aplicação não aceita gravação sem privilégios de administrador.</summary>
    InstallDirectoryNotWritable,
}

public static class UpdateInstallBlockerExtensions
{
    /// <summary>Explicação, em português, de por que esta cópia não se atualiza sozinha (vazio se pode).</summary>
    public static string Describe(this UpdateInstallBlocker blocker, string installDirectory) => blocker switch
    {
        UpdateInstallBlocker.DevelopmentBuild =>
            "Esta é uma compilação local, não uma release: atualize pelo repositório (git pull) e compile de novo.",
        UpdateInstallBlocker.InstallDirectoryNotWritable =>
            $"A pasta da aplicação ({installDirectory}) não aceita gravação sem privilégios de administrador. " +
            "Para atualizações automáticas, extraia a aplicação em uma pasta sua, por exemplo em Documentos ou em %LOCALAPPDATA%\\Programs.",
        _ => string.Empty,
    };
}

/// <summary>Resultado da última instalação, gravado pelo instalador e lido na próxima inicialização.</summary>
public sealed record UpdateInstallResult(string Version, bool Succeeded, string? Message);

/// <summary>Falha de atualização com mensagem em português, pronta para ser mostrada ao usuário.</summary>
public sealed class UpdateException : Exception
{
    public UpdateException(string message)
        : base(message)
    {
    }

    public UpdateException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// Atualização da aplicação a partir das releases publicadas. Só faz o que o usuário pedir: verificar e baixar
/// não alteram nada; a instalação substitui os arquivos depois que a aplicação fecha e a reabre. Nunca pede
/// privilégios de administrador.
/// </summary>
public interface IUpdateService
{
    SemanticVersion CurrentVersion { get; }

    /// <summary>Se a instalação automática é possível nesta cópia (verificar sempre é).</summary>
    UpdateInstallBlocker InstallBlocker { get; }

    /// <summary>Pasta onde a aplicação está instalada.</summary>
    string InstallDirectory { get; }

    Task<UpdateCheckResult> CheckAsync(CancellationToken cancellationToken);

    /// <summary>Baixa o pacote, confere o SHA-256 e o extrai para uma pasta de preparação.</summary>
    Task<PreparedUpdate> DownloadAsync(UpdateRelease release, IProgress<OperationProgress>? progress, CancellationToken cancellationToken);

    /// <summary>
    /// Inicia o instalador, que espera o processo <paramref name="processIdToWaitFor"/> terminar, copia os arquivos
    /// novos e reabre a aplicação. Quem chama deve fechar a aplicação logo em seguida.
    /// </summary>
    void LaunchInstaller(PreparedUpdate update, int processIdToWaitFor);

    /// <summary>Lê e apaga o resultado da última instalação, se houver (para anunciá-lo uma vez).</summary>
    UpdateInstallResult? ConsumeLastInstallResult();
}
