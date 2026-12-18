using NetworkAnalyzer.Core.Updates;

namespace NetworkAnalyzer.Infrastructure.Updates;

/// <summary>Configuração do atualizador: de onde vêm as releases e o que identifica esta cópia da aplicação.</summary>
public sealed class UpdateOptions
{
    /// <summary>Dono do repositório no GitHub cujas releases trazem as atualizações.</summary>
    public required string RepositoryOwner { get; init; }

    public required string RepositoryName { get; init; }

    public required SemanticVersion CurrentVersion { get; init; }

    /// <summary>Verdadeiro só em cópias geradas pelo workflow de release; compilações locais não se atualizam sozinhas.</summary>
    public bool IsReleaseBuild { get; init; }

    /// <summary>Pasta da aplicação, cujos arquivos o instalador substitui.</summary>
    public required string InstallDirectory { get; init; }

    public string ExecutableName { get; init; } = "NetworkAnalyzer.App.exe";

    /// <summary>Final do nome do pacote nas releases (o SHA-256 fica em um arquivo com o mesmo nome mais <c>.sha256</c>).</summary>
    public string PackageSuffix { get; init; } = "-win-x64.zip";

    /// <summary>Considera também versões de prévia (pré-lançamento).</summary>
    public bool IncludePrereleases { get; init; } = true;

    public Uri ApiBaseAddress { get; init; } = new("https://api.github.com/");
}
