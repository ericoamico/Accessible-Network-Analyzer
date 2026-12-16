using NetworkAnalyzer.Core.Common;

namespace NetworkAnalyzer.Infrastructure.Platform;

/// <summary>Diretórios da aplicação derivados de um diretório raiz de dados.</summary>
public sealed class ApplicationPaths : IApplicationPaths
{
    /// <summary>
    /// Variável de ambiente que redireciona o diretório de dados. Usada por testes automatizados de interface
    /// e para instalações portáteis.
    /// </summary>
    public const string DataDirectoryEnvironmentVariable = "ACCESSIBLE_NETWORK_ANALYZER_DATA_DIR";

    public const string ApplicationFolderName = "AccessibleNetworkAnalyzer";

    public ApplicationPaths(string dataDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataDirectory);
        DataDirectory = Path.GetFullPath(dataDirectory);
        LogsDirectory = Path.Combine(DataDirectory, "logs");
        TemporaryDirectory = Path.Combine(DataDirectory, "temp");
        SettingsDatabasePath = Path.Combine(DataDirectory, "settings.db");
    }

    public string DataDirectory { get; }

    public string LogsDirectory { get; }

    public string TemporaryDirectory { get; }

    public string SettingsDatabasePath { get; }

    /// <summary>
    /// Usa <see cref="DataDirectoryEnvironmentVariable"/> se definida; caso contrário,
    /// <c>%LOCALAPPDATA%\AccessibleNetworkAnalyzer</c> (dados locais, não sincronizados em perfis móveis,
    /// porque capturas temporárias podem ser grandes).
    /// </summary>
    public static ApplicationPaths CreateDefault(Func<string, string?>? getEnvironmentVariable = null)
    {
        getEnvironmentVariable ??= Environment.GetEnvironmentVariable;
        var overridden = getEnvironmentVariable(DataDirectoryEnvironmentVariable);
        if (!string.IsNullOrWhiteSpace(overridden))
        {
            return new ApplicationPaths(overridden);
        }

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.Create);
        return new ApplicationPaths(Path.Combine(localAppData, ApplicationFolderName));
    }
}
