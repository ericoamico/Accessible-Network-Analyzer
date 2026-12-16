namespace NetworkAnalyzer.Core.Common;

/// <summary>Diretórios usados pela aplicação.</summary>
public interface IApplicationPaths
{
    /// <summary>Diretório raiz de dados do usuário (p.ex. <c>%LOCALAPPDATA%\AccessibleNetworkAnalyzer</c>).</summary>
    string DataDirectory { get; }

    string LogsDirectory { get; }

    /// <summary>Diretório para arquivos temporários de sessão (spill de capturas).</summary>
    string TemporaryDirectory { get; }

    /// <summary>Caminho do banco SQLite de configurações.</summary>
    string SettingsDatabasePath { get; }
}
