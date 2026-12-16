namespace NetworkAnalyzer.Core.Common;

/// <summary>
/// Área temporária exclusiva da sessão em execução. É removida no encerramento; áreas órfãs de
/// execuções anteriores interrompidas são removidas na próxima inicialização.
/// </summary>
public interface ITemporaryStorage
{
    /// <summary>Diretório exclusivo desta execução.</summary>
    string SessionDirectory { get; }

    /// <summary>Gera um caminho de arquivo único dentro do diretório da sessão (o arquivo não é criado).</summary>
    string CreateFilePath(string prefix, string extension);
}
