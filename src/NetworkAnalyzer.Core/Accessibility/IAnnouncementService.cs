namespace NetworkAnalyzer.Core.Accessibility;

/// <summary>Importância de um anúncio para o leitor de tela.</summary>
public enum AnnouncementImportance
{
    /// <summary>Informação complementar; pode ser omitida em verbosidade reduzida e é sujeita a limitação de frequência.</summary>
    Informational,
    /// <summary>Mudança de estado relevante (captura iniciada, filtro aplicado).</summary>
    Normal,
    /// <summary>Erro ou situação que exige atenção. Sempre anunciado.</summary>
    Important,
}

/// <summary>Nível de verbosidade configurado pelo usuário.</summary>
public enum AnnouncementVerbosity
{
    /// <summary>Somente anúncios importantes (erros).</summary>
    Minimal,
    /// <summary>Mudanças de estado e erros (padrão).</summary>
    Essential,
    /// <summary>Inclui informações complementares, como marcos de progresso.</summary>
    Detailed,
}

/// <summary>
/// Envia mensagens ao leitor de tela sem mover o foco. É o único caminho para anúncios na aplicação,
/// o que permite controlar verbosidade e frequência de forma centralizada.
/// </summary>
public interface IAnnouncementService
{
    AnnouncementVerbosity Verbosity { get; set; }

    /// <param name="message">Texto a ser lido.</param>
    /// <param name="importance">Importância, usada para filtragem por verbosidade e limitação de frequência.</param>
    /// <param name="category">
    /// Categoria usada para coalescência: um novo anúncio informativo da mesma categoria substitui o anterior
    /// ainda não lido (p.ex. progresso). Nulo desativa a coalescência.
    /// </param>
    void Announce(string message, AnnouncementImportance importance = AnnouncementImportance.Normal, string? category = null);
}
