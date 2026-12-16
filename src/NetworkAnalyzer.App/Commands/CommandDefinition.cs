namespace NetworkAnalyzer.App.Commands;

/// <summary>Categoria de comandos; corresponde a um menu de primeiro nível.</summary>
/// <param name="Id">Identificador estável.</param>
/// <param name="MenuHeader">Texto do menu com tecla de acesso (sublinhado), p.ex. "_Arquivo".</param>
/// <param name="Order">Posição na barra de menus.</param>
public sealed record CommandCategory(string Id, string MenuHeader, int Order)
{
    /// <summary>Nome legível, sem o marcador de tecla de acesso.</summary>
    public string DisplayName => MenuHeader.Replace("_", string.Empty, StringComparison.Ordinal);
}

/// <summary>
/// Definição de um comando da aplicação: fonte única para menu, atalho de teclado, documentação e,
/// futuramente, personalização de atalhos.
/// </summary>
/// <param name="Id">Identificador estável (p.ex. <c>navigate.next-pane</c>), usado para persistir atalhos personalizados.</param>
/// <param name="MenuText">Texto do item de menu com tecla de acesso, p.ex. "_Próximo painel".</param>
/// <param name="Description">Descrição exposta como texto de ajuda acessível.</param>
/// <param name="Gesture">Atalho padrão no formato "Ctrl+Shift+E"; nulo quando não há atalho.</param>
/// <param name="PaneScoped">
/// O atalho só vale dentro de um painel e é tratado por ele (p.ex. Shift+seta direita na árvore, Ctrl+C), para não
/// tirar dos outros controles o comportamento nativo da tecla. Nesse caso nenhuma associação de teclado é criada
/// na janela; o menu continua mostrando o atalho.
/// </param>
public sealed record CommandDefinition(
    string Id,
    CommandCategory Category,
    string MenuText,
    string Description,
    string? Gesture,
    bool PaneScoped = false)
{
    public string DisplayName => MenuText.Replace("_", string.Empty, StringComparison.Ordinal);
}
