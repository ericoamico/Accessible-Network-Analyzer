using NetworkAnalyzer.Core.Capture;

namespace NetworkAnalyzer.App.Services;

/// <summary>Linha do diálogo de atalhos de teclado.</summary>
public sealed record ShortcutRow(string Category, string Command, string Shortcut, string Description);

/// <summary>Diálogos da aplicação, abstraídos para manter os ViewModels testáveis.</summary>
public interface IDialogService
{
    void ShowShortcuts(IReadOnlyList<ShortcutRow> rows);

    void ShowAbout(string title, string message);

    void ShowError(string title, string message);

    /// <summary>Pergunta de confirmação com Sim e Não; a resposta padrão (Enter) é Não.</summary>
    bool Confirm(string title, string message);

    /// <summary>Pede um texto ao usuário (p.ex. termo de pesquisa); retorna nulo se cancelado.</summary>
    /// <param name="label">Rótulo do campo, com tecla de acesso (p.ex. "_Texto:").</param>
    /// <param name="help">Texto de ajuda acessível do campo.</param>
    string? PromptText(string title, string label, string help, string initialValue);

    /// <summary>
    /// Mostra os filtros salvos de <paramref name="filters"/>, permitindo excluí-los, e retorna o escolhido para
    /// aplicar, ou nulo se o usuário fechou o diálogo.
    /// </summary>
    ViewModels.SavedDisplayFilter? ChooseSavedFilter(ViewModels.DisplayFilterViewModel filters);

    /// <summary>Mostra o diálogo de escolha de interface e retorna as opções escolhidas, ou nulo se cancelado.</summary>
    CaptureOptions? ChooseCaptureInterface(CaptureOptions? previous);
}
