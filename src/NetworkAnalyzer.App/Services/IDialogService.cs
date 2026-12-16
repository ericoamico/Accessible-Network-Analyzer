namespace NetworkAnalyzer.App.Services;

/// <summary>Linha do diálogo de atalhos de teclado.</summary>
public sealed record ShortcutRow(string Category, string Command, string Shortcut, string Description);

/// <summary>Diálogos da aplicação, abstraídos para manter os ViewModels testáveis.</summary>
public interface IDialogService
{
    void ShowShortcuts(IReadOnlyList<ShortcutRow> rows);

    void ShowAbout(string title, string message);

    void ShowError(string title, string message);
}
