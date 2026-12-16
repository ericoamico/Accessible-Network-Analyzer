using System.Windows;
using NetworkAnalyzer.App.Views;

namespace NetworkAnalyzer.App.Services;

public sealed class DialogService : IDialogService
{
    public void ShowShortcuts(IReadOnlyList<ShortcutRow> rows)
    {
        var dialog = new ShortcutsWindow(rows) { Owner = GetOwner() };
        dialog.ShowDialog();
    }

    public void ShowAbout(string title, string message) =>
        Show(title, message, MessageBoxImage.Information);

    public void ShowError(string title, string message) =>
        Show(title, message, MessageBoxImage.Error);

    private static void Show(string title, string message, MessageBoxImage image)
    {
        var owner = GetOwner();
        if (owner is null)
        {
            MessageBox.Show(message, title, MessageBoxButton.OK, image);
        }
        else
        {
            MessageBox.Show(owner, message, title, MessageBoxButton.OK, image);
        }
    }

    private static Window? GetOwner()
    {
        var app = Application.Current;
        if (app is null)
        {
            return null;
        }

        return app.Windows.OfType<Window>().FirstOrDefault(w => w.IsActive) ?? app.MainWindow;
    }
}
