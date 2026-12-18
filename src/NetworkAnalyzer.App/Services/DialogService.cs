using System.Windows;
using NetworkAnalyzer.App.ViewModels;
using NetworkAnalyzer.App.Views;
using NetworkAnalyzer.Core.Capture;

namespace NetworkAnalyzer.App.Services;

public sealed class DialogService(Func<CaptureInterfacesViewModel> captureInterfacesViewModelFactory) : IDialogService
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

    public bool Confirm(string title, string message)
    {
        var owner = GetOwner();
        var result = owner is null
            ? MessageBox.Show(message, title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No)
            : MessageBox.Show(owner, message, title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
        return result == MessageBoxResult.Yes;
    }

    public string? PromptText(string title, string label, string help, string initialValue)
    {
        var dialog = new TextPromptWindow(title, label, help, initialValue) { Owner = GetOwner() };
        return dialog.ShowDialog() == true ? dialog.Value : null;
    }

    public SavedDisplayFilter? ChooseSavedFilter(DisplayFilterViewModel filters)
    {
        var dialog = new SavedFiltersWindow(filters) { Owner = GetOwner() };
        return dialog.ShowDialog() == true ? dialog.Chosen : null;
    }

    public CaptureOptions? ChooseCaptureInterface(CaptureOptions? previous)
    {
        var viewModel = captureInterfacesViewModelFactory();
        var dialog = new CaptureInterfacesWindow(viewModel, previous) { Owner = GetOwner() };
        return dialog.ShowDialog() == true ? viewModel.Result : null;
    }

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
