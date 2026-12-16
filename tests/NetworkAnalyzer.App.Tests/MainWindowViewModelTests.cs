using NetworkAnalyzer.App.Commands;
using NetworkAnalyzer.App.Services;
using NetworkAnalyzer.App.ViewModels;

namespace NetworkAnalyzer.App.Tests;

public class MainWindowViewModelTests
{
    private sealed class RecordingDialogs : IDialogService
    {
        public IReadOnlyList<ShortcutRow>? Shortcuts { get; private set; }

        public string? AboutMessage { get; private set; }

        public void ShowShortcuts(IReadOnlyList<ShortcutRow> rows) => Shortcuts = rows;

        public void ShowAbout(string title, string message) => AboutMessage = message;

        public void ShowError(string title, string message)
        {
        }
    }

    [Fact]
    public void Constructor_RegistersViewModelCommands()
    {
        var vm = new MainWindowViewModel(new RecordingDialogs());

        Assert.Same(vm.ExitCommand, vm.Commands.Get(AppCommands.Exit.Id).Command);
        Assert.Same(vm.ShowShortcutsCommand, vm.Commands.Get(AppCommands.ShowShortcuts.Id).Command);
        Assert.Same(vm.ShowAboutCommand, vm.Commands.Get(AppCommands.ShowAbout.Id).Command);
        Assert.Equal(MainWindowViewModel.ApplicationName, vm.Title);
        Assert.False(string.IsNullOrWhiteSpace(vm.StatusMessage));
    }

    [Fact]
    public void ExitCommand_RaisesCloseRequested()
    {
        var vm = new MainWindowViewModel(new RecordingDialogs());
        var raised = false;
        vm.CloseRequested += (_, _) => raised = true;

        vm.ExitCommand.Execute(null);

        Assert.True(raised);
    }

    [Fact]
    public void ShowShortcuts_ListsCommandsInMenuOrder()
    {
        var dialogs = new RecordingDialogs();
        var vm = new MainWindowViewModel(dialogs);

        vm.ShowShortcutsCommand.Execute(null);

        Assert.NotNull(dialogs.Shortcuts);
        Assert.Equal(["Arquivo", "Ajuda", "Ajuda"], dialogs.Shortcuts!.Select(r => r.Category));
        Assert.Contains(dialogs.Shortcuts, r => r.Command == "Atalhos de teclado" && r.Shortcut == "F1");
        Assert.Contains(dialogs.Shortcuts, r => r.Shortcut == "Sem atalho");
    }

    [Fact]
    public void ShowAbout_IncludesVersionAndAuthorizationNotice()
    {
        var dialogs = new RecordingDialogs();
        var vm = new MainWindowViewModel(dialogs);

        vm.ShowAboutCommand.Execute(null);

        Assert.Contains(MainWindowViewModel.Version, dialogs.AboutMessage, StringComparison.Ordinal);
        Assert.Contains("autorização", dialogs.AboutMessage, StringComparison.Ordinal);
    }
}
