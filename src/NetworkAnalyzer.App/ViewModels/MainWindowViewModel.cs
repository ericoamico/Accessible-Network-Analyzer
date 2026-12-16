using System.Reflection;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetworkAnalyzer.App.Commands;
using NetworkAnalyzer.App.Services;

namespace NetworkAnalyzer.App.ViewModels;

public sealed partial class MainWindowViewModel : ObservableObject
{
    public const string ApplicationName = "Accessible Network Analyzer";

    private readonly IDialogService _dialogs;

    [ObservableProperty]
    private string _statusMessage = "Nenhuma captura em andamento e nenhum arquivo aberto.";

    public MainWindowViewModel(IDialogService dialogs)
    {
        ArgumentNullException.ThrowIfNull(dialogs);
        _dialogs = dialogs;

        Commands = new CommandCatalog();
        Commands.Register(AppCommands.Exit, ExitCommand);
        Commands.Register(AppCommands.ShowShortcuts, ShowShortcutsCommand);
        Commands.Register(AppCommands.ShowAbout, ShowAboutCommand);
    }

    public string Title => ApplicationName;

    /// <summary>Comandos da janela. A View acrescenta os comandos de navegação entre painéis.</summary>
    public CommandCatalog Commands { get; }

    public event EventHandler? CloseRequested;

    public static string Version =>
        typeof(MainWindowViewModel).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]
        ?? typeof(MainWindowViewModel).Assembly.GetName().Version?.ToString()
        ?? "desconhecida";

    /// <summary>Linhas do diálogo de atalhos, na ordem dos menus.</summary>
    public IReadOnlyList<ShortcutRow> BuildShortcutRows() =>
        Commands.Commands
            .OrderBy(c => c.Definition.Category.Order)
            .Select(c => new ShortcutRow(
                c.Definition.Category.DisplayName,
                c.Definition.DisplayName,
                c.Definition.Gesture ?? "Sem atalho",
                c.Definition.Description))
            .ToList();

    [RelayCommand]
    private void Exit() => CloseRequested?.Invoke(this, EventArgs.Empty);

    [RelayCommand]
    private void ShowShortcuts() => _dialogs.ShowShortcuts(BuildShortcutRows());

    [RelayCommand]
    private void ShowAbout() => _dialogs.ShowAbout(
        $"Sobre o {ApplicationName}",
        $"{ApplicationName}\nVersão {Version}\n\n" +
        "Analisador de tráfego de rede projetado para uso com leitores de tela.\n" +
        "Capture apenas tráfego de redes que você tem autorização para monitorar.");
}
