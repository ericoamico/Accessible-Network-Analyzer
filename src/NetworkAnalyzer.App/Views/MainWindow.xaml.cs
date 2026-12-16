using System.ComponentModel;
using System.Windows;
using CommunityToolkit.Mvvm.Input;
using NetworkAnalyzer.App.Accessibility;
using NetworkAnalyzer.App.Commands;
using NetworkAnalyzer.App.Services;
using NetworkAnalyzer.App.ViewModels;

namespace NetworkAnalyzer.App.Views;

public partial class MainWindow : Window
{
    private readonly MainWindowViewModel _viewModel;
    private readonly WindowPlacementService _placement;
    private readonly FrozenWhileFocusedText _statusText;

    public MainWindow(MainWindowViewModel viewModel, WindowPlacementService placement, AnnouncementService announcements)
    {
        ArgumentNullException.ThrowIfNull(viewModel);
        ArgumentNullException.ThrowIfNull(placement);
        ArgumentNullException.ThrowIfNull(announcements);
        _viewModel = viewModel;
        _placement = placement;

        InitializeComponent();
        DataContext = viewModel;

        Panes = new PaneNavigator(
        [
            new NavigablePane("Lista de pacotes", PacketList),
            new NavigablePane("Detalhes do pacote", PacketDetails),
            new NavigablePane("Hexadecimal", HexView),
            new NavigablePane("Status", StatusText),
        ]);

        // Navegação é responsabilidade da View (envolve foco), por isso é registrada aqui.
        var commands = viewModel.Commands;
        commands.Register(AppCommands.NextPane, new RelayCommand(() => Panes.FocusNext()));
        commands.Register(AppCommands.PreviousPane, new RelayCommand(() => Panes.FocusPrevious()));
        commands.Register(AppCommands.FocusPacketList, new RelayCommand(() => Panes.FocusPane(0)));
        commands.Register(AppCommands.FocusPacketDetails, new RelayCommand(() => Panes.FocusPane(1)));
        commands.Register(AppCommands.FocusHexView, new RelayCommand(() => Panes.FocusPane(2)));
        commands.Register(AppCommands.FocusStatusBar, new RelayCommand(() => Panes.FocusPane(3)));

        CommandUiFactory.PopulateMenu(MainMenu, commands);
        CommandUiFactory.ApplyKeyBindings(this, commands);

        announcements.AttachTo(this);
        viewModel.CloseRequested += (_, _) => Close();

        _statusText = new FrozenWhileFocusedText(StatusText, () => viewModel.StatusMessage);
        viewModel.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(MainWindowViewModel.StatusMessage))
            {
                _statusText.Update();
            }
        };
        _placement.Restore(this);
    }

    internal PaneNavigator Panes { get; }

    protected override void OnClosing(CancelEventArgs e)
    {
        base.OnClosing(e);
        if (!e.Cancel)
        {
            _placement.Save(this);
        }
    }
}
