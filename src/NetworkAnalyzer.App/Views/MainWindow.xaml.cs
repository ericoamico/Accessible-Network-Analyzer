using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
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
    private bool _selectingHexFromTree;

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
            new NavigablePane("Filtro de exibição", FilterBox),
            new NavigablePane("Lista de pacotes", PacketList),
            new NavigablePane("Detalhes do pacote", PacketDetails),
            new NavigablePane("Hexadecimal", HexView),
            new NavigablePane("Status", StatusText),
        ]);

        // Navegação é responsabilidade da View (envolve foco), por isso é registrada aqui.
        var commands = viewModel.Commands;
        commands.Register(AppCommands.NextPane, new RelayCommand(() => Panes.FocusNext()));
        commands.Register(AppCommands.PreviousPane, new RelayCommand(() => Panes.FocusPrevious()));
        commands.Register(AppCommands.FocusFilter, new RelayCommand(() => Panes.FocusPane(0)));
        commands.Register(AppCommands.FocusPacketList, new RelayCommand(() => Panes.FocusPane(1)));
        commands.Register(AppCommands.FocusPacketDetails, new RelayCommand(() => Panes.FocusPane(2)));
        commands.Register(AppCommands.FocusHexView, new RelayCommand(() => Panes.FocusPane(3)));
        commands.Register(AppCommands.FocusStatusBar, new RelayCommand(() => Panes.FocusPane(4)));

        CommandUiFactory.PopulateMenu(MainMenu, commands);
        CommandUiFactory.ApplyKeyBindings(this, commands);
        WirePanes();

        announcements.AttachTo(this);
        viewModel.CloseRequested += (_, _) => Close();
        viewModel.PacketNavigationRequested += (_, index) => DataGridFocusHelper.FocusCell(PacketList, index, 0);
        viewModel.Details.HexSelectionRequested += (_, range) => SelectHexFromTree(range.Start, range.Length);
        viewModel.FilterErrorRequested += (_, range) => ShowFilterError(range.Start, range.Length);
        viewModel.PacketRevealRequested += (_, index) => RevealPacket(index);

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

    private void WirePanes()
    {
        TrackPane(PacketList, MainPane.PacketList);
        TrackPane(PacketDetails, MainPane.PacketDetails);
        TrackPane(HexView, MainPane.HexView);
        TrackPane(StatusText, MainPane.Status);
        TrackPane(FilterBox, MainPane.Filter);
        FilterBox.PreviewKeyDown += OnFilterPreviewKeyDown;

        // Ctrl+C em cada painel copia o item do painel. A associação local tem precedência sobre a cópia nativa
        // da tabela (que copiaria células soltas) e da caixa de texto (que copiaria deslocamentos e ASCII, ou nada sem seleção no status).
        BindCopy(PacketList, MainPane.PacketList);
        BindCopy(PacketDetails, MainPane.PacketDetails);
        BindCopy(HexView, MainPane.HexView);
        BindCopy(StatusText, MainPane.Status);

        // Shift+setas só na árvore: nos demais controles essas teclas mantêm o comportamento nativo (seleção de texto).
        PacketDetails.PreviewKeyDown += OnDetailsPreviewKeyDown;
        PacketDetails.AddHandler(TreeViewItem.SelectedEvent, new RoutedEventHandler(OnTreeItemSelected));
        HexView.SelectionChanged += OnHexSelectionChanged;
    }

    private void TrackPane(UIElement pane, MainPane id) =>
        pane.GotKeyboardFocus += (_, _) => _viewModel.ActivePane = id;

    private void BindCopy(UIElement pane, MainPane id) =>
        pane.CommandBindings.Add(new CommandBinding(
            ApplicationCommands.Copy,
            (_, e) =>
            {
                _viewModel.CopyFrom(id);
                e.Handled = true;
            },
            (_, e) =>
            {
                e.CanExecute = true;
                e.Handled = true;
            }));

    // Teclas da barra de filtro. Sem modificadores, para não interferir na edição (Shift+setas, Ctrl+setas).
    private void OnFilterPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (Keyboard.Modifiers != ModifierKeys.None)
        {
            return;
        }

        switch (e.Key)
        {
            case Key.Enter:
                _viewModel.ApplyFilterCommand.Execute(null);
                e.Handled = true;
                break;
            case Key.Escape when _viewModel.IsApplyingFilter || _viewModel.Filter.HasUnappliedChanges:
                _viewModel.CancelFilterCommand.Execute(null);
                FilterBox.CaretIndex = FilterBox.Text.Length;
                e.Handled = true;
                break;
            case Key.Up or Key.Down:
                _viewModel.RecallFilterHistory(older: e.Key == Key.Up);
                FilterBox.CaretIndex = FilterBox.Text.Length;
                e.Handled = true;
                break;
        }
    }

    // Erro no filtro: o cursor vai para o trecho com problema, para corrigi-lo sem procurar.
    private void ShowFilterError(int start, int length)
    {
        var textLength = FilterBox.Text.Length;
        start = Math.Clamp(start, 0, textLength);
        FilterBox.Focus();
        FilterBox.Select(start, Math.Clamp(length, 0, textLength - start));
    }

    // Depois de aplicar ou limpar um filtro, a linha selecionada fica visível; o foco só a acompanha se já estava na lista.
    private void RevealPacket(int index)
    {
        if (index < 0 || index >= PacketList.Items.Count)
        {
            return;
        }

        if (PacketList.IsKeyboardFocusWithin)
        {
            DataGridFocusHelper.FocusCell(PacketList, index, 0);
        }
        else
        {
            PacketList.ScrollIntoView(PacketList.Items[index]);
        }
    }

    private void OnDetailsPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (Keyboard.Modifiers != ModifierKeys.Shift || _viewModel.Details.SelectedNode is null)
        {
            return;
        }

        if (e.Key == Key.Right)
        {
            _viewModel.ExpandSubtreeCommand.Execute(null);
            e.Handled = true;
        }
        else if (e.Key == Key.Left)
        {
            _viewModel.CollapseSubtreeCommand.Execute(null);
            e.Handled = true;
        }
    }

    private static void OnTreeItemSelected(object sender, RoutedEventArgs e)
    {
        if (e.OriginalSource is TreeViewItem item)
        {
            item.BringIntoView();
        }
    }

    // Árvore → hexadecimal: destaca os bytes do campo sem mover o foco.
    private void SelectHexFromTree(int start, int length)
    {
        _selectingHexFromTree = true;
        try
        {
            HexView.Select(start, length);
            if (length > 0)
            {
                HexView.ScrollToLine(HexView.GetLineIndexFromCharacterIndex(start));
            }

            _viewModel.HexSelection = _viewModel.Details.Hex.BytesOfTextRange(start, length);
        }
        finally
        {
            _selectingHexFromTree = false;
        }
    }

    // Hexadecimal → árvore: apenas quando o usuário move o cursor no hexadecimal.
    private void OnHexSelectionChanged(object sender, RoutedEventArgs e)
    {
        if (_selectingHexFromTree || !HexView.IsKeyboardFocusWithin)
        {
            return;
        }

        var hex = _viewModel.Details.Hex;
        _viewModel.HexSelection = hex.BytesOfTextRange(HexView.SelectionStart, HexView.SelectionLength);
        _viewModel.Details.OnHexCaretMoved(hex.ByteAtTextIndex(HexView.CaretIndex));
    }
}
