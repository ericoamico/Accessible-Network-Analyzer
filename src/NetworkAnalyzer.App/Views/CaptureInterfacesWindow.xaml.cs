using System.Windows;
using System.Windows.Input;
using NetworkAnalyzer.App.Accessibility;
using NetworkAnalyzer.App.ViewModels;
using NetworkAnalyzer.Core.Capture;

namespace NetworkAnalyzer.App.Views;

public partial class CaptureInterfacesWindow : Window
{
    private readonly CaptureInterfacesViewModel _viewModel;

    public CaptureInterfacesWindow(CaptureInterfacesViewModel viewModel, CaptureOptions? previous)
    {
        ArgumentNullException.ThrowIfNull(viewModel);
        _viewModel = viewModel;
        InitializeComponent();
        DataContext = viewModel;

        InputBindings.Add(new KeyBinding(viewModel.RefreshCommand, Key.F5, ModifierKeys.None));
        InterfaceList.MouseDoubleClick += (_, _) => viewModel.StartCommand.Execute(null);
        viewModel.CloseRequested += OnCloseRequested;
        viewModel.FocusRequested += (_, field) => FocusField(field);

        // Foco inicial no campo de estado enquanto as interfaces carregam; depois, na interface selecionada.
        Loaded += async (_, _) =>
        {
            EnvironmentText.Focus();
            await viewModel.LoadAsync(previous);
            FocusField(viewModel.CanCapture && viewModel.Interfaces.Count > 0
                ? CaptureInterfacesField.Interfaces
                : CaptureInterfacesField.Environment);
        };
    }

    private void OnCloseRequested(object? sender, bool confirmed)
    {
        DialogResult = confirmed;
        Close();
    }

    private void FocusField(CaptureInterfacesField field)
    {
        switch (field)
        {
            case CaptureInterfacesField.Interfaces when _viewModel.Interfaces.Count > 0:
                var index = _viewModel.SelectedInterface is { } selected ? _viewModel.Interfaces.IndexOf(selected) : 0;
                DataGridFocusHelper.FocusCell(InterfaceList, Math.Max(0, index), 0);
                break;
            case CaptureInterfacesField.Filter:
                FilterBox.Focus();
                FilterBox.SelectAll();
                break;
            default:
                EnvironmentText.Focus();
                break;
        }
    }
}
