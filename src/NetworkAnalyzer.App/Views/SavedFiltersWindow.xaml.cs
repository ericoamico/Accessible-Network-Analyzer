using System.Windows;
using System.Windows.Input;
using NetworkAnalyzer.App.ViewModels;

namespace NetworkAnalyzer.App.Views;

public partial class SavedFiltersWindow : Window
{
    private readonly DisplayFilterViewModel _filters;

    public SavedFiltersWindow(DisplayFilterViewModel filters)
    {
        ArgumentNullException.ThrowIfNull(filters);
        _filters = filters;
        InitializeComponent();
        FilterList.ItemsSource = filters.Saved;
        if (filters.Saved.Count > 0)
        {
            FilterList.SelectedIndex = 0;
        }

        Loaded += (_, _) => FocusSelected();
    }

    public SavedDisplayFilter? Chosen { get; private set; }

    private void OnApply(object sender, RoutedEventArgs e)
    {
        if (FilterList.SelectedItem is SavedDisplayFilter filter)
        {
            Chosen = filter;
            DialogResult = true;
        }
    }

    private void OnDelete(object sender, RoutedEventArgs e) => DeleteSelected();

    private void OnListKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Delete)
        {
            DeleteSelected();
            e.Handled = true;
        }
    }

    private void DeleteSelected()
    {
        if (FilterList.SelectedItem is not SavedDisplayFilter filter)
        {
            return;
        }

        var index = FilterList.SelectedIndex;
        _filters.Delete(filter);
        if (_filters.Saved.Count == 0)
        {
            // Sem itens, o foco vai para Fechar, que o leitor de tela anuncia.
            CloseButton.Focus();
            return;
        }

        FilterList.SelectedIndex = Math.Min(index, _filters.Saved.Count - 1);
        FocusSelected();
    }

    private void FocusSelected()
    {
        FilterList.UpdateLayout();
        if (FilterList.ItemContainerGenerator.ContainerFromIndex(FilterList.SelectedIndex) is UIElement item)
        {
            item.Focus();
        }
        else
        {
            FilterList.Focus();
        }
    }
}
