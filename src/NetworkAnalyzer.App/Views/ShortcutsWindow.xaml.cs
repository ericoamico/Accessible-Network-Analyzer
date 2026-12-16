using System.Windows;
using NetworkAnalyzer.App.Accessibility;
using NetworkAnalyzer.App.Services;

namespace NetworkAnalyzer.App.Views;

public partial class ShortcutsWindow : Window
{
    public ShortcutsWindow(IReadOnlyList<ShortcutRow> rows)
    {
        ArgumentNullException.ThrowIfNull(rows);
        InitializeComponent();
        ShortcutsGrid.ItemsSource = rows;

        // Seleciona a primeira linha para que o leitor de tela anuncie conteúdo ao abrir, e não uma tabela "vazia".
        Loaded += (_, _) =>
        {
            if (rows.Count > 0)
            {
                DataGridFocusHelper.FocusCell(ShortcutsGrid, 0, 0);
            }
        };
    }
}
