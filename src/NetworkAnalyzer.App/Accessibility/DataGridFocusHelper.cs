using System.Windows.Controls;
using System.Windows.Input;

namespace NetworkAnalyzer.App.Accessibility;

/// <summary>
/// Coloca o foco do teclado em uma célula de <see cref="DataGrid"/>. Focar o DataGrid em si deixa o leitor de
/// tela sem linha atual; focar a célula faz com que as setas naveguem imediatamente e o conteúdo seja anunciado.
/// </summary>
public static class DataGridFocusHelper
{
    public static bool FocusCell(DataGrid grid, int rowIndex, int columnIndex)
    {
        ArgumentNullException.ThrowIfNull(grid);
        if (rowIndex < 0 || rowIndex >= grid.Items.Count || columnIndex < 0 || columnIndex >= grid.Columns.Count)
        {
            return false;
        }

        var item = grid.Items[rowIndex];
        var column = grid.Columns[columnIndex];
        grid.SelectedItem = item;
        grid.CurrentCell = new DataGridCellInfo(item, column);
        grid.ScrollIntoView(item, column);
        grid.UpdateLayout();

        if (grid.ItemContainerGenerator.ContainerFromIndex(rowIndex) is not DataGridRow row)
        {
            return false;
        }

        if (column.GetCellContent(row)?.Parent is DataGridCell cell)
        {
            return Keyboard.Focus(cell) == cell;
        }

        return Keyboard.Focus(row) == row;
    }
}
