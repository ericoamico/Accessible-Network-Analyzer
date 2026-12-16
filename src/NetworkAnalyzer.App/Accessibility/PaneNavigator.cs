using System.Windows;
using System.Windows.Input;

namespace NetworkAnalyzer.App.Accessibility;

/// <summary>Painel navegável da janela principal.</summary>
/// <param name="Name">Nome do painel (igual ao nome acessível do seu controle principal).</param>
/// <param name="FocusTarget">Controle que recebe o foco quando o painel é ativado.</param>
public sealed record NavigablePane(string Name, IInputElement FocusTarget);

/// <summary>
/// Navegação entre painéis por F6/Shift+F6 (convenção do Windows) e atalhos diretos.
/// O foco só é movido aqui, em resposta a um comando explícito do usuário.
/// </summary>
public sealed class PaneNavigator
{
    private readonly IReadOnlyList<NavigablePane> _panes;

    public PaneNavigator(IReadOnlyList<NavigablePane> panes)
    {
        ArgumentNullException.ThrowIfNull(panes);
        if (panes.Count == 0)
        {
            throw new ArgumentException("É necessário ao menos um painel.", nameof(panes));
        }

        _panes = panes;
    }

    public IReadOnlyList<NavigablePane> Panes => _panes;

    /// <summary>Índice do painel que contém o foco do teclado, ou -1.</summary>
    public int CurrentIndex()
    {
        for (var i = 0; i < _panes.Count; i++)
        {
            if (_panes[i].FocusTarget is UIElement element && element.IsKeyboardFocusWithin)
            {
                return i;
            }
        }

        return -1;
    }

    public bool FocusNext() => FocusPane(NextIndex(CurrentIndex(), _panes.Count, forward: true));

    public bool FocusPrevious() => FocusPane(NextIndex(CurrentIndex(), _panes.Count, forward: false));

    public bool FocusPane(int index)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(index);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(index, _panes.Count);
        var target = _panes[index].FocusTarget;
        return Keyboard.Focus(target) == target || (target is UIElement element && element.IsKeyboardFocusWithin);
    }

    /// <summary>
    /// Próximo índice em ciclo. Sem painel atual (<paramref name="current"/> = -1), avançar vai para o primeiro
    /// e retroceder vai para o último.
    /// </summary>
    public static int NextIndex(int current, int count, bool forward)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(count);
        ArgumentOutOfRangeException.ThrowIfLessThan(current, -1);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(current, count);
        if (current < 0)
        {
            return forward ? 0 : count - 1;
        }

        return forward ? (current + 1) % count : (current - 1 + count) % count;
    }
}
