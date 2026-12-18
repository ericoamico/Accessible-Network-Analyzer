using FlaUI.Core.Input;
using FlaUI.Core.WindowsAPI;

namespace NetworkAnalyzer.Accessibility.Tests.Automation;

/// <summary>
/// Testes de ponta a ponta com teclado real, verificados pelo UI Automation. Exigem uma sessão interativa
/// do Windows (estação de trabalho ou runner de CI com área de trabalho).
/// </summary>
[Trait("Category", "UI")]
public class KeyboardNavigationTests
{
    [Fact]
    public void Startup_FocusesPacketList()
    {
        using var app = RunningApplication.Launch();

        Assert.True(
            RunningApplication.WaitUntil(() => app.FocusedPaneName() == "Lista de pacotes"),
            $"Foco inicial esperado na lista de pacotes, mas estava em '{app.FocusedElement()?.Name}'.");
    }

    [Fact]
    public void F6_CyclesThroughPanesInOrder_AndShiftF6Reverses()
    {
        using var app = RunningApplication.Launch();
        Assert.True(RunningApplication.WaitUntil(() => app.FocusedPaneName() == "Lista de pacotes"));

        string[] forward = ["Detalhes do pacote", "Hexadecimal", "Status", "Filtro de exibição", "Lista de pacotes"];
        foreach (var expected in forward)
        {
            Keyboard.Type(VirtualKeyShort.F6);
            Assert.True(
                RunningApplication.WaitUntil(() => app.FocusedPaneName() == expected),
                $"F6 deveria levar a '{expected}', mas o foco está em '{app.FocusedElement()?.Name}'.");
        }

        Keyboard.TypeSimultaneously(VirtualKeyShort.SHIFT, VirtualKeyShort.F6);
        Assert.True(
            RunningApplication.WaitUntil(() => app.FocusedPaneName() == "Filtro de exibição"),
            $"Shift+F6 deveria voltar para 'Filtro de exibição', mas o foco está em '{app.FocusedElement()?.Name}'.");
    }

    [Theory]
    [InlineData(VirtualKeyShort.KEY_2, "Detalhes do pacote")]
    [InlineData(VirtualKeyShort.KEY_3, "Hexadecimal")]
    [InlineData(VirtualKeyShort.KEY_4, "Status")]
    public void CtrlNumber_FocusesPaneDirectly(VirtualKeyShort digit, string expected)
    {
        using var app = RunningApplication.Launch();
        Assert.True(RunningApplication.WaitUntil(() => app.FocusedPaneName() == "Lista de pacotes"));

        Keyboard.TypeSimultaneously(VirtualKeyShort.CONTROL, digit);

        Assert.True(
            RunningApplication.WaitUntil(() => app.FocusedPaneName() == expected),
            $"Ctrl+{digit} deveria levar a '{expected}', mas o foco está em '{app.FocusedElement()?.Name}'.");
    }

    [Fact]
    public void CtrlL_FocusesTheFilterBar()
    {
        using var app = RunningApplication.Launch();
        Assert.True(RunningApplication.WaitUntil(() => app.FocusedPaneName() == "Lista de pacotes"));

        Keyboard.TypeSimultaneously(VirtualKeyShort.CONTROL, VirtualKeyShort.KEY_L);

        Assert.True(
            RunningApplication.WaitUntil(() => app.FocusedPaneName() == "Filtro de exibição"),
            $"Ctrl+L deveria levar à barra de filtro, mas o foco está em '{app.FocusedElement()?.Name}'.");
    }

    [Fact]
    public void F1_OpensShortcutsDialog_AndEscapeReturnsFocus()
    {
        using var app = RunningApplication.Launch();
        Keyboard.TypeSimultaneously(VirtualKeyShort.CONTROL, VirtualKeyShort.KEY_3);
        Assert.True(RunningApplication.WaitUntil(() => app.FocusedPaneName() == "Hexadecimal"));

        Keyboard.Type(VirtualKeyShort.F1);

        Assert.True(
            RunningApplication.WaitUntil(() => app.MainWindow.ModalWindows.Any(w => w.Name == "Atalhos de teclado")),
            "O diálogo 'Atalhos de teclado' deveria abrir com F1.");
        Assert.True(
            RunningApplication.WaitUntil(() => IsInsideShortcutsGrid(app)),
            $"O foco deveria estar na tabela de atalhos, mas está em '{app.FocusedElement()?.Name}'.");

        Keyboard.Type(VirtualKeyShort.ESCAPE);

        Assert.True(
            RunningApplication.WaitUntil(() => app.MainWindow.ModalWindows.Length == 0),
            "Esc deveria fechar o diálogo.");
        Assert.True(
            RunningApplication.WaitUntil(() => app.FocusedPaneName() == "Hexadecimal"),
            $"O foco deveria voltar ao painel Hexadecimal, mas está em '{app.FocusedElement()?.Name}'.");
    }

    [Fact]
    public void MenuBar_ExposesTopLevelMenus()
    {
        using var app = RunningApplication.Launch();

        var menu = app.MainWindow.FindFirstDescendant(cf => cf.ByAutomationId("MainMenu"));

        Assert.NotNull(menu);
        var names = menu!.FindAllChildren().Select(c => c.Name).ToList();
        Assert.Equal(["Arquivo", "Editar", "Captura", "Filtros", "Navegar", "Ajuda"], names);
    }

    private static bool IsInsideShortcutsGrid(RunningApplication app)
    {
        var element = app.FocusedElement();
        while (element is not null)
        {
            if (element.AutomationId == "ShortcutsGrid")
            {
                return true;
            }

            element = element.Parent;
        }

        return false;
    }
}
