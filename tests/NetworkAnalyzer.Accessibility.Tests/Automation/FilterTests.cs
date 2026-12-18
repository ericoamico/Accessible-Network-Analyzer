using FlaUI.Core.Input;
using FlaUI.Core.WindowsAPI;

namespace NetworkAnalyzer.Accessibility.Tests.Automation;

/// <summary>
/// Barra de filtro na aplicação real (Etapa 4): o estado do texto fica no ItemStatus, Enter aplica sem tirar o foco
/// da barra, um erro mantém a lista como estava e Ctrl+Shift+L remove o filtro.
/// </summary>
[Trait("Category", "UI")]
public sealed class FilterTests : IDisposable
{
    private readonly string _directory = TestEnvironment.CreateDataDirectory();

    public void Dispose() => TestEnvironment.TryDelete(_directory);

    [Fact]
    public void FilterBar_AppliesWithEnter_ReportsErrors_AndClearsWithCtrlShiftL()
    {
        using var app = InspectionTests.LaunchWithPackets(InspectionTests.CreateCapture(_directory));
        var grid = InspectionTests.Find(app, "PacketList");
        var box = InspectionTests.Find(app, "FilterBox");

        Keyboard.TypeSimultaneously(VirtualKeyShort.CONTROL, VirtualKeyShort.KEY_L);
        Assert.True(RunningApplication.WaitUntil(() => app.FocusedPaneName() == "Filtro de exibição"));

        Keyboard.Type("udp.srcport <");
        Assert.True(
            RunningApplication.WaitUntil(() => box.Properties.ItemStatus.ValueOrDefault?.StartsWith("Filtro inválido.", StringComparison.Ordinal) == true),
            $"O ItemStatus deveria indicar o erro, mas é '{box.Properties.ItemStatus.ValueOrDefault}'.");
        Keyboard.Type(VirtualKeyShort.RETURN);
        Thread.Sleep(300);
        Assert.Equal(InspectionTests.PacketCount, grid.Patterns.Grid.Pattern.RowCount.Value);
        Assert.Equal("Filtro de exibição", app.FocusedPaneName());

        // Portas de origem 1024 a 1053: dez pacotes têm porta menor que 1034.
        Keyboard.TypeSimultaneously(VirtualKeyShort.CONTROL, VirtualKeyShort.KEY_A);
        Keyboard.Type("udp.srcport < 1034");
        Keyboard.Type(VirtualKeyShort.RETURN);
        Assert.True(
            RunningApplication.WaitUntil(() => grid.Patterns.Grid.Pattern.RowCount.Value == 10),
            $"O filtro deveria deixar 10 pacotes, mas a lista tem {grid.Patterns.Grid.Pattern.RowCount.Value}.");
        Assert.True(RunningApplication.WaitUntil(() => box.Properties.ItemStatus.ValueOrDefault == "Filtro válido e em vigor."));
        Assert.Equal("Filtro de exibição", app.FocusedPaneName());

        Keyboard.TypeSimultaneously(VirtualKeyShort.CONTROL, VirtualKeyShort.SHIFT, VirtualKeyShort.KEY_L);
        Assert.True(
            RunningApplication.WaitUntil(() => grid.Patterns.Grid.Pattern.RowCount.Value == InspectionTests.PacketCount),
            "Ctrl+Shift+L deveria mostrar todos os pacotes de novo.");
        Assert.Equal(string.Empty, box.Patterns.Value.Pattern.Value.Value);
    }
}
