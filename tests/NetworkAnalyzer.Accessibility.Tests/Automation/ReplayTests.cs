using FlaUI.Core.AutomationElements;
using FlaUI.Core.Input;
using FlaUI.Core.WindowsAPI;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Storage.Formats;

namespace NetworkAnalyzer.Accessibility.Tests.Automation;

/// <summary>
/// Captura simulada (reprodução de arquivo) na aplicação real: a lista cresce sem roubar o foco nem mover a seleção,
/// que é o requisito central para o uso com leitor de tela durante uma captura.
/// </summary>
[Trait("Category", "UI")]
public sealed class ReplayTests : IDisposable
{
    private readonly string _directory = TestEnvironment.CreateDataDirectory();

    public void Dispose() => TestEnvironment.TryDelete(_directory);

    private string CreateCapture(int packets)
    {
        var path = Path.Combine(_directory, "replay.pcapng");
        using var stream = File.Create(path);
        using var writer = new PcapNgWriter(stream);
        var iface = writer.AddInterface(LinkType.Ethernet, 65535);
        var data = new byte[64];
        for (var i = 0; i < packets; i++)
        {
            writer.WriteEnhancedPacket(iface, new PacketTimestamp(i * 1_000_000L), data, data.Length);
        }

        return path;
    }

    private static int RowCount(AutomationElement grid) => grid.Patterns.Grid.Pattern.RowCount.Value;

    /// <summary>Nome da linha que contém o elemento com foco (a célula focada fica dentro da linha).</summary>
    private static string? FocusedRowName(RunningApplication app)
    {
        var element = app.FocusedElement();
        while (element is not null)
        {
            if (element.Name?.StartsWith("Pacote ", StringComparison.Ordinal) == true)
            {
                return element.Name;
            }

            element = element.Parent;
        }

        return null;
    }

    [Fact]
    public void Replay_GrowsTheList_WithoutMovingFocusOrSelection()
    {
        var file = CreateCapture(1000);
        using var app = RunningApplication.Launch("--replay", file, "--replay-rate", "1000", "--replay-loop");
        var grid = app.MainWindow.FindFirstDescendant(cf => cf.ByAutomationId("PacketList"))
            ?? throw new InvalidOperationException("Lista de pacotes não encontrada.");

        Assert.True(RunningApplication.WaitUntil(() => RowCount(grid) >= 20, TimeSpan.FromSeconds(15)), "A reprodução não acrescentou pacotes.");

        Keyboard.TypeSimultaneously(VirtualKeyShort.CONTROL, VirtualKeyShort.HOME);
        Assert.True(
            RunningApplication.WaitUntil(() => FocusedRowName(app)?.StartsWith("Pacote 1,", StringComparison.Ordinal) == true),
            $"O foco deveria estar no pacote 1, mas está em '{app.FocusedElement()?.Name}'.");

        var before = RowCount(grid);
        Thread.Sleep(TimeSpan.FromSeconds(2));

        Assert.True(RowCount(grid) > before, "A lista deveria continuar crescendo durante a reprodução.");
        Assert.Equal("Lista de pacotes", app.FocusedPaneName());
        Assert.StartsWith("Pacote 1,", FocusedRowName(app), StringComparison.Ordinal);

        // A seta para baixo continua navegando normalmente durante a captura.
        Keyboard.Type(VirtualKeyShort.DOWN);
        Assert.True(
            RunningApplication.WaitUntil(() => FocusedRowName(app)?.StartsWith("Pacote 2,", StringComparison.Ordinal) == true),
            $"Seta para baixo deveria levar ao pacote 2, mas o foco está em '{FocusedRowName(app)}'.");
    }

    [Fact]
    public void StatusText_DoesNotChangeWhileFocused_AndF5Refreshes()
    {
        var file = CreateCapture(1000);
        using var app = RunningApplication.Launch("--replay", file, "--replay-rate", "500", "--replay-loop");
        var status = app.MainWindow.FindFirstDescendant(cf => cf.ByAutomationId("StatusText"))?.AsTextBox()
            ?? throw new InvalidOperationException("Barra de status não encontrada.");
        Assert.True(
            RunningApplication.WaitUntil(() => status.Text.StartsWith("Reproduzindo", StringComparison.Ordinal), TimeSpan.FromSeconds(15)),
            $"Status inesperado: '{status.Text}'.");

        Keyboard.TypeSimultaneously(VirtualKeyShort.CONTROL, VirtualKeyShort.KEY_4);
        Assert.True(RunningApplication.WaitUntil(() => app.FocusedPaneName() == "Status"));
        var frozen = status.Text;
        Thread.Sleep(TimeSpan.FromSeconds(1.5));
        Assert.Equal(frozen, status.Text);

        Keyboard.Type(VirtualKeyShort.F5);
        Assert.True(RunningApplication.WaitUntil(() => status.Text != frozen), "F5 deveria atualizar o status.");
    }
}
