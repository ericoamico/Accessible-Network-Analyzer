using System.Buffers.Binary;
using FlaUI.Core.AutomationElements;
using FlaUI.Core.Definitions;
using FlaUI.Core.Input;
using FlaUI.Core.WindowsAPI;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Storage.Formats;

namespace NetworkAnalyzer.Accessibility.Tests.Automation;

/// <summary>
/// Inspeção na aplicação real (Etapa 3): a árvore de detalhes expõe os protocolos com nomes, a seleção na árvore
/// destaca os bytes no painel hexadecimal sem mover o foco, e Ctrl+G leva ao pacote pedido.
/// </summary>
[Trait("Category", "UI")]
public sealed class InspectionTests : IDisposable
{
    internal const int PacketCount = 30;

    private readonly string _directory = TestEnvironment.CreateDataDirectory();

    public void Dispose() => TestEnvironment.TryDelete(_directory);

    /// <summary>Pacotes Ethernet/IPv4/UDP de 10.0.0.(i+1):(1024+i) para 192.168.1.1:9999.</summary>
    internal static string CreateCapture(string directory)
    {
        var path = Path.Combine(directory, "inspecao.pcapng");
        using var stream = File.Create(path);
        using var writer = new PcapNgWriter(stream);
        var iface = writer.AddInterface(LinkType.Ethernet, 65535);
        for (var i = 0; i < PacketCount; i++)
        {
            var frame = new byte[14 + 20 + 8 + 4];
            byte[] macs = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x08, 0x00];
            macs.CopyTo(frame, 0);
            frame[14] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(16), 32);
            frame[22] = 64;
            frame[23] = 17;
            frame[26] = 10;
            frame[29] = (byte)(i + 1);
            frame[30] = 192;
            frame[31] = 168;
            frame[32] = 1;
            frame[33] = 1;
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(34), (ushort)(1024 + i));
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(36), 9999);
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(38), 12);
            writer.WriteEnhancedPacket(iface, new PacketTimestamp(i * 1_000_000L), frame, frame.Length);
        }

        return path;
    }

    internal static string? FocusedRowName(RunningApplication app)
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

    internal static AutomationElement Find(RunningApplication app, string automationId) =>
        app.MainWindow.FindFirstDescendant(cf => cf.ByAutomationId(automationId))
        ?? throw new InvalidOperationException($"Elemento '{automationId}' não encontrado.");

    internal static RunningApplication LaunchWithPackets(string file)
    {
        var app = RunningApplication.Launch("--replay", file, "--replay-rate", "1000");
        var grid = Find(app, "PacketList");
        Assert.True(
            RunningApplication.WaitUntil(() => grid.Patterns.Grid.Pattern.RowCount.Value >= PacketCount, TimeSpan.FromSeconds(15)),
            "A reprodução não carregou todos os pacotes.");
        Keyboard.TypeSimultaneously(VirtualKeyShort.CONTROL, VirtualKeyShort.HOME);
        Assert.True(
            RunningApplication.WaitUntil(() => FocusedRowName(app)?.StartsWith("Pacote 1, UDP, de 10.0.0.1 para 192.168.1.1", StringComparison.Ordinal) == true),
            $"O foco deveria estar no pacote 1 (UDP), mas está em '{FocusedRowName(app)}'.");
        return app;
    }

    [Fact]
    public void DetailsTree_ExposesProtocols_AndSelectionHighlightsBytesWithoutMovingFocus()
    {
        using var app = LaunchWithPackets(CreateCapture(_directory));
        var tree = Find(app, "PacketDetails");
        var hex = Find(app, "HexView");

        Assert.True(
            RunningApplication.WaitUntil(() => tree.FindAllChildren(cf => cf.ByControlType(ControlType.TreeItem)).Length >= 4),
            "A árvore de detalhes deveria mostrar os protocolos do pacote selecionado.");
        var names = tree.FindAllChildren(cf => cf.ByControlType(ControlType.TreeItem)).Select(i => i.Name).ToList();
        Assert.Contains(names, n => n.StartsWith("Ethernet II", StringComparison.Ordinal));
        Assert.Contains(names, n => n.StartsWith("Internet Protocol versão 4", StringComparison.Ordinal));
        Assert.Contains(names, n => n.StartsWith("User Datagram Protocol", StringComparison.Ordinal));
        Assert.False(string.IsNullOrWhiteSpace(hex.AsTextBox().Text));

        Keyboard.TypeSimultaneously(VirtualKeyShort.CONTROL, VirtualKeyShort.KEY_2);
        Assert.True(RunningApplication.WaitUntil(() => app.FocusedPaneName() == "Detalhes do pacote"));
        Keyboard.Type(VirtualKeyShort.HOME);
        Keyboard.Type(VirtualKeyShort.DOWN);

        Assert.True(
            RunningApplication.WaitUntil(() => app.FocusedElement()?.Name?.StartsWith("Ethernet II", StringComparison.Ordinal) == true),
            $"O foco deveria estar no nó Ethernet, mas está em '{app.FocusedElement()?.Name}'.");
        Assert.True(
            RunningApplication.WaitUntil(() => SelectedHex(hex).Length > 0),
            "Selecionar um nó deveria destacar os bytes correspondentes no painel hexadecimal.");
        Assert.Equal("Detalhes do pacote", app.FocusedPaneName());

        // Shift+Seta para a direita expande o nó e todos os descendentes.
        Keyboard.TypeSimultaneously(VirtualKeyShort.SHIFT, VirtualKeyShort.RIGHT);
        var ethernet = tree.FindAllChildren(cf => cf.ByControlType(ControlType.TreeItem))
            .First(i => i.Name.StartsWith("Ethernet II", StringComparison.Ordinal));
        Assert.True(RunningApplication.WaitUntil(() =>
            ethernet.Patterns.ExpandCollapse.Pattern.ExpandCollapseState.Value == ExpandCollapseState.Expanded));
        Assert.Equal("Detalhes do pacote", app.FocusedPaneName());
    }

    [Fact]
    public void GoToPacket_MovesFocusToTheRequestedRow()
    {
        using var app = LaunchWithPackets(CreateCapture(_directory));

        Keyboard.TypeSimultaneously(VirtualKeyShort.CONTROL, VirtualKeyShort.KEY_G);
        Assert.True(
            RunningApplication.WaitUntil(() => app.FocusedElement()?.AutomationId == "ValueBox"),
            $"O diálogo Ir para o pacote deveria focar a caixa de texto, mas o foco está em '{app.FocusedElement()?.Name}'.");
        Keyboard.TypeSimultaneously(VirtualKeyShort.CONTROL, VirtualKeyShort.KEY_A);
        Keyboard.Type("25");
        Keyboard.Type(VirtualKeyShort.RETURN);

        Assert.True(
            RunningApplication.WaitUntil(() => FocusedRowName(app)?.StartsWith("Pacote 25,", StringComparison.Ordinal) == true),
            $"O foco deveria estar no pacote 25, mas está em '{FocusedRowName(app)}'.");
        Assert.Equal("Lista de pacotes", app.FocusedPaneName());
    }

    private static string SelectedHex(AutomationElement hex)
    {
        var selection = hex.Patterns.Text.Pattern.GetSelection();
        return selection.Length == 0 ? string.Empty : selection[0].GetText(-1).Trim();
    }
}
