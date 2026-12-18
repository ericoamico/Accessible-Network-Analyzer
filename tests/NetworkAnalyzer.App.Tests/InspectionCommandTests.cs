using System.Globalization;
using Microsoft.Extensions.Logging.Abstractions;
using NetworkAnalyzer.App.Commands;
using NetworkAnalyzer.App.ViewModels;
using NetworkAnalyzer.Core.Accessibility;
using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Workspace;

namespace NetworkAnalyzer.App.Tests;

/// <summary>Comandos de inspeção da Etapa 3: seleção, cópia, leitura, pesquisa e "ir para".</summary>
public class InspectionCommandTests
{
    private static readonly CultureInfo PtBr = CultureInfo.GetCultureInfo("pt-BR");

    private readonly RecordingDialogs _dialogs = new();
    private readonly FakeWorkspace _workspace = new();
    private readonly RecordingAnnouncer _announcer = new();
    private readonly ManualScheduler _ui = new();
    private readonly RecordingClipboard _clipboard = new();
    private readonly RecordingSettings _settings = new();
    private readonly FakeUpdateService _updates = new();

    private MainWindowViewModel CreateWithPackets(long count = 10)
    {
        var vm = new MainWindowViewModel(_dialogs, _workspace, _announcer, _ui, TestDecoding.Dissector, _clipboard,
            TestFiltering.Compiler, TestFiltering.Scanner, _settings, _updates,
            NullLogger<MainWindowViewModel>.Instance, PtBr);
        _workspace.Packets = new FakePacketStore(count);
        _workspace.Publish(FakeWorkspace.Snapshot(CaptureState.Stopped, count));
        _ui.RunAll();
        _announcer.Messages.Clear();
        return vm;
    }

    private string LastMessage => _announcer.Messages[^1].Message;

    [Fact]
    public void SelectingAPacket_LoadsItsDetails()
    {
        var vm = CreateWithPackets();

        vm.SelectedPacket = vm.Packets[4];

        Assert.Equal(5, vm.Details.Row?.Number);
        Assert.Contains(vm.Details.Roots, r => r.Key == "dns");
        Assert.NotEmpty(vm.Details.Hex.Text);

        vm.SelectedPacket = null;
        Assert.Empty(vm.Details.Roots);
    }

    [Fact]
    public void Copy_UsesTheActivePane()
    {
        var vm = CreateWithPackets();
        vm.SelectedPacket = vm.Packets[0];

        vm.ActivePane = MainPane.PacketList;
        vm.CopyCommand.Execute(null);
        Assert.Equal(vm.Packets[0].ToClipboardText(), _clipboard.Texts[^1]);
        Assert.Equal("Linha do pacote 1 copiada.", LastMessage);

        vm.ActivePane = MainPane.PacketDetails;
        vm.CopyCommand.Execute(null);
        Assert.Equal("Nenhum campo selecionado para copiar.", LastMessage);

        vm.Details.AllNodes().Single(n => n.Key == "ip/ip.src").IsSelected = true;
        vm.CopyCommand.Execute(null);
        Assert.Equal("Origem: 10.0.0.1", _clipboard.Texts[^1]);
        Assert.Equal("Campo copiado.", LastMessage);

        vm.ActivePane = MainPane.HexView;
        vm.HexSelection = (26, 4);
        vm.CopyCommand.Execute(null);
        Assert.Equal("0a 00 00 01", _clipboard.Texts[^1]);
        Assert.Equal("4 bytes copiados em hexadecimal.", LastMessage);
    }

    [Fact]
    public void Copy_WithoutSelection_Explains()
    {
        var vm = CreateWithPackets();

        vm.CopyFrom(MainPane.PacketList);
        vm.CopyPacketCommand.Execute(null);

        Assert.Empty(_clipboard.Texts);
        Assert.All(_announcer.Messages, m => Assert.Equal(PacketDetailsViewModel.NoPacketText, m.Message));
    }

    [Fact]
    public void CopyPacket_CopiesSummaryAndTree()
    {
        var vm = CreateWithPackets();
        vm.SelectedPacket = vm.Packets[4];

        vm.CopyPacketCommand.Execute(null);

        Assert.StartsWith(vm.Packets[4].AutomationName, _clipboard.Texts[^1], StringComparison.Ordinal);
        Assert.Contains("Domain Name System", _clipboard.Texts[^1], StringComparison.Ordinal);
        Assert.Equal("Pacote 5 copiado como texto.", LastMessage);
    }

    [Fact]
    public void ClipboardFailure_IsAnnouncedAsImportant()
    {
        var vm = CreateWithPackets();
        vm.SelectedPacket = vm.Packets[0];
        _clipboard.Available = false;

        vm.CopyFrom(MainPane.PacketList);

        Assert.Equal(AnnouncementImportance.Important, _announcer.Messages[^1].Importance);
        Assert.Contains("área de transferência", LastMessage, StringComparison.Ordinal);
    }

    [Fact]
    public void ReadCommands_AnnounceSummaryAndCurrentByte()
    {
        var vm = CreateWithPackets();
        vm.ReadPacketSummaryCommand.Execute(null);
        Assert.Equal(PacketDetailsViewModel.NoPacketText, LastMessage);

        vm.SelectedPacket = vm.Packets[0];
        vm.ReadPacketSummaryCommand.Execute(null);
        Assert.Equal(vm.Packets[0].AutomationName, LastMessage);

        vm.Details.OnHexCaretMoved(26);
        vm.ReadCurrentByteCommand.Execute(null);
        Assert.StartsWith("Byte 27 de 46", LastMessage, StringComparison.Ordinal);
        Assert.Contains("Origem: 10.0.0.1", LastMessage, StringComparison.Ordinal);
    }

    [Fact]
    public void SubtreeCommands_ActOnTheSelectedNode()
    {
        var vm = CreateWithPackets();
        vm.ExpandSubtreeCommand.Execute(null);
        Assert.Equal("Nenhum nó selecionado na árvore de detalhes.", LastMessage);

        vm.SelectedPacket = vm.Packets[0];
        var ip = vm.Details.Roots.Single(r => r.Key == "ip");
        ip.IsSelected = true;

        vm.ExpandSubtreeCommand.Execute(null);
        Assert.All(ip.SelfAndDescendants().Where(n => n.Children.Count > 0), n => Assert.True(n.IsExpanded));

        vm.CollapseSubtreeCommand.Execute(null);
        Assert.All(ip.SelfAndDescendants(), n => Assert.False(n.IsExpanded));
    }

    [Fact]
    public async Task Find_NavigatesForwardAndBackward_WithWrapAround()
    {
        var vm = CreateWithPackets();
        var navigations = new List<int>();
        vm.PacketNavigationRequested += (_, index) => navigations.Add(index);
        _dialogs.TextAnswers.Enqueue("dns");

        await vm.FindCommand.ExecuteAsync(null);
        Assert.Equal(4, vm.SelectedPacket?.Index);

        await vm.FindNextCommand.ExecuteAsync(null);
        Assert.Equal(9, vm.SelectedPacket?.Index);

        await vm.FindNextCommand.ExecuteAsync(null);
        Assert.Equal(4, vm.SelectedPacket?.Index);
        Assert.Equal("A pesquisa recomeçou do início da lista.", LastMessage);

        await vm.FindPreviousCommand.ExecuteAsync(null);
        Assert.Equal(9, vm.SelectedPacket?.Index);
        Assert.Equal("A pesquisa recomeçou do fim da lista.", LastMessage);

        Assert.Equal([4, 9, 4, 9], navigations);
        Assert.Single(_dialogs.TextPrompts);
    }

    [Fact]
    public async Task Find_IsCaseInsensitive_AndSearchesAddresses()
    {
        var vm = CreateWithPackets();
        _dialogs.TextAnswers.Enqueue("PACOTE9.EXEMPLO");
        await vm.FindCommand.ExecuteAsync(null);
        Assert.Equal(9, vm.SelectedPacket?.Index);

        _dialogs.TextAnswers.Enqueue("10.0.0.3");
        await vm.FindCommand.ExecuteAsync(null);
        Assert.Equal(2, vm.SelectedPacket?.Index);
    }

    [Fact]
    public async Task Find_NotFound_KeepsSelection()
    {
        var vm = CreateWithPackets();
        vm.SelectedPacket = vm.Packets[1];
        _dialogs.TextAnswers.Enqueue("inexistente");

        await vm.FindCommand.ExecuteAsync(null);

        Assert.Equal(1, vm.SelectedPacket?.Index);
        Assert.Equal("Nenhum pacote contém “inexistente”.", LastMessage);
    }

    [Fact]
    public async Task FindNext_WithoutPreviousSearch_OpensThePrompt_AndCancelDoesNothing()
    {
        var vm = CreateWithPackets();
        _dialogs.TextAnswers.Enqueue(null);

        await vm.FindNextCommand.ExecuteAsync(null);

        Assert.Single(_dialogs.TextPrompts);
        Assert.Null(vm.SelectedPacket);
        Assert.Empty(_announcer.Messages);
    }

    [Fact]
    public async Task Find_OnEmptyList_Explains()
    {
        var vm = CreateWithPackets(0);
        _dialogs.TextAnswers.Enqueue("dns");

        await vm.FindCommand.ExecuteAsync(null);

        Assert.Equal("A lista de pacotes está vazia.", LastMessage);
    }

    [Fact]
    public void GoToPacket_ValidNumber_SelectsAndRequestsFocus()
    {
        var vm = CreateWithPackets();
        int? navigated = null;
        vm.PacketNavigationRequested += (_, index) => navigated = index;
        _dialogs.TextAnswers.Enqueue(" 7 ");

        vm.GoToPacketCommand.Execute(null);

        Assert.Equal(6, vm.SelectedPacket?.Index);
        Assert.Equal(6, navigated);
    }

    [Theory]
    [InlineData("0")]
    [InlineData("11")]
    [InlineData("abc")]
    public void GoToPacket_InvalidNumber_IsExplained(string answer)
    {
        var vm = CreateWithPackets();
        _dialogs.TextAnswers.Enqueue(answer);

        vm.GoToPacketCommand.Execute(null);

        Assert.Null(vm.SelectedPacket);
        Assert.Equal($"Número inválido: {answer}. A lista tem 10 pacotes.", LastMessage);
        Assert.Equal(AnnouncementImportance.Important, _announcer.Messages[^1].Importance);
    }

    [Fact]
    public void GoToPacket_OnEmptyList_DoesNotPrompt()
    {
        var vm = CreateWithPackets(0);

        vm.GoToPacketCommand.Execute(null);

        Assert.Empty(_dialogs.TextPrompts);
        Assert.Equal("A lista de pacotes está vazia.", LastMessage);
    }

    [Fact]
    public void NewCapture_ClearsSelectionAndDetails()
    {
        var vm = CreateWithPackets();
        vm.SelectedPacket = vm.Packets[3];

        _workspace.Packets = new FakePacketStore(2);
        _workspace.Publish(FakeWorkspace.Snapshot(CaptureState.Running, 2, generation: 2));
        _ui.RunAll();

        Assert.Null(vm.SelectedPacket);
        Assert.Empty(vm.Details.Roots);
        Assert.Equal(2, vm.Packets.Count);
    }

    [Fact]
    public void PaneScopedCommands_AreCopyAndSubtree()
    {
        Assert.Equal(
            [AppCommands.Copy.Id, AppCommands.ExpandSubtree.Id, AppCommands.CollapseSubtree.Id],
            AppCommands.All.Where(c => c.PaneScoped).Select(c => c.Id));
    }
}
