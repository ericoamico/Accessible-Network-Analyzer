using System.Globalization;
using Microsoft.Extensions.Logging.Abstractions;
using NetworkAnalyzer.App.ViewModels;
using NetworkAnalyzer.Core.Accessibility;
using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Workspace;

namespace NetworkAnalyzer.App.Tests;

/// <summary>Filtro de exibição na janela principal: aplicar, cancelar, limpar, seleção, captura em andamento e anúncios.</summary>
public class FilteringCommandTests
{
    private static readonly CultureInfo PtBr = CultureInfo.GetCultureInfo("pt-BR");

    private readonly RecordingDialogs _dialogs = new();
    private readonly FakeWorkspace _workspace = new();
    private readonly RecordingAnnouncer _announcer = new();
    private readonly ManualScheduler _ui = new();
    private readonly RecordingClipboard _clipboard = new();
    private readonly RecordingSettings _settings = new();
    private readonly FakeUpdateService _updates = new();

    private MainWindowViewModel CreateWithPackets(long count = 10, CaptureState state = CaptureState.Stopped)
    {
        var vm = new MainWindowViewModel(_dialogs, _workspace, _announcer, _ui, TestDecoding.Dissector, _clipboard,
            TestFiltering.Compiler, TestFiltering.Scanner, _settings, _updates, NullLogger<MainWindowViewModel>.Instance, PtBr);
        _workspace.Packets = new FakePacketStore(count);
        _workspace.Publish(FakeWorkspace.Snapshot(state, count));
        _ui.RunAll();
        _announcer.Messages.Clear();
        return vm;
    }

    private async Task Apply(MainWindowViewModel vm, string text)
    {
        vm.Filter.Text = text;
        await vm.ApplyFilterCommand.ExecuteAsync(null);
        _ui.RunAll();
    }

    private string LastMessage => _announcer.Messages[^1].Message;

    [Fact]
    public async Task Apply_ShowsOnlyMatchingPackets_AndAnnouncesTheResultOnce()
    {
        var vm = CreateWithPackets();

        await Apply(vm, "dns");

        Assert.Equal([5, 10], vm.Packets.Select(r => r.Number));
        Assert.Equal("dns", vm.ActiveFilter?.Expression);
        Assert.False(vm.IsApplyingFilter);
        Assert.Equal("Filtro aplicado: 2 de 10 pacotes.", Assert.Single(_announcer.Messages).Message);
        Assert.EndsWith(" Filtro dns: 2 de 10 exibidos.", vm.StatusMessage, StringComparison.Ordinal);
        Assert.Equal("dns", vm.Filter.AppliedExpression);
        Assert.Equal(["dns"], vm.Filter.History);
    }

    [Fact]
    public async Task Apply_KeepsTheSelectedPacket_WhenItPasses()
    {
        var vm = CreateWithPackets();
        vm.SelectedPacket = vm.Packets[9];
        var revealed = new List<int>();
        vm.PacketRevealRequested += (_, index) => revealed.Add(index);

        await Apply(vm, "dns");

        Assert.Equal(9, vm.SelectedPacket?.Index);
        Assert.Equal([1], revealed);
        Assert.Equal("Filtro aplicado: 2 de 10 pacotes.", LastMessage);
    }

    [Fact]
    public async Task Apply_SelectsTheNearestPacket_AndExplains_WhenTheSelectedOneIsHidden()
    {
        var vm = CreateWithPackets();
        vm.SelectedPacket = vm.Packets[5];

        await Apply(vm, "dns");

        Assert.Equal(9, vm.SelectedPacket?.Index);
        Assert.Equal("Filtro aplicado: 2 de 10 pacotes. O pacote 6 não passa no filtro; selecionado o pacote 10.", LastMessage);
    }

    [Fact]
    public async Task Apply_WithNoMatches_ClearsTheSelection_AndSaysSo()
    {
        var vm = CreateWithPackets();
        vm.SelectedPacket = vm.Packets[2];

        await Apply(vm, "tcp");

        Assert.Empty(vm.Packets);
        Assert.Null(vm.SelectedPacket);
        Assert.Equal("Filtro aplicado: 0 de 10 pacotes. O pacote 3, que estava selecionado, não passa no filtro.", LastMessage);
    }

    [Fact]
    public async Task Apply_InvalidText_AnnouncesTheErrorAsImportant_AndPointsToItsPosition()
    {
        var vm = CreateWithPackets();
        (int Start, int Length)? error = null;
        vm.FilterErrorRequested += (_, range) => error = range;

        await Apply(vm, "ip.ttl == abc");

        var message = Assert.Single(_announcer.Messages);
        Assert.Equal(AnnouncementImportance.Important, message.Importance);
        Assert.StartsWith("Filtro inválido. ", message.Message, StringComparison.Ordinal);
        Assert.Equal(10, error?.Start);
        Assert.Equal(3, error?.Length);
        Assert.Null(vm.ActiveFilter);
        Assert.Equal(10, vm.Packets.Count);
        Assert.Empty(vm.Filter.History);
    }

    [Fact]
    public async Task Apply_EmptyText_ClearsTheFilter()
    {
        var vm = CreateWithPackets();
        await Apply(vm, "dns");

        await Apply(vm, "   ");

        Assert.Null(vm.ActiveFilter);
        Assert.Equal(10, vm.Packets.Count);
        Assert.Equal("Filtro removido. 10 pacotes exibidos.", LastMessage);
    }

    [Fact]
    public async Task Clear_RestoresAllPackets_AndKeepsTheSelection()
    {
        var vm = CreateWithPackets();
        await Apply(vm, "dns");
        vm.SelectedPacket = vm.Packets[1];

        vm.ClearFilterCommand.Execute(null);

        Assert.False(vm.Packets.IsFiltered);
        Assert.Equal(10, vm.Packets.Count);
        Assert.Equal(9, vm.SelectedPacket?.Index);
        Assert.Equal(string.Empty, vm.Filter.Text);
        Assert.Equal("Filtro removido. 10 pacotes exibidos.", LastMessage);
        Assert.DoesNotContain("Filtro", vm.StatusMessage, StringComparison.Ordinal);

        vm.ClearFilterCommand.Execute(null);
        Assert.Equal("Nenhum filtro de exibição em vigor.", LastMessage);
    }

    [Fact]
    public async Task Cancel_RevertsUnappliedText()
    {
        var vm = CreateWithPackets();
        await Apply(vm, "dns");
        vm.Filter.Text = "udp.port == 9";

        vm.CancelFilterCommand.Execute(null);

        Assert.Equal("dns", vm.Filter.Text);
        Assert.Equal("Texto do filtro restaurado: dns.", LastMessage);
    }

    [Fact]
    public async Task SlowApply_AnnouncesProgressOnce_AndEscCancelsKeepingTheList()
    {
        var vm = new MainWindowViewModel(_dialogs, _workspace, _announcer, _ui, TestDecoding.Dissector, _clipboard,
            TestFiltering.Compiler, TestFiltering.Scanner, _settings, _updates, NullLogger<MainWindowViewModel>.Instance, PtBr);
        var store = new GatedPacketStore(10);
        _workspace.Packets = store;
        _workspace.Publish(FakeWorkspace.Snapshot(CaptureState.Stopped, 10));
        _ui.RunAll();
        _announcer.Messages.Clear();

        vm.Filter.Text = "dns";
        var applying = vm.ApplyFilterCommand.ExecuteAsync(null);
        _ui.RunUntil(() => _announcer.Messages.Count > 0);

        Assert.True(vm.IsApplyingFilter);
        Assert.Contains("Aplicando filtro", vm.StatusMessage, StringComparison.Ordinal);
        Assert.Equal("Aplicando filtro a 10 pacotes. Esc na barra de filtro cancela.", LastMessage);

        vm.CancelFilterCommand.Execute(null);
        store.Release();
        await applying;
        _ui.RunAll();

        Assert.False(vm.IsApplyingFilter);
        Assert.Null(vm.ActiveFilter);
        Assert.False(vm.Packets.IsFiltered);
        Assert.Equal(10, vm.Packets.Count);
        Assert.Equal("Aplicação do filtro cancelada. Todos os pacotes continuam exibidos.", LastMessage);
        Assert.Equal(2, _announcer.Messages.Count);
        Assert.DoesNotContain("Aplicando filtro", vm.StatusMessage, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ApplyingToAnEmptyCapture_FiltersThePacketsThatArriveLater()
    {
        var vm = CreateWithPackets(0, CaptureState.Running);

        await Apply(vm, "dns");
        Assert.Equal("Filtro dns aplicado. Nenhum pacote capturado ainda: os próximos pacotes serão filtrados.", LastMessage);

        ((FakePacketStore)_workspace.Packets).Count = 10;
        _workspace.Publish(FakeWorkspace.Snapshot(CaptureState.Running, 10));
        _ui.RunUntil(() => vm.Packets.Count == 2);

        Assert.Equal([5, 10], vm.Packets.Select(r => r.Number));
    }

    [Fact]
    public async Task PacketsArrivingDuringCapture_AreFilteredIncrementally()
    {
        var vm = CreateWithPackets(10, CaptureState.Running);
        await Apply(vm, "dns");
        var resets = 0;
        vm.Packets.CollectionChanged += (_, e) => resets += e.Action == System.Collections.Specialized.NotifyCollectionChangedAction.Reset ? 1 : 0;

        ((FakePacketStore)_workspace.Packets).Count = 25;
        _workspace.Publish(FakeWorkspace.Snapshot(CaptureState.Running, 25));
        _ui.RunUntil(() => vm.Packets.Count == 5);

        Assert.Equal([5, 10, 15, 20, 25], vm.Packets.Select(r => r.Number));
        Assert.Equal(0, resets); // Os novos são acrescentados, sem reiniciar a lista (o leitor de tela não perde a posição).
        Assert.EndsWith(" Filtro dns: 5 de 25 exibidos.", vm.StatusMessage, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ANewCapture_KeepsTheFilter()
    {
        var vm = CreateWithPackets();
        await Apply(vm, "dns");

        _workspace.Packets = new FakePacketStore(15);
        _workspace.Publish(FakeWorkspace.Snapshot(CaptureState.Running, 15, generation: 2));
        _ui.RunUntil(() => vm.Packets.Count == 3);

        Assert.Equal("dns", vm.ActiveFilter?.Expression);
        Assert.Equal([5, 10, 15], vm.Packets.Select(r => r.Number));
    }

    [Fact]
    public async Task GoToPacket_UsesCaptureNumbers_AndExplainsHiddenPackets()
    {
        var vm = CreateWithPackets();
        await Apply(vm, "dns");

        _dialogs.TextAnswers.Enqueue("10");
        vm.GoToPacketCommand.Execute(null);
        Assert.Equal(9, vm.SelectedPacket?.Index);

        _dialogs.TextAnswers.Enqueue("6");
        vm.GoToPacketCommand.Execute(null);
        Assert.Equal(9, vm.SelectedPacket?.Index);
        Assert.Equal("O pacote 6 não passa no filtro dns. Limpe o filtro com Ctrl+Shift+L para vê-lo.", LastMessage);
        Assert.Equal(AnnouncementImportance.Important, _announcer.Messages[^1].Importance);

        _dialogs.TextAnswers.Enqueue("11");
        vm.GoToPacketCommand.Execute(null);
        Assert.Equal("Número inválido: 11. A captura tem 10 pacotes.", LastMessage);
    }

    [Fact]
    public async Task Find_SearchesOnlyTheShownPackets()
    {
        var vm = CreateWithPackets();
        await Apply(vm, "dns");

        _dialogs.TextAnswers.Enqueue("pacote9");
        await vm.FindCommand.ExecuteAsync(null);
        Assert.Equal(9, vm.SelectedPacket?.Index);

        _dialogs.TextAnswers.Enqueue("10.0.0.3");
        await vm.FindCommand.ExecuteAsync(null);
        Assert.Equal(9, vm.SelectedPacket?.Index);
        Assert.Equal("Nenhum pacote contém “10.0.0.3”.", LastMessage);
    }

    [Fact]
    public async Task ApplyFieldAsFilter_BuildsTheExpressionFromTheSelectedField()
    {
        var vm = CreateWithPackets();
        vm.SelectedPacket = vm.Packets[2];

        await vm.ApplyFieldAsFilterCommand.ExecuteAsync(null);
        Assert.Equal("Selecione um campo na árvore de detalhes para usá-lo como filtro.", LastMessage);

        vm.Details.AllNodes().Single(n => n.Key == "ip/ip.src").IsSelected = true;
        await vm.ApplyFieldAsFilterCommand.ExecuteAsync(null);
        _ui.RunAll();

        Assert.Equal("ip.src == 10.0.0.3", vm.Filter.Text);
        Assert.Equal([3], vm.Packets.Select(r => r.Number));
        Assert.Equal(2, vm.SelectedPacket?.Index);
        Assert.Equal("Filtro aplicado: 1 de 10 pacotes.", LastMessage);
    }

    [Fact]
    public void RecallFilterHistory_AnnouncesEachExpression()
    {
        var vm = CreateWithPackets();
        vm.RecallFilterHistory(older: true);
        Assert.Equal("O histórico de filtros está vazio.", LastMessage);

        vm.Filter.MarkApplied("udp");
        vm.Filter.MarkApplied("dns");
        vm.Filter.Text = "ip";
        vm.RecallFilterHistory(older: true);
        Assert.Equal("Histórico 1 de 2: dns.", LastMessage);
        vm.RecallFilterHistory(older: true);
        vm.RecallFilterHistory(older: true);
        Assert.Equal("Início do histórico de filtros.", LastMessage);
        vm.RecallFilterHistory(older: false);
        vm.RecallFilterHistory(older: false);
        Assert.Equal("Texto digitado: ip.", LastMessage);
    }

    [Fact]
    public async Task SavedFilters_SaveWithAName_AndApplyFromTheList()
    {
        var vm = CreateWithPackets();
        await vm.ShowSavedFiltersCommand.ExecuteAsync(null);
        Assert.StartsWith("Nenhum filtro salvo.", LastMessage, StringComparison.Ordinal);

        vm.SaveFilterCommand.Execute(null);
        Assert.Equal("A barra de filtro está vazia: digite um filtro antes de salvá-lo.", LastMessage);

        vm.Filter.Text = "ip.ttl ==";
        vm.SaveFilterCommand.Execute(null);
        Assert.Equal("O filtro da barra é inválido e não pode ser salvo. Corrija-o primeiro.", LastMessage);

        vm.Filter.Text = "dns";
        _dialogs.TextAnswers.Enqueue("Consultas DNS");
        vm.SaveFilterCommand.Execute(null);
        Assert.Equal("Filtro “Consultas DNS” salvo.", LastMessage);
        Assert.Equal(["Salvar filtro"], _dialogs.TextPrompts);

        vm.Filter.Text = string.Empty;
        _dialogs.SavedFilterChoice = filters => filters.Saved[0];
        await vm.ShowSavedFiltersCommand.ExecuteAsync(null);
        _ui.RunAll();

        Assert.Equal(1, _dialogs.SavedFilterPrompts);
        Assert.Equal("dns", vm.ActiveFilter?.Expression);
        Assert.Equal(2, vm.Packets.Count);
    }

    [Fact]
    public void CopyFromTheFilterBar_CopiesTheExpression()
    {
        var vm = CreateWithPackets();
        vm.CopyFrom(MainPane.Filter);
        Assert.Equal("A barra de filtro está vazia.", LastMessage);

        vm.Filter.Text = " dns ";
        vm.CopyFrom(MainPane.Filter);
        Assert.Equal("dns", _clipboard.Texts[^1]);
        Assert.Equal("Filtro copiado.", LastMessage);
    }
}
