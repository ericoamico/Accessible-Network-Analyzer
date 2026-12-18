using System.Globalization;
using Microsoft.Extensions.Logging.Abstractions;
using NetworkAnalyzer.App.Commands;
using NetworkAnalyzer.App.ViewModels;
using NetworkAnalyzer.Core.Accessibility;
using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Workspace;

namespace NetworkAnalyzer.App.Tests;

public class MainWindowViewModelTests
{
    private static readonly CultureInfo PtBr = CultureInfo.GetCultureInfo("pt-BR");

    private readonly RecordingDialogs _dialogs = new();
    private readonly FakeWorkspace _workspace = new();
    private readonly RecordingAnnouncer _announcer = new();
    private readonly ManualScheduler _ui = new();
    private readonly RecordingClipboard _clipboard = new();
    private readonly RecordingSettings _settings = new();
    private readonly FakeUpdateService _updates = new();

    private MainWindowViewModel Create() =>
        new(_dialogs, _workspace, _announcer, _ui, TestDecoding.Dissector, _clipboard,
            TestFiltering.Compiler, TestFiltering.Scanner, _settings, _updates, NullLogger<MainWindowViewModel>.Instance, PtBr);

    private static readonly CaptureOptions EthernetOptions = new() { InterfaceId = "eth0", DisplayName = "Ethernet" };

    [Fact]
    public void Constructor_RegistersViewModelCommands()
    {
        var vm = Create();

        Assert.Same(vm.ExitCommand, vm.Commands.Get(AppCommands.Exit.Id).Command);
        Assert.Same(vm.ChooseInterfaceCommand, vm.Commands.Get(AppCommands.ChooseInterface.Id).Command);
        Assert.Same(vm.StartCaptureCommand, vm.Commands.Get(AppCommands.StartCapture.Id).Command);
        Assert.Same(vm.TogglePauseCommand, vm.Commands.Get(AppCommands.TogglePause.Id).Command);
        Assert.Same(vm.StopCaptureCommand, vm.Commands.Get(AppCommands.StopCapture.Id).Command);
        Assert.Same(vm.ReadCaptureStatusCommand, vm.Commands.Get(AppCommands.ReadCaptureStatus.Id).Command);
        Assert.Same(vm.CopyCommand, vm.Commands.Get(AppCommands.Copy.Id).Command);
        Assert.Same(vm.CopyPacketCommand, vm.Commands.Get(AppCommands.CopyPacket.Id).Command);
        Assert.Same(vm.FindCommand, vm.Commands.Get(AppCommands.Find.Id).Command);
        Assert.Same(vm.FindNextCommand, vm.Commands.Get(AppCommands.FindNext.Id).Command);
        Assert.Same(vm.FindPreviousCommand, vm.Commands.Get(AppCommands.FindPrevious.Id).Command);
        Assert.Same(vm.GoToPacketCommand, vm.Commands.Get(AppCommands.GoToPacket.Id).Command);
        Assert.Same(vm.ExpandSubtreeCommand, vm.Commands.Get(AppCommands.ExpandSubtree.Id).Command);
        Assert.Same(vm.CollapseSubtreeCommand, vm.Commands.Get(AppCommands.CollapseSubtree.Id).Command);
        Assert.Same(vm.ReadPacketSummaryCommand, vm.Commands.Get(AppCommands.ReadPacketSummary.Id).Command);
        Assert.Same(vm.ReadCurrentByteCommand, vm.Commands.Get(AppCommands.ReadCurrentByte.Id).Command);
        Assert.Same(vm.ApplyFilterCommand, vm.Commands.Get(AppCommands.ApplyFilter.Id).Command);
        Assert.Same(vm.ClearFilterCommand, vm.Commands.Get(AppCommands.ClearFilter.Id).Command);
        Assert.Same(vm.ApplyFieldAsFilterCommand, vm.Commands.Get(AppCommands.ApplyFieldAsFilter.Id).Command);
        Assert.Same(vm.SaveFilterCommand, vm.Commands.Get(AppCommands.SaveFilter.Id).Command);
        Assert.Same(vm.ShowSavedFiltersCommand, vm.Commands.Get(AppCommands.ShowSavedFilters.Id).Command);
        Assert.Same(vm.ShowShortcutsCommand, vm.Commands.Get(AppCommands.ShowShortcuts.Id).Command);
        Assert.Same(vm.CheckForUpdatesCommand, vm.Commands.Get(AppCommands.CheckForUpdates.Id).Command);
        Assert.Same(vm.ShowAboutCommand, vm.Commands.Get(AppCommands.ShowAbout.Id).Command);
        Assert.Equal(MainWindowViewModel.ApplicationName, vm.Title);
        Assert.False(string.IsNullOrWhiteSpace(vm.StatusMessage));
        Assert.Empty(vm.Packets);
    }

    [Fact]
    public void ExitCommand_RaisesCloseRequested()
    {
        var vm = Create();
        var raised = false;
        vm.CloseRequested += (_, _) => raised = true;

        vm.ExitCommand.Execute(null);

        Assert.True(raised);
    }

    [Fact]
    public void ShowShortcuts_ListsCommandsInMenuOrder()
    {
        var vm = Create();

        vm.ShowShortcutsCommand.Execute(null);

        Assert.NotNull(_dialogs.Shortcuts);
        Assert.Equal(
            ["Arquivo", "Editar", "Editar", "Editar", "Editar", "Editar", "Editar", "Captura", "Captura", "Captura", "Captura", "Captura",
             "Filtros", "Filtros", "Filtros", "Filtros", "Filtros",
             "Navegar", "Navegar", "Navegar", "Navegar", "Ajuda", "Ajuda", "Ajuda"],
            _dialogs.Shortcuts!.Select(r => r.Category));
        Assert.Contains(_dialogs.Shortcuts, r => r.Command == "Atalhos de teclado" && r.Shortcut == "F1");
        Assert.Contains(_dialogs.Shortcuts, r => r.Shortcut == "Sem atalho");
    }

    [Fact]
    public void ShowAbout_IncludesVersionAndAuthorizationNotice()
    {
        var vm = Create();

        vm.ShowAboutCommand.Execute(null);

        Assert.Contains(MainWindowViewModel.Version, _dialogs.AboutMessage, StringComparison.Ordinal);
        Assert.Contains("autorização", _dialogs.AboutMessage, StringComparison.Ordinal);
    }

    [Fact]
    public void Snapshots_AreCoalesced_AndAppliedOnTheUiScheduler()
    {
        var vm = Create();
        _workspace.Packets = new FakePacketStore(3);

        _workspace.Publish(FakeWorkspace.Snapshot(CaptureState.Running, 1));
        _workspace.Publish(FakeWorkspace.Snapshot(CaptureState.Running, 2));
        _workspace.Publish(FakeWorkspace.Snapshot(CaptureState.Running, 3));

        Assert.Equal(1, _ui.Pending); // Uma única atualização agendada para três snapshots.
        Assert.Empty(vm.Packets);

        _ui.RunAll();

        Assert.Equal(3, vm.Packets.Count);
        Assert.StartsWith("Capturando em Ethernet: 3 pacotes", vm.StatusMessage, StringComparison.Ordinal);
        Assert.Contains(_announcer.Messages, m => m.Message == "Captura iniciada em Ethernet.");
    }

    [Fact]
    public void LargeBacklog_IsAddedInChunks_UntilTheListCatchesUp()
    {
        var vm = Create();
        var total = (MainWindowViewModel.MaxRowsPerUpdate * 2) + 10;
        _workspace.Packets = new FakePacketStore(total);
        _workspace.Publish(FakeWorkspace.Snapshot(CaptureState.Stopped, total));

        var updates = 0;
        while (_ui.Pending > 0)
        {
            _ui.RunPending();
            updates++;
            if (updates == 1)
            {
                Assert.Equal(MainWindowViewModel.MaxRowsPerUpdate, vm.Packets.Count);
            }
        }

        Assert.Equal(3, updates);
        Assert.Equal(total, vm.Packets.Count);
    }

    [Fact]
    public void NewGeneration_ResetsTheList_AndAnnouncesOncePerTransition()
    {
        var vm = Create();
        _workspace.Packets = new FakePacketStore(5);
        _workspace.Publish(FakeWorkspace.Snapshot(CaptureState.Running, 5));
        _ui.RunAll();
        _workspace.Publish(FakeWorkspace.Snapshot(CaptureState.Running, 5));
        _ui.RunAll();
        Assert.Single(_announcer.Messages);

        _workspace.Packets = new FakePacketStore(2);
        _workspace.Publish(FakeWorkspace.Snapshot(CaptureState.Running, 2, generation: 2, source: WorkspaceSource.Replay));
        _ui.RunAll();

        Assert.Equal(2, vm.Packets.Count);
        Assert.Equal("Reprodução de exemplo.pcapng iniciada.", _announcer.Messages[^1].Message);
    }

    [Fact]
    public void StateTransitions_AreAnnounced_FaultsAsImportant()
    {
        Create();
        void Apply(CaptureState state, CaptureError? error = null)
        {
            _workspace.Publish(FakeWorkspace.Snapshot(state, 10, error: error));
            _ui.RunAll();
        }

        Apply(CaptureState.Running);
        Apply(CaptureState.Paused);
        Apply(CaptureState.Running);
        Apply(CaptureState.Stopping);
        Apply(CaptureState.Faulted, new CaptureError(CaptureErrorKind.InterfaceUnavailable, "Interface desconectada."));

        var messages = _announcer.Messages.Select(m => m.Message).ToList();
        Assert.Equal("Captura iniciada em Ethernet.", messages[0]);
        Assert.StartsWith("Captura pausada.", messages[1], StringComparison.Ordinal);
        Assert.Equal("Captura retomada.", messages[2]);
        Assert.Contains("Interface desconectada.", messages[3], StringComparison.Ordinal);
        Assert.Equal(4, messages.Count); // "Parando" não é anunciado.
        Assert.Equal(AnnouncementImportance.Important, _announcer.Messages[3].Importance);
    }

    [Fact]
    public void Drops_AreAnnouncedOnlyOncePerCapture()
    {
        Create();
        var dropping = CaptureStatistics.Empty with { PacketsReceived = 100, DroppedByApplication = 3 };

        _workspace.Publish(FakeWorkspace.Snapshot(CaptureState.Running, 100, stats: dropping));
        _ui.RunAll();
        _workspace.Publish(FakeWorkspace.Snapshot(CaptureState.Running, 200, stats: dropping with { DroppedByApplication = 9 }));
        _ui.RunAll();

        Assert.Single(_announcer.Messages, m => m.Message.StartsWith("Atenção: pacotes estão sendo descartados", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ChooseInterface_StartsCapture_AndCtrlE_ReusesTheLastOptions()
    {
        var vm = Create();
        _dialogs.InterfaceChoices.Enqueue(EthernetOptions);

        await vm.ChooseInterfaceCommand.ExecuteAsync(null);
        _workspace.Current = FakeWorkspace.Snapshot(CaptureState.Stopped);
        await vm.StartCaptureCommand.ExecuteAsync(null);

        Assert.Equal([EthernetOptions, EthernetOptions], _workspace.LiveStarts);
        Assert.Single(_dialogs.InterfacePrompts);
        Assert.Null(_dialogs.InterfacePrompts[0]);
    }

    [Fact]
    public async Task StartCapture_WithoutPreviousOptions_OpensTheChooser()
    {
        var vm = Create();

        await vm.StartCaptureCommand.ExecuteAsync(null);

        Assert.Single(_dialogs.InterfacePrompts);
        Assert.Empty(_workspace.LiveStarts);
    }

    [Fact]
    public async Task StartingANewCapture_AsksBeforeDiscardingPackets()
    {
        var vm = Create();
        _workspace.Current = FakeWorkspace.Snapshot(CaptureState.Stopped, 1234);
        _dialogs.InterfaceChoices.Enqueue(EthernetOptions);
        _dialogs.ConfirmAnswer = false;

        await vm.ChooseInterfaceCommand.ExecuteAsync(null);

        Assert.Single(_dialogs.Confirmations);
        Assert.Contains("1.234 pacotes", _dialogs.Confirmations[0], StringComparison.Ordinal);
        Assert.Empty(_workspace.LiveStarts);
    }

    [Fact]
    public async Task StartCommands_WhileCapturing_ExplainInsteadOfDoingNothing()
    {
        var vm = Create();
        _workspace.Current = FakeWorkspace.Snapshot(CaptureState.Running, 5);

        await vm.ChooseInterfaceCommand.ExecuteAsync(null);
        await vm.StartCaptureCommand.ExecuteAsync(null);

        Assert.Empty(_dialogs.InterfacePrompts);
        Assert.Equal(2, _announcer.Messages.Count(m => m.Message.Contains("Já existe uma captura em andamento", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task StartFailure_ShowsTranslatedError()
    {
        var vm = Create();
        _workspace.StartFailure = new CaptureException(
            new CaptureError(CaptureErrorKind.InsufficientPrivileges, "Sem permissão para capturar.", "Execute como administrador."));
        _dialogs.InterfaceChoices.Enqueue(EthernetOptions);

        await vm.ChooseInterfaceCommand.ExecuteAsync(null);

        Assert.Equal(["Sem permissão para capturar. Execute como administrador."], _dialogs.Errors);
    }

    [Theory]
    [InlineData(CaptureState.Running, 1, 0)]
    [InlineData(CaptureState.Paused, 0, 1)]
    public void TogglePause_ForwardsToWorkspace(CaptureState state, int pauses, int resumes)
    {
        var vm = Create();
        _workspace.Current = FakeWorkspace.Snapshot(state);

        vm.TogglePauseCommand.Execute(null);

        Assert.Equal(pauses, _workspace.Pauses);
        Assert.Equal(resumes, _workspace.Resumes);
    }

    [Fact]
    public async Task PauseAndStop_WithoutCapture_AreExplained()
    {
        var vm = Create();

        vm.TogglePauseCommand.Execute(null);
        await vm.StopCaptureCommand.ExecuteAsync(null);

        Assert.Equal(0, _workspace.Pauses);
        Assert.Equal(0, _workspace.Stops);
        Assert.Equal(2, _announcer.Messages.Count);
    }

    [Fact]
    public async Task Stop_WhileCapturing_StopsWorkspace()
    {
        var vm = Create();
        _workspace.Current = FakeWorkspace.Snapshot(CaptureState.Running);

        await vm.StopCaptureCommand.ExecuteAsync(null);

        Assert.Equal(1, _workspace.Stops);
    }

    [Fact]
    public void ReadCaptureStatus_AnnouncesDetailedStatus()
    {
        var vm = Create();
        _workspace.Current = FakeWorkspace.Snapshot(
            CaptureState.Running, 600, stats: CaptureStatistics.Empty with { PacketsReceived = 600, Elapsed = TimeSpan.FromMinutes(1) });

        vm.ReadCaptureStatusCommand.Execute(null);

        var message = Assert.Single(_announcer.Messages).Message;
        Assert.Contains("600 pacotes", message, StringComparison.Ordinal);
        Assert.Contains("Taxa média: 10 pacotes por segundo.", message, StringComparison.Ordinal);
        Assert.Contains("0 pacotes descartados", message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task StartReplay_ForwardsOptions()
    {
        var vm = Create();
        var options = new ReplayOptions { FilePath = "c:\\capturas\\exemplo.pcapng", PacketsPerSecond = 5000, Loop = true };

        Assert.True(await vm.StartReplayAsync(options));

        Assert.Equal([options], _workspace.ReplayStarts);
    }
}
