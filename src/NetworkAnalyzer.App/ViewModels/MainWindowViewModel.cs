using System.Globalization;
using System.Reflection;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Extensions.Logging;
using NetworkAnalyzer.App.Commands;
using NetworkAnalyzer.App.Presentation;
using NetworkAnalyzer.App.Services;
using NetworkAnalyzer.Core.Accessibility;
using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Workspace;

namespace NetworkAnalyzer.App.ViewModels;

public sealed partial class MainWindowViewModel : ObservableObject
{
    public const string ApplicationName = "Accessible Network Analyzer";

    /// <summary>Máximo de linhas acrescentadas à lista por atualização, para manter a interface responsiva.</summary>
    internal const int MaxRowsPerUpdate = 2000;

    private const string StatusCategory = "capture-status";

    private readonly IDialogService _dialogs;
    private readonly ICaptureWorkspace _workspace;
    private readonly IAnnouncementService _announcer;
    private readonly IUiScheduler _ui;
    private readonly ILogger<MainWindowViewModel> _logger;
    private readonly CultureInfo _culture;

    private WorkspaceSnapshot? _latestSnapshot;
    private int _updateScheduled;
    private WorkspaceSnapshot _applied = WorkspaceSnapshot.Empty;
    private CaptureOptions? _lastLiveOptions;
    private bool _starting;
    private bool _dropAnnounced;

    [ObservableProperty]
    private string _statusMessage = CaptureStatusFormatter.EmptyMessage;

    public MainWindowViewModel(
        IDialogService dialogs,
        ICaptureWorkspace workspace,
        IAnnouncementService announcer,
        IUiScheduler ui,
        ILogger<MainWindowViewModel> logger,
        CultureInfo? culture = null)
    {
        ArgumentNullException.ThrowIfNull(dialogs);
        ArgumentNullException.ThrowIfNull(workspace);
        ArgumentNullException.ThrowIfNull(announcer);
        ArgumentNullException.ThrowIfNull(ui);
        ArgumentNullException.ThrowIfNull(logger);
        _dialogs = dialogs;
        _workspace = workspace;
        _announcer = announcer;
        _ui = ui;
        _logger = logger;
        _culture = culture ?? CultureInfo.CurrentCulture;
        Packets = new PacketListCollection(_culture);

        Commands = new CommandCatalog();
        Commands.Register(AppCommands.Exit, ExitCommand);
        Commands.Register(AppCommands.ChooseInterface, ChooseInterfaceCommand);
        Commands.Register(AppCommands.StartCapture, StartCaptureCommand);
        Commands.Register(AppCommands.TogglePause, TogglePauseCommand);
        Commands.Register(AppCommands.StopCapture, StopCaptureCommand);
        Commands.Register(AppCommands.ReadCaptureStatus, ReadCaptureStatusCommand);
        Commands.Register(AppCommands.ShowShortcuts, ShowShortcutsCommand);
        Commands.Register(AppCommands.ShowAbout, ShowAboutCommand);

        workspace.SnapshotPublished += OnSnapshotPublished;
    }

    public string Title => ApplicationName;

    /// <summary>Comandos da janela. A View acrescenta os comandos de navegação entre painéis.</summary>
    public CommandCatalog Commands { get; }

    /// <summary>Linhas da lista de pacotes (virtual, sobre o armazenamento da captura atual).</summary>
    public PacketListCollection Packets { get; }

    public event EventHandler? CloseRequested;

    public static string Version =>
        typeof(MainWindowViewModel).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]
        ?? typeof(MainWindowViewModel).Assembly.GetName().Version?.ToString()
        ?? "desconhecida";

    /// <summary>Linhas do diálogo de atalhos, na ordem dos menus.</summary>
    public IReadOnlyList<ShortcutRow> BuildShortcutRows() =>
        Commands.Commands
            .OrderBy(c => c.Definition.Category.Order)
            .Select(c => new ShortcutRow(
                c.Definition.Category.DisplayName,
                c.Definition.DisplayName,
                c.Definition.Gesture ?? "Sem atalho",
                c.Definition.Description))
            .ToList();

    /// <summary>Inicia a reprodução de um arquivo (opção de linha de comando <c>--replay</c>).</summary>
    public Task<bool> StartReplayAsync(ReplayOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!ConfirmDiscard())
        {
            return Task.FromResult(false);
        }

        return RunStartAsync(() => _workspace.StartReplayAsync(options, CancellationToken.None), "Não foi possível iniciar a reprodução");
    }

    [RelayCommand]
    private void Exit() => CloseRequested?.Invoke(this, EventArgs.Empty);

    [RelayCommand]
    private async Task ChooseInterfaceAsync()
    {
        if (!CanBeginNewCapture())
        {
            return;
        }

        var options = _dialogs.ChooseCaptureInterface(_lastLiveOptions);
        if (options is not null)
        {
            await StartLiveAsync(options);
        }
    }

    [RelayCommand]
    private async Task StartCaptureAsync()
    {
        if (!CanBeginNewCapture())
        {
            return;
        }

        if (_lastLiveOptions is null)
        {
            await ChooseInterfaceAsync();
            return;
        }

        await StartLiveAsync(_lastLiveOptions);
    }

    [RelayCommand]
    private void TogglePause()
    {
        switch (_workspace.Current.CaptureState)
        {
            case CaptureState.Running:
                _workspace.PauseCapture();
                break;
            case CaptureState.Paused:
                _workspace.ResumeCapture();
                break;
            default:
                _announcer.Announce("Nenhuma captura em andamento para pausar ou retomar.");
                break;
        }
    }

    [RelayCommand]
    private async Task StopCaptureAsync()
    {
        if (!_workspace.Current.IsCapturing)
        {
            _announcer.Announce("Nenhuma captura em andamento.");
            return;
        }

        await _workspace.StopCaptureAsync(CancellationToken.None);
    }

    [RelayCommand]
    private void ReadCaptureStatus() =>
        _announcer.Announce(CaptureStatusFormatter.Format(_workspace.Current, _culture, detailed: true), AnnouncementImportance.Normal);

    [RelayCommand]
    private void ShowShortcuts() => _dialogs.ShowShortcuts(BuildShortcutRows());

    [RelayCommand]
    private void ShowAbout() => _dialogs.ShowAbout(
        $"Sobre o {ApplicationName}",
        $"{ApplicationName}\nVersão {Version}\n\n" +
        "Analisador de tráfego de rede projetado para uso com leitores de tela.\n" +
        "Capture apenas tráfego de redes que você tem autorização para monitorar.");

    // Os comandos de captura ficam sempre habilitados e explicam por voz por que não podem agir agora:
    // um atalho desabilitado não produz nenhuma resposta, o que é confuso para quem não vê o menu.
    private bool CanBeginNewCapture()
    {
        if (_starting)
        {
            _announcer.Announce("Aguarde: a captura está sendo iniciada.");
            return false;
        }

        if (_workspace.Current.IsCapturing)
        {
            _announcer.Announce("Já existe uma captura em andamento. Pare-a com Ctrl+Shift+E antes de iniciar outra.");
            return false;
        }

        return true;
    }

    private async Task StartLiveAsync(CaptureOptions options)
    {
        if (!ConfirmDiscard())
        {
            return;
        }

        if (await RunStartAsync(() => _workspace.StartLiveCaptureAsync(options, CancellationToken.None), "Não foi possível iniciar a captura"))
        {
            _lastLiveOptions = options;
        }
    }

    private bool ConfirmDiscard()
    {
        var count = _workspace.Current.TotalPackets;
        return count == 0 || _dialogs.Confirm(
            "Descartar a captura atual?",
            $"Iniciar uma nova captura descarta {TextFormatting.Count(count, "pacote", "pacotes", _culture)} da captura atual. Deseja continuar?");
    }

    private async Task<bool> RunStartAsync(Func<Task> start, string errorTitle)
    {
        _starting = true;
        try
        {
            await start();
            return true;
        }
        catch (CaptureException ex)
        {
            _logger.LogWarning(ex, "Falha ao iniciar: {Kind}.", ex.Error.Kind);
            _dialogs.ShowError(errorTitle, ex.Error.Describe());
            return false;
        }
        finally
        {
            _starting = false;
        }
    }

    // Chamado em threads do pool, no máximo algumas vezes por segundo. Coalesce em uma única atualização pendente.
    private void OnSnapshotPublished(object? sender, WorkspaceSnapshot snapshot)
    {
        Volatile.Write(ref _latestSnapshot, snapshot);
        ScheduleUpdate();
    }

    private void ScheduleUpdate()
    {
        if (Interlocked.Exchange(ref _updateScheduled, 1) == 0)
        {
            _ui.Post(ApplyLatestSnapshot);
        }
    }

    internal void ApplyLatestSnapshot()
    {
        Interlocked.Exchange(ref _updateScheduled, 0);
        var snapshot = Volatile.Read(ref _latestSnapshot);
        if (snapshot is null)
        {
            return;
        }

        var store = _workspace.Packets;
        if (!ReferenceEquals(Packets.Store, store))
        {
            Packets.Reset(store);
        }

        var remaining = Packets.GrowTo(store.Count, MaxRowsPerUpdate);
        AnnounceChanges(_applied, snapshot);
        _applied = snapshot;
        StatusMessage = CaptureStatusFormatter.Format(snapshot, _culture);

        if (remaining > 0)
        {
            ScheduleUpdate(); // Continua em seguida, em prioridade baixa, até a lista alcançar o armazenamento.
        }
    }

    private void AnnounceChanges(WorkspaceSnapshot previous, WorkspaceSnapshot current)
    {
        var newCapture = current.Generation != previous.Generation;
        if (newCapture)
        {
            _dropAnnounced = false;
        }

        if (newCapture || current.CaptureState != previous.CaptureState)
        {
            var message = StateAnnouncement(current, resumed: !newCapture && previous.CaptureState == CaptureState.Paused);
            if (message is not null)
            {
                var importance = current.CaptureState == CaptureState.Faulted ? AnnouncementImportance.Important : AnnouncementImportance.Normal;
                _announcer.Announce(message, importance, importance == AnnouncementImportance.Important ? null : StatusCategory);
            }
        }

        if (!_dropAnnounced && current.TotalDropped > 0)
        {
            _dropAnnounced = true;
            _announcer.Announce(
                "Atenção: pacotes estão sendo descartados porque chegam mais rápido do que podem ser registrados. " +
                "Use Ctrl+Shift+I para ouvir os detalhes.",
                AnnouncementImportance.Important);
        }
    }

    private string? StateAnnouncement(WorkspaceSnapshot snapshot, bool resumed)
    {
        var replay = snapshot.Source == WorkspaceSource.Replay;
        var subject = replay ? "Reprodução" : "Captura";
        return snapshot.CaptureState switch
        {
            CaptureState.Running when resumed => $"{subject} retomada.",
            CaptureState.Running => replay
                ? $"Reprodução de {snapshot.SourceName} iniciada."
                : $"Captura iniciada em {snapshot.SourceName}.",
            CaptureState.Paused => $"{subject} pausada. Os pacotes recebidos durante a pausa serão descartados.",
            CaptureState.Stopped =>
                $"{subject} parada. {TextFormatting.Count(snapshot.TotalPackets, "pacote", "pacotes", _culture)}.",
            CaptureState.Faulted => CaptureStatusFormatter.Format(snapshot, _culture),
            _ => null, // Estados transitórios (iniciando, parando) não são anunciados.
        };
    }
}
