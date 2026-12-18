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
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Filtering;
using NetworkAnalyzer.Core.Storage;
using NetworkAnalyzer.Core.Updates;
using NetworkAnalyzer.Core.Workspace;

namespace NetworkAnalyzer.App.ViewModels;

/// <summary>Painel da janela principal; define o que Ctrl+C copia.</summary>
public enum MainPane
{
    Filter,
    PacketList,
    PacketDetails,
    HexView,
    Status,
}

public sealed partial class MainWindowViewModel : ObservableObject
{
    public const string ApplicationName = "Accessible Network Analyzer";

    /// <summary>Máximo de linhas acrescentadas à lista por atualização, para manter a interface responsiva.</summary>
    internal const int MaxRowsPerUpdate = 2000;

    private const string StatusCategory = "capture-status";

    private readonly IDialogService _dialogs;
    private readonly ICaptureWorkspace _workspace;
    private readonly IAnnouncementService _announcer;
    private readonly ISettingsStore _settings;
    private readonly IUpdateService _updates;
    private readonly IUiScheduler _ui;
    private readonly IPacketDissector _dissector;
    private readonly IClipboardService _clipboard;
    private readonly IDisplayFilterScanner _scanner;
    private readonly ILogger<MainWindowViewModel> _logger;
    private readonly CultureInfo _culture;

    private WorkspaceSnapshot? _latestSnapshot;
    private int _updateScheduled;
    private WorkspaceSnapshot _applied = WorkspaceSnapshot.Empty;
    private CaptureOptions? _lastLiveOptions;
    private bool _starting;
    private bool _dropAnnounced;
    private string _lastSearch = string.Empty;
    private CancellationTokenSource? _searchCancellation;

    [ObservableProperty]
    private string _statusMessage = CaptureStatusFormatter.EmptyMessage;

    [ObservableProperty]
    private PacketRow? _selectedPacket;

    public MainWindowViewModel(
        IDialogService dialogs,
        ICaptureWorkspace workspace,
        IAnnouncementService announcer,
        IUiScheduler ui,
        IPacketDissector dissector,
        IClipboardService clipboard,
        IDisplayFilterCompiler filterCompiler,
        IDisplayFilterScanner filterScanner,
        ISettingsStore settings,
        IUpdateService updates,
        ILogger<MainWindowViewModel> logger,
        CultureInfo? culture = null)
    {
        ArgumentNullException.ThrowIfNull(dialogs);
        ArgumentNullException.ThrowIfNull(workspace);
        ArgumentNullException.ThrowIfNull(announcer);
        ArgumentNullException.ThrowIfNull(ui);
        ArgumentNullException.ThrowIfNull(dissector);
        ArgumentNullException.ThrowIfNull(clipboard);
        ArgumentNullException.ThrowIfNull(filterCompiler);
        ArgumentNullException.ThrowIfNull(filterScanner);
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(updates);
        ArgumentNullException.ThrowIfNull(logger);
        _dialogs = dialogs;
        _workspace = workspace;
        _announcer = announcer;
        _ui = ui;
        _dissector = dissector;
        _clipboard = clipboard;
        _scanner = filterScanner;
        _settings = settings;
        _updates = updates;
        _logger = logger;
        _culture = culture ?? CultureInfo.CurrentCulture;
        Packets = new PacketListCollection(new PacketRowFactory(dissector, _culture));
        Details = new PacketDetailsViewModel(_culture);
        Filter = new DisplayFilterViewModel(filterCompiler, settings, logger);

        Commands = new CommandCatalog();
        Commands.Register(AppCommands.Exit, ExitCommand);
        Commands.Register(AppCommands.Copy, CopyCommand);
        Commands.Register(AppCommands.CopyPacket, CopyPacketCommand);
        Commands.Register(AppCommands.Find, FindCommand);
        Commands.Register(AppCommands.FindNext, FindNextCommand);
        Commands.Register(AppCommands.FindPrevious, FindPreviousCommand);
        Commands.Register(AppCommands.GoToPacket, GoToPacketCommand);
        Commands.Register(AppCommands.ChooseInterface, ChooseInterfaceCommand);
        Commands.Register(AppCommands.StartCapture, StartCaptureCommand);
        Commands.Register(AppCommands.TogglePause, TogglePauseCommand);
        Commands.Register(AppCommands.StopCapture, StopCaptureCommand);
        Commands.Register(AppCommands.ReadCaptureStatus, ReadCaptureStatusCommand);
        Commands.Register(AppCommands.ApplyFilter, ApplyFilterCommand);
        Commands.Register(AppCommands.ClearFilter, ClearFilterCommand);
        Commands.Register(AppCommands.ApplyFieldAsFilter, ApplyFieldAsFilterCommand);
        Commands.Register(AppCommands.SaveFilter, SaveFilterCommand);
        Commands.Register(AppCommands.ShowSavedFilters, ShowSavedFiltersCommand);
        Commands.Register(AppCommands.ExpandSubtree, ExpandSubtreeCommand);
        Commands.Register(AppCommands.CollapseSubtree, CollapseSubtreeCommand);
        Commands.Register(AppCommands.ReadPacketSummary, ReadPacketSummaryCommand);
        Commands.Register(AppCommands.ReadCurrentByte, ReadCurrentByteCommand);
        Commands.Register(AppCommands.ShowShortcuts, ShowShortcutsCommand);
        Commands.Register(AppCommands.CheckForUpdates, CheckForUpdatesCommand);
        Commands.Register(AppCommands.ShowAbout, ShowAboutCommand);

        workspace.SnapshotPublished += OnSnapshotPublished;
    }

    public string Title => ApplicationName;

    /// <summary>Comandos da janela. A View acrescenta os comandos de navegação entre painéis.</summary>
    public CommandCatalog Commands { get; }

    /// <summary>Linhas da lista de pacotes (virtual, sobre o armazenamento da captura atual).</summary>
    public PacketListCollection Packets { get; }

    /// <summary>Árvore de detalhes e hexadecimal do pacote selecionado.</summary>
    public PacketDetailsViewModel Details { get; }

    /// <summary>Painel com o foco do teclado (informado pela View); decide o que Ctrl+C copia.</summary>
    public MainPane ActivePane { get; set; } = MainPane.PacketList;

    /// <summary>Bytes selecionados no hexadecimal (informados pela View), copiados por Ctrl+C nesse painel.</summary>
    public (int Offset, int Length) HexSelection { get; set; }

    public event EventHandler? CloseRequested;

    /// <summary>
    /// Pede à View que selecione a linha e leve o foco a ela (resultado de pesquisa ou "ir para"), para que o
    /// leitor de tela a anuncie.
    /// </summary>
    public event EventHandler<int>? PacketNavigationRequested;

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
        _announcer.Announce(CaptureStatusFormatter.Format(_workspace.Current, _culture, detailed: true) + StatusSuffix(), AnnouncementImportance.Normal);

    [RelayCommand]
    private void ShowShortcuts() => _dialogs.ShowShortcuts(BuildShortcutRows());

    [RelayCommand]
    private void ShowAbout() => _dialogs.ShowAbout(
        $"Sobre o {ApplicationName}",
        $"{ApplicationName}\nVersão {Version}\n\n" +
        "Analisador de tráfego de rede projetado para uso com leitores de tela.\n" +
        "Capture apenas tráfego de redes que você tem autorização para monitorar.");

    [RelayCommand]
    private void Copy() => CopyFrom(ActivePane);

    /// <summary>Copia o item do painel indicado (Ctrl+C dentro de cada painel).</summary>
    public void CopyFrom(MainPane pane)
    {
        switch (pane)
        {
            case MainPane.PacketList when SelectedPacket is { } row:
                SetClipboard(row.ToClipboardText(), $"Linha do pacote {row.Number.ToString("N0", _culture)} copiada.");
                break;
            case MainPane.PacketDetails when Details.SelectedNode is { } node:
                SetClipboard(node.AccessibleName, "Campo copiado.");
                break;
            case MainPane.HexView when Details.Hex.Length > 0:
                var (offset, length) = HexSelection.Length > 0 ? HexSelection : (Math.Max(0, Details.CurrentByte), 1);
                SetClipboard(Details.Hex.FormatBytes(offset, length),
                    $"{TextFormatting.Count(Math.Min(length, Details.Hex.Length - offset), "byte copiado", "bytes copiados", _culture)} em hexadecimal.");
                break;
            case MainPane.Status:
                SetClipboard(StatusMessage, "Status copiado.");
                break;
            case MainPane.Filter when Filter.Text.Trim().Length > 0:
                SetClipboard(Filter.Text.Trim(), "Filtro copiado.");
                break;
            case MainPane.Filter:
                _announcer.Announce("A barra de filtro está vazia.");
                break;
            case MainPane.PacketDetails:
                _announcer.Announce("Nenhum campo selecionado para copiar.");
                break;
            default:
                _announcer.Announce(PacketDetailsViewModel.NoPacketText);
                break;
        }
    }

    [RelayCommand]
    private void CopyPacket()
    {
        if (SelectedPacket is not { } row || Details.Tree is not { } tree)
        {
            _announcer.Announce(PacketDetailsViewModel.NoPacketText);
            return;
        }

        SetClipboard(PacketTextFormatter.Format(row, tree), $"Pacote {row.Number.ToString("N0", _culture)} copiado como texto.");
    }

    [RelayCommand]
    private void ReadPacketSummary() =>
        _announcer.Announce(SelectedPacket?.AutomationName ?? PacketDetailsViewModel.NoPacketText, AnnouncementImportance.Normal);

    [RelayCommand]
    private void ReadCurrentByte() => _announcer.Announce(Details.DescribeCurrentByte(), AnnouncementImportance.Normal);

    [RelayCommand]
    private void ExpandSubtree()
    {
        if (Details.SelectedNode is { } node)
        {
            Details.ExpandSubtree(node);
        }
        else
        {
            _announcer.Announce("Nenhum nó selecionado na árvore de detalhes.");
        }
    }

    [RelayCommand]
    private void CollapseSubtree()
    {
        if (Details.SelectedNode is { } node)
        {
            Details.CollapseSubtree(node);
        }
        else
        {
            _announcer.Announce("Nenhum nó selecionado na árvore de detalhes.");
        }
    }

    [RelayCommand]
    private async Task FindAsync()
    {
        var text = _dialogs.PromptText(
            "Pesquisar pacotes",
            "_Texto a procurar:",
            "Procura nas colunas Origem, Destino, Protocolo e Info, sem diferenciar maiúsculas. F3 vai para o próximo resultado e Shift+F3 para o anterior.",
            _lastSearch);
        if (string.IsNullOrWhiteSpace(text))
        {
            return;
        }

        _lastSearch = text.Trim();
        await SearchAsync(forward: true);
    }

    [RelayCommand]
    private Task FindNextAsync() => RepeatSearchAsync(forward: true);

    [RelayCommand]
    private Task FindPreviousAsync() => RepeatSearchAsync(forward: false);

    [RelayCommand]
    private void GoToPacket()
    {
        if (Packets.Count == 0)
        {
            _announcer.Announce("A lista de pacotes está vazia.");
            return;
        }

        // O número é o do pacote na captura; com filtro, ele precisa estar entre os exibidos.
        var highest = Packets.IsFiltered ? Packets.Store?.Count ?? 0 : Packets.Count;
        var filteredNote = Packets.IsFiltered ? " Com o filtro em vigor, só os pacotes exibidos podem ser escolhidos." : string.Empty;
        var text = _dialogs.PromptText(
            "Ir para o pacote",
            "_Número do pacote:",
            $"Digite um número de 1 a {highest.ToString("N0", _culture)}.{filteredNote}",
            SelectedPacket?.Number.ToString(_culture) ?? string.Empty);
        if (text is null)
        {
            return;
        }

        if (!long.TryParse(text.Trim(), NumberStyles.AllowThousands, _culture, out var number) || number < 1 || number > highest)
        {
            var size = Packets.IsFiltered
                ? $"A captura tem {TextFormatting.Count(highest, "pacote", "pacotes", _culture)}"
                : $"A lista tem {TextFormatting.Count(highest, "pacote", "pacotes", _culture)}";
            _announcer.Announce($"Número inválido: {text.Trim()}. {size}.", AnnouncementImportance.Important);
            return;
        }

        var row = Packets.IndexOfStoreIndex(number - 1);
        if (row < 0)
        {
            _announcer.Announce(
                $"O pacote {number.ToString("N0", _culture)} não passa no filtro {_activeFilter?.Expression}. Limpe o filtro com Ctrl+Shift+L para vê-lo.",
                AnnouncementImportance.Important);
            return;
        }

        NavigateTo(row);
    }

    partial void OnSelectedPacketChanged(PacketRow? value) => LoadDetails(value);

    private void LoadDetails(PacketRow? row)
    {
        if (row is null || Packets.Store is not { } store || row.Index >= store.Count)
        {
            Details.Clear();
            return;
        }

        var record = store.GetRecord(row.Index);
        if (!FrameLoader.TryLoad(store, row.Index, record, out var frame, out var error))
        {
            _logger.LogWarning("Pacote {Number} sem bytes: {Error}", row.Number, error);
            Details.Clear();
            _announcer.Announce(error, AnnouncementImportance.Important);
            return;
        }

        Details.Load(row, _dissector.Dissect(frame), frame.Data.Span);
    }

    private void NavigateTo(int index)
    {
        SelectedPacket = Packets[index];
        PacketNavigationRequested?.Invoke(this, index);
    }

    private void SetClipboard(string text, string confirmation)
    {
        if (_clipboard.SetText(text))
        {
            _announcer.Announce(confirmation);
        }
        else
        {
            _announcer.Announce("Não foi possível copiar: a área de transferência está em uso por outro programa.", AnnouncementImportance.Important);
        }
    }

    private Task RepeatSearchAsync(bool forward)
    {
        if (_lastSearch.Length == 0)
        {
            return FindAsync();
        }

        return SearchAsync(forward);
    }

    /// <summary>
    /// Procura a partir do pacote selecionado, dando a volta na lista. Roda em segundo plano (cada linha é
    /// decodificada) e uma nova pesquisa cancela a anterior.
    /// </summary>
    private async Task SearchAsync(bool forward)
    {
        if (Packets.Store is not { } store || Packets.Count == 0)
        {
            _announcer.Announce("A lista de pacotes está vazia.");
            return;
        }

        _searchCancellation?.Cancel();
        var cancellation = new CancellationTokenSource();
        _searchCancellation = cancellation;

        var count = Packets.Count;
        var currentRow = SelectedPacket is { } current ? Packets.IndexOfStoreIndex(current.Index) : -1;
        var start = currentRow >= 0 ? currentRow : (forward ? -1 : count);
        var query = _lastSearch;
        var factory = Packets.Factory;
        var first = Packets.FirstTimestamp;
        var map = Packets.SnapshotIndexMap();
        SearchResult result;
        try
        {
            result = await Task.Run(() => Search(store, factory, first, map, count, start, forward, query, cancellation.Token), cancellation.Token);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        if (!ReferenceEquals(_searchCancellation, cancellation) || !ReferenceEquals(Packets.Store, store))
        {
            return; // Outra pesquisa ou outra captura começou enquanto esta rodava.
        }

        if (result.Index < 0)
        {
            _announcer.Announce($"Nenhum pacote contém “{query}”.", AnnouncementImportance.Normal);
            return;
        }

        if (result.Wrapped)
        {
            _announcer.Announce(forward ? "A pesquisa recomeçou do início da lista." : "A pesquisa recomeçou do fim da lista.");
        }

        NavigateTo(result.Index);
    }

    private readonly record struct SearchResult(int Index, bool Wrapped);

    private static SearchResult Search(
        IPacketStore store, PacketRowFactory factory, Core.Packets.PacketTimestamp first,
        long[]? map, int count, int start, bool forward, string query, CancellationToken cancellationToken)
    {
        for (var step = 1; step <= count; step++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var raw = forward ? start + step : start - step;
            var index = ((raw % count) + count) % count;
            var row = factory.Create(store, map is null ? index : map[index], first);
            if (Matches(row, query))
            {
                var wrapped = forward ? raw >= count : raw < 0;
                return new SearchResult(index, wrapped);
            }
        }

        return new SearchResult(-1, false);
    }

    private static bool Matches(PacketRow row, string query) =>
        row.Info.Contains(query, StringComparison.OrdinalIgnoreCase)
        || row.Protocol.Contains(query, StringComparison.OrdinalIgnoreCase)
        || row.Source.Contains(query, StringComparison.OrdinalIgnoreCase)
        || row.Destination.Contains(query, StringComparison.OrdinalIgnoreCase);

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
            _searchCancellation?.Cancel();
            SelectedPacket = null;
            OnStoreReplacedWhileFiltering(store);
        }

        ContinueIncrementalFiltering(store);
        var remaining = Packets.GrowTo(store.Count, MaxRowsPerUpdate);
        AnnounceChanges(_applied, snapshot);
        _applied = snapshot;
        StatusMessage = CaptureStatusFormatter.Format(snapshot, _culture) + StatusSuffix();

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
