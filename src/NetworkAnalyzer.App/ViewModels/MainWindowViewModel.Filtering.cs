using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Extensions.Logging;
using NetworkAnalyzer.App.Presentation;
using NetworkAnalyzer.App.Services;
using NetworkAnalyzer.Core.Accessibility;
using NetworkAnalyzer.Core.Common;
using NetworkAnalyzer.Core.Filtering;
using NetworkAnalyzer.Core.Storage;
using NetworkAnalyzer.Filtering;

namespace NetworkAnalyzer.App.ViewModels;

/// <summary>
/// Filtro de exibição: aplicação em segundo plano, filtragem incremental dos pacotes que chegam durante a captura,
/// seleção preservada pelo número do pacote e anúncios só no início (se demorar), no fim e em erros.
/// </summary>
public sealed partial class MainWindowViewModel
{
    /// <summary>Uma aplicação de filtro mais demorada que isto é anunciada ("Aplicando filtro…").</summary>
    internal static readonly TimeSpan SlowFilterThreshold = TimeSpan.FromMilliseconds(700);

    private IDisplayFilter? _activeFilter;
    private IDisplayFilter? _applyingFilter;
    private CancellationTokenSource? _filterCancellation;
    private long _scannedUpTo;
    private bool _incrementalRunning;
    private int _filterVersion;

    [ObservableProperty]
    private bool _isApplyingFilter;

    [ObservableProperty]
    private OperationProgress? _filterProgress;

    public DisplayFilterViewModel Filter { get; private set; } = null!;

    /// <summary>Pede à janela que selecione um trecho do texto da barra de filtro (posição de um erro).</summary>
    public event EventHandler<(int Start, int Length)>? FilterErrorRequested;

    /// <summary>Pede à janela que mostre a linha (sem mover o foco), depois que um filtro mudou a lista.</summary>
    public event EventHandler<int>? PacketRevealRequested;

    /// <summary>Filtro de exibição em vigor, ou nulo.</summary>
    public IDisplayFilter? ActiveFilter => _activeFilter;

    [RelayCommand]
    private async Task ApplyFilterAsync()
    {
        var text = Filter.Text.Trim();
        if (text.Length == 0)
        {
            ClearFilter();
            return;
        }

        var compilation = Filter.Validate()!;
        if (!compilation.Success)
        {
            var error = compilation.Diagnostics[0];
            _announcer.Announce($"Filtro inválido. {error.Describe()}", AnnouncementImportance.Important);
            if (error.HasPosition)
            {
                FilterErrorRequested?.Invoke(this, (error.Start, Math.Max(error.Length, 1)));
            }

            return;
        }

        await RunFilterAsync(compilation.Filter!, compilation.Diagnostics);
    }

    /// <summary>Esc na barra: cancela a aplicação em andamento ou devolve o texto do filtro em vigor.</summary>
    [RelayCommand]
    private void CancelFilter()
    {
        if (IsApplyingFilter)
        {
            _filterVersion++;
            _filterCancellation?.Cancel();
            _applyingFilter = null;
            IsApplyingFilter = false;
            FilterProgress = null;
            RefreshStatus();
            _announcer.Announce(_activeFilter is null
                ? "Aplicação do filtro cancelada. Todos os pacotes continuam exibidos."
                : $"Aplicação do filtro cancelada. Continua em vigor o filtro {_activeFilter.Expression}.");
            return;
        }

        if (Filter.HasUnappliedChanges)
        {
            Filter.Text = Filter.AppliedExpression ?? string.Empty;
            _announcer.Announce(Filter.AppliedExpression is null ? "Texto do filtro apagado." : $"Texto do filtro restaurado: {Filter.AppliedExpression}.");
        }
    }

    [RelayCommand]
    private void ClearFilter()
    {
        var hadFilter = _activeFilter is not null || IsApplyingFilter;
        StopFiltering();
        _activeFilter = null;
        Filter.MarkCleared();
        if (!hadFilter)
        {
            _announcer.Announce("Nenhum filtro de exibição em vigor.");
            return;
        }

        var selected = SelectedPacket?.Index;
        Packets.SetFilter(null);
        var note = RestoreSelection(selected);
        RefreshStatus();
        _announcer.Announce($"Filtro removido. {TextFormatting.Count(Packets.Count, "pacote exibido", "pacotes exibidos", _culture)}.{note}");
    }

    [RelayCommand]
    private async Task ApplyFieldAsFilterAsync()
    {
        if (Details.SelectedNode is not { } node)
        {
            _announcer.Announce("Selecione um campo na árvore de detalhes para usá-lo como filtro.");
            return;
        }

        var field = node.Node.Field;
        var expression = field is null ? null : DisplayFilterText.ForField(field, node.Node.Value);
        if (expression is null)
        {
            _announcer.Announce($"“{node.Node.Label}” não pode ser usado como filtro: não é um campo com valor.");
            return;
        }

        Filter.Text = expression;
        await ApplyFilterAsync();
    }

    [RelayCommand]
    private void SaveFilter()
    {
        var expression = Filter.Text.Trim();
        if (expression.Length == 0 || Filter.Validate() is not { Success: true })
        {
            _announcer.Announce(expression.Length == 0
                ? "A barra de filtro está vazia: digite um filtro antes de salvá-lo."
                : "O filtro da barra é inválido e não pode ser salvo. Corrija-o primeiro.");
            return;
        }

        var name = _dialogs.PromptText(
            "Salvar filtro",
            "_Nome do filtro:",
            $"Nome para encontrar depois o filtro {expression}. Um nome já usado substitui o filtro anterior.",
            Filter.Saved.FirstOrDefault(f => f.Expression == expression)?.Name ?? string.Empty);
        if (string.IsNullOrWhiteSpace(name))
        {
            return;
        }

        var replaced = Filter.Save(name, expression);
        _announcer.Announce(replaced ? $"Filtro “{name.Trim()}” substituído." : $"Filtro “{name.Trim()}” salvo.");
    }

    [RelayCommand]
    private async Task ShowSavedFiltersAsync()
    {
        if (Filter.Saved.Count == 0)
        {
            _announcer.Announce("Nenhum filtro salvo. Use Filtros, Salvar filtro atual, para guardar o filtro da barra.");
            return;
        }

        var chosen = _dialogs.ChooseSavedFilter(Filter);
        if (chosen is null)
        {
            return;
        }

        Filter.Text = chosen.Expression;
        await ApplyFilterAsync();
    }

    /// <summary>Seta para cima/baixo na barra: percorre o histórico e anuncia a expressão recuperada.</summary>
    public void RecallFilterHistory(bool older)
    {
        var position = older ? Filter.RecallOlder() : Filter.RecallNewer();
        if (position is { } p)
        {
            _announcer.Announce(p.Position == 0
                ? $"Texto digitado: {(Filter.Text.Length == 0 ? "vazio" : Filter.Text)}."
                : $"Histórico {p.Position} de {p.Count}: {Filter.Text}.");
        }
        else
        {
            _announcer.Announce(Filter.History.Count == 0
                ? "O histórico de filtros está vazio."
                : older ? "Início do histórico de filtros." : "Fim do histórico de filtros.");
        }
    }

    private async Task RunFilterAsync(IDisplayFilter filter, IReadOnlyList<FilterDiagnostic> warnings)
    {
        StopFiltering();
        var version = _filterVersion;
        var store = Packets.Store;
        if (store is null || store.Count == 0)
        {
            _activeFilter = filter;
            _scannedUpTo = 0;
            if (store is not null)
            {
                Packets.Reset(store, filtered: true);
            }
            else
            {
                Packets.SetFilter([]);
            }

            Filter.MarkApplied(filter.Expression);
            RefreshStatus();
            _announcer.Announce($"Filtro {filter.Expression} aplicado. Nenhum pacote capturado ainda: os próximos pacotes serão filtrados.");
            return;
        }

        var cancellation = new CancellationTokenSource();
        _filterCancellation = cancellation;
        _applyingFilter = filter;
        IsApplyingFilter = true;
        var selected = SelectedPacket?.Index;
        var end = store.Count;
        FilterProgress = new OperationProgress(DisplayFilterText.ApplyingOperation, 0, end);
        RefreshStatus();
        var progress = new UiProgress(_ui, p =>
        {
            if (version == _filterVersion && IsApplyingFilter)
            {
                FilterProgress = p;
                RefreshStatus();
            }
        });

        var scan = _scanner.ScanAsync(store, filter, 0, end, progress, cancellation.Token);
        if (await Task.WhenAny(scan, Task.Delay(SlowFilterThreshold, CancellationToken.None)) != scan)
        {
            if (version == _filterVersion)
            {
                _announcer.Announce($"Aplicando filtro a {TextFormatting.Count(end, "pacote", "pacotes", _culture)}. Esc na barra de filtro cancela.");
            }
        }

        FilterScanResult result;
        try
        {
            result = await scan;
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (Exception ex) when (ex is System.IO.IOException or ObjectDisposedException or UnauthorizedAccessException)
        {
            if (version == _filterVersion && ReferenceEquals(Packets.Store, store))
            {
                _logger.LogWarning(ex, "Falha ao aplicar o filtro de exibição.");
                IsApplyingFilter = false;
                _applyingFilter = null;
                FilterProgress = null;
                RefreshStatus();
                _announcer.Announce($"Não foi possível aplicar o filtro: os pacotes não puderam ser lidos ({ex.Message}).", AnnouncementImportance.Important);
            }

            return;
        }

        if (version != _filterVersion || !ReferenceEquals(Packets.Store, store))
        {
            return; // Outro filtro, um cancelamento ou outra captura começou enquanto este rodava.
        }

        IsApplyingFilter = false;
        _applyingFilter = null;
        FilterProgress = null;
        _activeFilter = filter;
        _scannedUpTo = result.End;
        Packets.SetFilter(result.Matches);
        Filter.MarkApplied(filter.Expression);
        var note = RestoreSelection(selected);
        RefreshStatus();

        var message = $"Filtro aplicado: {Packets.Count.ToString("N0", _culture)} de {TextFormatting.Count(result.End, "pacote", "pacotes", _culture)}.{note}";
        if (result.Unreadable > 0)
        {
            message += $" {TextFormatting.Count(result.Unreadable, "pacote não pôde ser lido", "pacotes não puderam ser lidos", _culture)} e ficou de fora.";
        }

        if (warnings.Count > 0)
        {
            message += $" Aviso: {warnings[0].Message}";
        }

        _announcer.Announce(message);
        ScheduleUpdate(); // Pacotes que chegaram durante a aplicação são filtrados em seguida.
    }

    /// <summary>
    /// Chamado a cada atualização da lista: filtra, em segundo plano, os pacotes que chegaram desde a última vez.
    /// O resultado é acrescentado na thread da interface, sem reiniciar a lista.
    /// </summary>
    private void ContinueIncrementalFiltering(IPacketStore store)
    {
        if (_activeFilter is not { } filter || IsApplyingFilter || _incrementalRunning || _scannedUpTo >= store.Count)
        {
            return;
        }

        var version = _filterVersion;
        var from = _scannedUpTo;
        var to = store.Count;
        _filterCancellation ??= new CancellationTokenSource();
        var token = _filterCancellation.Token;
        _incrementalRunning = true;
        _ = RunIncrementalAsync();

        async Task RunIncrementalAsync()
        {
            FilterScanResult? result = null;
            try
            {
                result = await _scanner.ScanAsync(store, filter, from, to, null, token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex) when (ex is System.IO.IOException or ObjectDisposedException or UnauthorizedAccessException)
            {
                _logger.LogWarning(ex, "Falha ao filtrar os pacotes novos.");
            }

            _ui.Post(() =>
            {
                if (version != _filterVersion)
                {
                    return;
                }

                _incrementalRunning = false;
                if (result is not null && ReferenceEquals(Packets.Store, store))
                {
                    Packets.AppendMatches(result.Matches);
                    _scannedUpTo = result.End;
                    ScheduleUpdate();
                }
            });
        }
    }

    /// <summary>Nova captura: o filtro continua em vigor (como no Wireshark) e passa a valer para os novos pacotes.</summary>
    private void OnStoreReplacedWhileFiltering(IPacketStore store)
    {
        var pending = _applyingFilter;
        StopFiltering();
        if (pending is not null)
        {
            _activeFilter = pending;
            Filter.MarkApplied(pending.Expression);
        }

        _scannedUpTo = 0;
        Packets.Reset(store, filtered: _activeFilter is not null);
    }

    private void StopFiltering()
    {
        _filterVersion++;
        _filterCancellation?.Cancel();
        _filterCancellation = null;
        _applyingFilter = null;
        _incrementalRunning = false;
        IsApplyingFilter = false;
        FilterProgress = null;
    }

    /// <summary>Seleciona de novo o pacote de antes, ou o mais próximo se ele não passou no filtro.</summary>
    /// <returns>Complemento para o anúncio, explicando a mudança de seleção (ou vazio).</returns>
    private string RestoreSelection(long? storeIndex)
    {
        if (storeIndex is not { } previous)
        {
            return string.Empty;
        }

        var exact = Packets.IndexOfStoreIndex(previous);
        if (exact >= 0)
        {
            SelectedPacket = Packets[exact];
            PacketRevealRequested?.Invoke(this, exact);
            return string.Empty;
        }

        var nearest = Packets.NearestIndex(previous);
        if (nearest < 0)
        {
            SelectedPacket = null;
            return $" O pacote {(previous + 1).ToString("N0", _culture)}, que estava selecionado, não passa no filtro.";
        }

        SelectedPacket = Packets[nearest];
        PacketRevealRequested?.Invoke(this, nearest);
        return $" O pacote {(previous + 1).ToString("N0", _culture)} não passa no filtro; selecionado o pacote {SelectedPacket.Number.ToString("N0", _culture)}.";
    }

    /// <summary>Texto de status com o filtro: quantos pacotes estão exibidos ou o progresso da aplicação.</summary>
    private string FilterStatusSuffix()
    {
        if (IsApplyingFilter && FilterProgress is { } progress)
        {
            var percent = progress.Percent is { } p ? $" {p.ToString("N0", _culture)}%" : string.Empty;
            return $" Aplicando filtro{percent}.";
        }

        if (_activeFilter is not null)
        {
            var total = Packets.Store?.Count ?? 0;
            return $" Filtro {_activeFilter.Expression}: {Packets.Count.ToString("N0", _culture)} de {total.ToString("N0", _culture)} exibidos.";
        }

        return string.Empty;
    }

    private void RefreshStatus() =>
        StatusMessage = CaptureStatusFormatter.Format(_applied, _culture) + StatusSuffix();

    /// <summary>Complementos do status: filtro e download de atualização.</summary>
    private string StatusSuffix() => FilterStatusSuffix() + UpdateStatusSuffix();

    /// <summary>Progresso entregue na thread da interface, sem depender de um contexto de sincronização.</summary>
    private sealed class UiProgress(IUiScheduler ui, Action<OperationProgress> handler) : IProgress<OperationProgress>
    {
        public void Report(OperationProgress value) => ui.Post(() => handler(value));
    }
}
