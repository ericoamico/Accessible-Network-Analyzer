using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.Extensions.Logging;
using NetworkAnalyzer.Core.Filtering;
using NetworkAnalyzer.Core.Storage;

namespace NetworkAnalyzer.App.ViewModels;

/// <summary>Estado do texto da barra de filtro, exposto ao leitor de tela por <c>ItemStatus</c> e por texto visível.</summary>
public enum FilterTextState
{
    Empty,
    Valid,
    Warning,
    Invalid,
}

/// <summary>Filtro salvo pelo usuário, com um nome para encontrá-lo depois.</summary>
public sealed record SavedDisplayFilter(string Name, string Expression);

/// <summary>
/// Barra de filtro de exibição: texto, validação ao vivo, histórico e filtros salvos. A validação acontece a
/// cada mudança de texto, mas nada é anunciado: o erro só é falado ao aplicar (Enter), para não interromper a digitação.
/// </summary>
public sealed partial class DisplayFilterViewModel : ObservableObject
{
    public const int MaxHistory = 50;

    public const string EmptyStatus = "Nenhum filtro. Digite uma expressão, por exemplo tcp.port == 443, e pressione Enter.";

    public static readonly SettingKey<List<string>?> HistoryKey = new("filters.display.history", null);

    public static readonly SettingKey<List<SavedDisplayFilter>?> SavedKey = new("filters.display.saved", null);

    private readonly IDisplayFilterCompiler _compiler;
    private readonly ISettingsStore _settings;
    private readonly ILogger _logger;
    private readonly List<string> _history;
    private int _historyPosition = -1;
    private string _draft = string.Empty;
    private bool _recalling;

    [ObservableProperty]
    private string _text = string.Empty;

    [ObservableProperty]
    private FilterTextState _state = FilterTextState.Empty;

    [ObservableProperty]
    private string _statusText = EmptyStatus;

    [ObservableProperty]
    private string? _appliedExpression;

    public DisplayFilterViewModel(IDisplayFilterCompiler compiler, ISettingsStore settings, ILogger logger)
    {
        ArgumentNullException.ThrowIfNull(compiler);
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(logger);
        _compiler = compiler;
        _settings = settings;
        _logger = logger;
        _history = (settings.Get(HistoryKey) ?? []).Where(e => !string.IsNullOrWhiteSpace(e)).Take(MaxHistory).ToList();
        Saved = new ObservableCollection<SavedDisplayFilter>(
            (settings.Get(SavedKey) ?? []).Where(f => !string.IsNullOrWhiteSpace(f.Name) && !string.IsNullOrWhiteSpace(f.Expression)));
    }

    /// <summary>Expressões aplicadas recentemente, da mais recente para a mais antiga.</summary>
    public IReadOnlyList<string> History => _history;

    public ObservableCollection<SavedDisplayFilter> Saved { get; }

    /// <summary>Resultado da última validação do texto (nulo com o texto vazio).</summary>
    public DisplayFilterCompilation? Compilation { get; private set; }

    /// <summary>Indica se o texto difere do filtro em vigor.</summary>
    public bool HasUnappliedChanges => !string.Equals(Text.Trim(), AppliedExpression ?? string.Empty, StringComparison.Ordinal);

    partial void OnTextChanged(string value)
    {
        if (!_recalling)
        {
            _historyPosition = -1;
        }

        Validate();
    }

    partial void OnAppliedExpressionChanged(string? value) => Validate();

    /// <summary>Compila o texto atual e atualiza o estado exibido, sem anunciar nada.</summary>
    public DisplayFilterCompilation? Validate()
    {
        var text = Text.Trim();
        if (text.Length == 0)
        {
            Compilation = null;
            State = FilterTextState.Empty;
            StatusText = AppliedExpression is null ? EmptyStatus : "Texto vazio. Enter remove o filtro em vigor.";
            return null;
        }

        var compilation = _compiler.Compile(text);
        Compilation = compilation;
        var applied = string.Equals(text, AppliedExpression, StringComparison.Ordinal);
        if (!compilation.Success)
        {
            State = FilterTextState.Invalid;
            StatusText = $"Filtro inválido. {compilation.Diagnostics[0].Describe()}";
        }
        else if (compilation.Diagnostics.Count > 0)
        {
            State = FilterTextState.Warning;
            StatusText = $"Filtro válido, com aviso. {compilation.Diagnostics[0].Describe()}{(applied ? " Em vigor." : " Enter aplica.")}";
        }
        else
        {
            State = FilterTextState.Valid;
            StatusText = applied ? "Filtro válido e em vigor." : "Filtro válido. Enter aplica.";
        }

        return compilation;
    }

    /// <summary>Recupera uma expressão anterior do histórico (seta para cima). Retorna a posição recuperada ou null.</summary>
    public (int Position, int Count)? RecallOlder() => Recall(+1);

    /// <summary>Volta para uma expressão mais recente (seta para baixo); depois da mais recente, volta ao rascunho.</summary>
    public (int Position, int Count)? RecallNewer() => Recall(-1);

    private (int Position, int Count)? Recall(int direction)
    {
        var target = _historyPosition + direction;
        if (_history.Count == 0 || target < -1 || target >= _history.Count)
        {
            return null;
        }

        if (_historyPosition == -1)
        {
            _draft = Text;
        }

        _historyPosition = target;
        _recalling = true;
        try
        {
            Text = target == -1 ? _draft : _history[target];
        }
        finally
        {
            _recalling = false;
        }

        return (target + 1, _history.Count);
    }

    /// <summary>Registra o filtro aplicado e o coloca no topo do histórico.</summary>
    public void MarkApplied(string expression)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(expression);
        AppliedExpression = expression;
        _history.Remove(expression);
        _history.Insert(0, expression);
        if (_history.Count > MaxHistory)
        {
            _history.RemoveRange(MaxHistory, _history.Count - MaxHistory);
        }

        _historyPosition = -1;
        Persist(HistoryKey, _history.ToList());
    }

    public void MarkCleared()
    {
        AppliedExpression = null;
        Text = string.Empty;
    }

    /// <summary>Salva (ou substitui, pelo nome) um filtro.</summary>
    /// <returns>Verdadeiro se substituiu um filtro com o mesmo nome.</returns>
    public bool Save(string name, string expression)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentException.ThrowIfNullOrWhiteSpace(expression);
        name = name.Trim();
        var existing = Saved.FirstOrDefault(f => string.Equals(f.Name, name, StringComparison.CurrentCultureIgnoreCase));
        var filter = new SavedDisplayFilter(name, expression.Trim());
        if (existing is not null)
        {
            Saved[Saved.IndexOf(existing)] = filter;
        }
        else
        {
            Saved.Add(filter);
        }

        Persist(SavedKey, Saved.ToList());
        return existing is not null;
    }

    public void Delete(SavedDisplayFilter filter)
    {
        ArgumentNullException.ThrowIfNull(filter);
        if (Saved.Remove(filter))
        {
            Persist(SavedKey, Saved.ToList());
        }
    }

    private void Persist<T>(SettingKey<T> key, T value)
    {
        // Gravar configurações não pode travar a interface nem derrubar a aplicação: falhas só vão para o log.
        _ = PersistAsync();

        async Task PersistAsync()
        {
            try
            {
                await _settings.SetAsync(key, value).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _logger.LogWarning(ex, "Não foi possível salvar a configuração {Key}.", key.Name);
            }
        }
    }
}
