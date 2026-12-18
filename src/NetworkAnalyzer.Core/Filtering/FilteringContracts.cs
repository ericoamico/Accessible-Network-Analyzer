using NetworkAnalyzer.Core.Decoding;

namespace NetworkAnalyzer.Core.Filtering;

public enum FilterDiagnosticSeverity
{
    Error,
    Warning,
}

/// <summary>Problema encontrado em um filtro, com a posição no texto para orientar a correção.</summary>
/// <param name="Start">Índice (0-based) do primeiro caractere com problema; <c>-1</c> se a posição não é conhecida.</param>
/// <param name="Length">Quantidade de caracteres envolvidos.</param>
public sealed record FilterDiagnostic(
    FilterDiagnosticSeverity Severity,
    string Message,
    int Start,
    int Length,
    IReadOnlyList<string> Suggestions)
{
    public bool HasPosition => Start >= 0;

    /// <summary>Mensagem completa para leitura, incluindo a coluna (1-based) quando conhecida.</summary>
    public string Describe() =>
        HasPosition ? $"Coluna {Start + 1}: {Message}" : Message;
}

/// <summary>Resultado da validação de um filtro de captura (BPF).</summary>
public sealed record FilterValidationResult(bool IsValid, IReadOnlyList<FilterDiagnostic> Diagnostics)
{
    public static FilterValidationResult Valid { get; } = new(true, []);

    public static FilterValidationResult Invalid(string message) =>
        new(false, [new FilterDiagnostic(FilterDiagnosticSeverity.Error, message, -1, 0, [])]);
}

/// <summary>Filtro de exibição compilado. Imutável e seguro para uso concorrente.</summary>
public interface IDisplayFilter
{
    string Expression { get; }

    /// <summary>Campos que o filtro consulta; permite extração parcial pelo dissector.</summary>
    FieldInterest RequiredFields { get; }

    bool Matches(IFieldValueSource packet);
}

public sealed record DisplayFilterCompilation(IDisplayFilter? Filter, IReadOnlyList<FilterDiagnostic> Diagnostics)
{
    public bool Success => Filter is not null;
}

/// <summary>Compila filtros de exibição em sintaxe compatível com um subconjunto do Wireshark.</summary>
public interface IDisplayFilterCompiler
{
    DisplayFilterCompilation Compile(string expression);
}

/// <summary>Resultado da aplicação de um filtro a um trecho do armazenamento.</summary>
/// <param name="Matches">Índices (0-based, em ordem crescente) dos pacotes que passam no filtro.</param>
/// <param name="Start">Primeiro índice avaliado.</param>
/// <param name="End">Índice seguinte ao último avaliado.</param>
/// <param name="Unreadable">Pacotes cujos bytes não puderam ser lidos; não entram em <paramref name="Matches"/>.</param>
public sealed record FilterScanResult(IReadOnlyList<long> Matches, long Start, long End, long Unreadable)
{
    public long Scanned => End - Start;
}

/// <summary>Aplica um filtro de exibição aos pacotes armazenados, em segundo plano.</summary>
public interface IDisplayFilterScanner
{
    /// <summary>
    /// Avalia os pacotes de índice <paramref name="start"/> (inclusivo) a <paramref name="end"/> (exclusivo).
    /// Lança <see cref="OperationCanceledException"/> se cancelado.
    /// </summary>
    Task<FilterScanResult> ScanAsync(
        Storage.IPacketStore store,
        IDisplayFilter filter,
        long start,
        long end,
        IProgress<Common.OperationProgress>? progress,
        CancellationToken cancellationToken);
}
