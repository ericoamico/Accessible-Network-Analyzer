using NetworkAnalyzer.Core.Filtering;

namespace NetworkAnalyzer.Filtering.Syntax;

/// <summary>Erro de compilação com posição; convertido em <see cref="FilterDiagnostic"/> pelo compilador.</summary>
internal sealed class FilterSyntaxException(string message, int start, int length, IReadOnlyList<string>? suggestions = null)
    : Exception(message)
{
    public int Start { get; } = start;

    public int Length { get; } = Math.Max(length, 0);

    public IReadOnlyList<string> Suggestions { get; } = suggestions ?? [];

    public FilterDiagnostic ToDiagnostic() =>
        new(FilterDiagnosticSeverity.Error, Message, Start, Length, Suggestions);
}
