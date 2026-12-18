using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Filtering;
using NetworkAnalyzer.Filtering.Binding;
using NetworkAnalyzer.Filtering.Syntax;

namespace NetworkAnalyzer.Filtering;

/// <summary>
/// Compilador de filtros de exibição: lexer, parser, ligação aos campos do registro e geração de predicados.
/// Erros saem como <see cref="FilterDiagnostic"/> com posição e, quando possível, sugestões.
/// </summary>
public sealed class DisplayFilterCompiler(IFieldRegistry registry) : IDisplayFilterCompiler
{
    private readonly IFieldRegistry _registry = registry ?? throw new ArgumentNullException(nameof(registry));

    public DisplayFilterCompilation Compile(string expression)
    {
        ArgumentNullException.ThrowIfNull(expression);
        try
        {
            var tree = Parser.Parse(expression);
            var binder = new Binder(_registry);
            var predicate = binder.Bind(tree);
            var filter = new CompiledDisplayFilter(expression.Trim(), new FieldInterest(binder.Fields), predicate);
            return new DisplayFilterCompilation(filter, binder.Warnings.ToList());
        }
        catch (FilterSyntaxException ex)
        {
            return new DisplayFilterCompilation(null, [ex.ToDiagnostic()]);
        }
    }
}
