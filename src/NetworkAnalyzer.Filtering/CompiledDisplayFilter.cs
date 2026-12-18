using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Filtering;
using NetworkAnalyzer.Filtering.Binding;

namespace NetworkAnalyzer.Filtering;

/// <summary>Filtro compilado: um predicado imutável, seguro para uso concorrente.</summary>
internal sealed class CompiledDisplayFilter(string expression, FieldInterest requiredFields, PacketPredicate predicate) : IDisplayFilter
{
    public string Expression { get; } = expression;

    public FieldInterest RequiredFields { get; } = requiredFields;

    public bool Matches(IFieldValueSource packet)
    {
        ArgumentNullException.ThrowIfNull(packet);
        return predicate(packet);
    }

    public override string ToString() => Expression;
}
