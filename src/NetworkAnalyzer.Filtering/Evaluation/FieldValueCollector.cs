using NetworkAnalyzer.Core.Decoding;

namespace NetworkAnalyzer.Filtering.Evaluation;

/// <summary>
/// Recebe os campos extraídos de um pacote (<see cref="IFieldSink"/>) e os oferece ao filtro
/// (<see cref="IFieldValueSource"/>). Reutilizável entre pacotes; não é seguro para uso concorrente.
/// </summary>
/// <remarks>
/// Um protocolo é representado pelos seus bytes no pacote, o que permite <c>udp contains 01:02</c>.
/// Bytes referenciam o frame atual: os valores só valem até o próximo <see cref="Reset"/>.
/// </remarks>
public sealed class FieldValueCollector : IFieldSink, IFieldValueSource
{
    private readonly Dictionary<FieldDefinition, List<FieldValue>> _values = new(ReferenceEqualityComparer.Instance);
    private readonly List<List<FieldValue>> _used = [];
    private readonly HashSet<string> _protocols = new(StringComparer.Ordinal);
    private ReadOnlyMemory<byte> _data;

    /// <summary>Esvazia o coletor para um novo pacote, cujos bytes são <paramref name="data"/>.</summary>
    public void Reset(ReadOnlyMemory<byte> data)
    {
        foreach (var list in _used)
        {
            list.Clear();
        }

        _used.Clear();
        _protocols.Clear();
        _data = data;
    }

    public void Add(FieldDefinition field, in FieldValue value, int offset, int length)
    {
        ArgumentNullException.ThrowIfNull(field);
        var stored = value;
        if (field.IsProtocol)
        {
            _protocols.Add(field.ProtocolId);
            var start = Math.Clamp(offset, 0, _data.Length);
            stored = FieldValue.FromBytes(_data.Slice(start, Math.Clamp(length, 0, _data.Length - start)));
        }

        if (!_values.TryGetValue(field, out var list))
        {
            list = [];
            _values.Add(field, list);
        }

        if (list.Count == 0)
        {
            _used.Add(list);
        }

        list.Add(stored);
    }

    public IReadOnlyList<FieldValue> GetValues(FieldDefinition field) =>
        _values.TryGetValue(field, out var list) ? list : [];

    public bool ContainsProtocol(string protocolId) => _protocols.Contains(protocolId);
}
