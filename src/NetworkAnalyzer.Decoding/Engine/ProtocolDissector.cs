using NetworkAnalyzer.Core.Decoding;

namespace NetworkAnalyzer.Decoding.Engine;

/// <summary>
/// Dissector de um protocolo. Declara seus campos antecipadamente (fonte única para árvore, filtros e colunas),
/// registra-se nas tabelas de despacho e lê os bytes do frame por meio do <see cref="DissectionContext"/>.
/// </summary>
/// <remarks>
/// Implementações não guardam estado por pacote e são compartilhadas entre threads. Toda leitura deve verificar
/// limites: dados ausentes geram um aviso de pacote truncado, nunca campos inventados.
/// </remarks>
public abstract class ProtocolDissector
{
    private readonly List<FieldDefinition> _fields = [];

    protected ProtocolDissector(string id, string shortName, string fullName)
    {
        Protocol = new ProtocolDescriptor(id, shortName, fullName);
        ProtocolField = new FieldDefinition(id, fullName, FieldType.Protocol);
        _fields.Add(ProtocolField);
    }

    public ProtocolDescriptor Protocol { get; }

    /// <summary>Campo de presença do protocolo (p.ex. <c>tcp</c>), usado em filtros como <c>tcp</c>.</summary>
    public FieldDefinition ProtocolField { get; }

    public IReadOnlyList<FieldDefinition> Fields => _fields;

    /// <summary>Número compacto atribuído pelo registro (usado em <see cref="ProtocolPath"/>).</summary>
    internal ushort Number { get; set; }

    /// <summary>
    /// Protocolos que apenas carregam bytes não decodificados (p.ex. <c>data</c>) não aparecem na coluna Protocolo.
    /// </summary>
    public virtual bool IsPayloadOnly => false;

    /// <summary>Registra o dissector nas tabelas de despacho de outros protocolos.</summary>
    public virtual void Register(DispatchTables tables)
    {
    }

    /// <summary>
    /// Verificação rápida de que os bytes parecem deste protocolo. Usada antes de despachar por porta e nas
    /// heurísticas, para não decodificar como HTTP ou TLS um segmento que é continuação de outro.
    /// </summary>
    public virtual bool Accepts(ReadOnlySpan<byte> payload) => true;

    /// <summary>Decodifica <paramref name="length"/> bytes a partir de <paramref name="offset"/> no frame.</summary>
    public abstract void Dissect(DissectionContext context, int offset, int length);

    protected FieldDefinition Field(
        string abbreviation,
        string displayName,
        FieldType type,
        IntegerDisplay integerDisplay = IntegerDisplay.Decimal,
        IReadOnlyDictionary<ulong, string>? valueNames = null,
        ulong bitmask = 0,
        string? description = null)
    {
        if (!abbreviation.StartsWith(Protocol.Id + ".", StringComparison.Ordinal))
        {
            throw new ArgumentException($"O campo '{abbreviation}' deve pertencer ao protocolo '{Protocol.Id}'.", nameof(abbreviation));
        }

        var field = new FieldDefinition(abbreviation, displayName, type, description, integerDisplay, valueNames, bitmask);
        _fields.Add(field);
        return field;
    }

    public override string ToString() => Protocol.Id;
}
