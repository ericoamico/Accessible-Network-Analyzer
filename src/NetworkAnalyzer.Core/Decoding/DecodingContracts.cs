using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.Core.Decoding;

/// <summary>
/// Motor de dissecação. A implementação padrão é gerenciada (NetworkAnalyzer.Decoding); outras
/// implementações (p.ex. um motor externo opcional) podem ser registradas sem alterar camadas superiores.
/// </summary>
/// <remarks>As implementações devem ser seguras para uso concorrente por várias threads.</remarks>
public interface IPacketDissector
{
    /// <summary>Decodificação mínima, sem montar árvore. Chamado para todos os pacotes na ingestão.</summary>
    PacketSummary Summarize(in FrameView frame);

    /// <summary>Texto da coluna Info (p.ex. "Consulta padrão 0x1a2b A exemplo.com"). Gerado sob demanda para linhas visíveis.</summary>
    string DescribeInfo(in FrameView frame);

    /// <summary>
    /// Resumo, protocolo exibido e Info em uma única passagem: tudo o que uma linha da lista de pacotes mostra.
    /// </summary>
    PacketDescription Describe(in FrameView frame);

    /// <summary>Extrai apenas os campos de <paramref name="interest"/> para avaliação de filtros.</summary>
    void ExtractFields(in FrameView frame, FieldInterest interest, IFieldSink sink);

    /// <summary>Árvore completa de detalhes do pacote. Chamado sob demanda para o pacote selecionado.</summary>
    ProtocolTree Dissect(in FrameView frame);
}

/// <summary>Conteúdo das colunas de um pacote.</summary>
/// <param name="Protocol">Nome curto do protocolo mais alto que não é apenas conteúdo (p.ex. "DNS", "TCP").</param>
/// <param name="Info">Texto da coluna Info.</param>
public readonly record struct PacketDescription(PacketSummary Summary, string Protocol, string Info);

/// <summary>Catálogo de protocolos e campos conhecidos pelo motor de dissecação.</summary>
public interface IFieldRegistry
{
    IReadOnlyCollection<ProtocolDescriptor> Protocols { get; }

    IReadOnlyCollection<FieldDefinition> Fields { get; }

    bool TryGetField(string abbreviation, out FieldDefinition field);

    bool TryGetProtocol(string protocolId, out ProtocolDescriptor protocol);

    /// <summary>Id numérico compacto de um protocolo (usado em <see cref="ProtocolPath"/> e no índice).</summary>
    bool TryGetProtocolNumber(string protocolId, out ushort number);

    ProtocolDescriptor GetProtocolByNumber(ushort number);

    /// <summary>Sugestões de abreviações para autocompletar e para mensagens "você quis dizer".</summary>
    IReadOnlyList<string> Suggest(string partialAbbreviation, int maxResults);
}

/// <summary>Conjunto de campos que um consumidor (p.ex. um filtro compilado) precisa extrair.</summary>
public sealed class FieldInterest
{
    private readonly HashSet<FieldDefinition> _fields;
    private readonly HashSet<string> _protocols;

    public FieldInterest(IEnumerable<FieldDefinition> fields)
    {
        ArgumentNullException.ThrowIfNull(fields);
        _fields = new HashSet<FieldDefinition>(fields, ReferenceEqualityComparer.Instance);
        _protocols = new HashSet<string>(_fields.Select(f => f.ProtocolId), StringComparer.Ordinal);
    }

    private FieldInterest(bool all)
    {
        IsAll = all;
        _fields = new HashSet<FieldDefinition>(ReferenceEqualityComparer.Instance);
        _protocols = new HashSet<string>(StringComparer.Ordinal);
    }

    /// <summary>Todos os campos (equivale a dissecação completa).</summary>
    public static FieldInterest All { get; } = new(all: true);

    public static FieldInterest Empty { get; } = new(all: false);

    public bool IsAll { get; }

    public IReadOnlyCollection<FieldDefinition> Fields => _fields;

    public bool Contains(FieldDefinition field) => IsAll || _fields.Contains(field);

    /// <summary>Indica se algum campo do protocolo é necessário, permitindo que o dissector pule camadas inteiras.</summary>
    public bool ContainsAnyFieldOf(string protocolId) => IsAll || _protocols.Contains(protocolId);
}

/// <summary>Receptor de campos extraídos por <see cref="IPacketDissector.ExtractFields"/>.</summary>
public interface IFieldSink
{
    void Add(FieldDefinition field, in FieldValue value, int offset, int length);
}

/// <summary>Fonte de valores de campos de um pacote, consultada por filtros de exibição.</summary>
public interface IFieldValueSource
{
    /// <summary>Todas as ocorrências do campo no pacote (campos podem se repetir, p.ex. IP em túneis). Vazio se ausente.</summary>
    IReadOnlyList<FieldValue> GetValues(FieldDefinition field);

    bool ContainsProtocol(string protocolId);
}
