namespace NetworkAnalyzer.Decoding.Engine;

/// <summary>
/// Tabelas de despacho entre protocolos: cada tabela mapeia uma chave numérica (ethertype, número de protocolo IP,
/// porta, tipo de enlace) para o dissector da camada seguinte. Também guarda listas de dissectors heurísticos.
/// </summary>
public sealed class DispatchTables
{
    public const string LinkType = "frame.linktype";
    public const string EtherType = "ethertype";
    public const string IpProtocol = "ip.proto";
    public const string TcpPort = "tcp.port";
    public const string UdpPort = "udp.port";
    public const string NullFamily = "null.family";

    private readonly Dictionary<string, Dictionary<uint, ProtocolDissector>> _tables = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<ProtocolDissector>> _heuristics = new(StringComparer.Ordinal);

    public void Add(string table, uint key, ProtocolDissector dissector)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(table);
        ArgumentNullException.ThrowIfNull(dissector);
        if (!_tables.TryGetValue(table, out var entries))
        {
            entries = [];
            _tables[table] = entries;
        }

        if (entries.TryGetValue(key, out var existing) && !ReferenceEquals(existing, dissector))
        {
            throw new InvalidOperationException(
                $"A chave {key} da tabela '{table}' já pertence a '{existing.Protocol.Id}'; '{dissector.Protocol.Id}' não pode registrá-la.");
        }

        entries[key] = dissector;
    }

    /// <summary>Registra um dissector tentado (via <see cref="ProtocolDissector.Accepts"/>) quando nenhuma chave corresponde.</summary>
    public void AddHeuristic(string table, ProtocolDissector dissector)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(table);
        ArgumentNullException.ThrowIfNull(dissector);
        if (!_heuristics.TryGetValue(table, out var list))
        {
            list = [];
            _heuristics[table] = list;
        }

        if (!list.Contains(dissector))
        {
            list.Add(dissector);
        }
    }

    public bool TryGet(string table, uint key, out ProtocolDissector dissector)
    {
        dissector = null!;
        return _tables.TryGetValue(table, out var entries) && entries.TryGetValue(key, out dissector!);
    }

    public IReadOnlyList<ProtocolDissector> Heuristics(string table) =>
        _heuristics.TryGetValue(table, out var list) ? list : [];
}
