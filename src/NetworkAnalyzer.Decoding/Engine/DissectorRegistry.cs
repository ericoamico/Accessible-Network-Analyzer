using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Decoding.Protocols;

namespace NetworkAnalyzer.Decoding.Engine;

/// <summary>
/// Registro dos dissectors: atribui números compactos aos protocolos, monta as tabelas de despacho e indexa todos
/// os campos declarados. É a implementação de <see cref="IFieldRegistry"/> do motor gerenciado.
/// </summary>
public sealed class DissectorRegistry : IFieldRegistry
{
    private readonly Dictionary<string, FieldDefinition> _fields = new(StringComparer.Ordinal);
    private readonly Dictionary<string, ProtocolDissector> _byId = new(StringComparer.Ordinal);
    private readonly List<ProtocolDissector> _byNumber = [];

    public DissectorRegistry(IEnumerable<ProtocolDissector> dissectors)
    {
        ArgumentNullException.ThrowIfNull(dissectors);
        Frame = new FrameDissector();
        Data = new DataDissector();

        // Número 0 fica reservado para "nenhum protocolo" (ProtocolPath.Top de um caminho vazio).
        foreach (var dissector in new ProtocolDissector[] { Frame, Data }.Concat(dissectors))
        {
            if (!_byId.TryAdd(dissector.Protocol.Id, dissector))
            {
                throw new InvalidOperationException($"Protocolo '{dissector.Protocol.Id}' registrado mais de uma vez.");
            }

            _byNumber.Add(dissector);
            dissector.Number = checked((ushort)_byNumber.Count);
            foreach (var field in dissector.Fields)
            {
                if (!_fields.TryAdd(field.Abbreviation, field))
                {
                    throw new InvalidOperationException($"Campo '{field.Abbreviation}' declarado mais de uma vez.");
                }
            }
        }

        foreach (var dissector in _byNumber)
        {
            dissector.Register(Tables);
        }

        Protocols = _byNumber.Select(d => d.Protocol).ToList();
        Fields = _fields.Values.OrderBy(f => f.Abbreviation, StringComparer.Ordinal).ToList();
    }

    /// <summary>Registro com todos os protocolos embutidos.</summary>
    public static DissectorRegistry CreateDefault() => new(
    [
        new EthernetDissector(),
        new VlanDissector(),
        new NullDissector(),
        new RawIpDissector(),
        new LinuxSllDissector(),
        new ArpDissector(),
        new IPv4Dissector(),
        new IPv6Dissector(),
        new IcmpDissector(),
        new Icmpv6Dissector(),
        new UdpDissector(),
        new TcpDissector(),
        new DnsDissector(),
        new DhcpDissector(),
        new HttpDissector(),
        new TlsDissector(),
    ]);

    public DispatchTables Tables { get; } = new();

    internal FrameDissector Frame { get; }

    internal ProtocolDissector Data { get; }

    public IReadOnlyCollection<ProtocolDescriptor> Protocols { get; }

    public IReadOnlyCollection<FieldDefinition> Fields { get; }

    public bool TryGetField(string abbreviation, out FieldDefinition field) =>
        _fields.TryGetValue(abbreviation, out field!);

    public bool TryGetProtocol(string protocolId, out ProtocolDescriptor protocol)
    {
        protocol = null!;
        if (!_byId.TryGetValue(protocolId, out var dissector))
        {
            return false;
        }

        protocol = dissector.Protocol;
        return true;
    }

    public bool TryGetProtocolNumber(string protocolId, out ushort number)
    {
        number = 0;
        if (!_byId.TryGetValue(protocolId, out var dissector))
        {
            return false;
        }

        number = dissector.Number;
        return true;
    }

    public ProtocolDescriptor GetProtocolByNumber(ushort number)
    {
        ArgumentOutOfRangeException.ThrowIfZero(number);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(number, (ushort)_byNumber.Count);
        return _byNumber[number - 1].Protocol;
    }

    /// <summary>Protocolo exibido na coluna Protocolo: o mais alto que não seja apenas carga não decodificada.</summary>
    public ProtocolDescriptor? GetDisplayProtocol(in ProtocolPath path)
    {
        for (var i = path.Count - 1; i >= 0; i--)
        {
            var dissector = _byNumber[path[i] - 1];
            if (!dissector.IsPayloadOnly)
            {
                return dissector.Protocol;
            }
        }

        return null;
    }

    /// <summary>Lista de protocolos no formato do Wireshark (p.ex. <c>eth:ip:tcp:http</c>).</summary>
    public string FormatPath(in ProtocolPath path)
    {
        var ids = new string[path.Count];
        for (var i = 0; i < path.Count; i++)
        {
            ids[i] = _byNumber[path[i] - 1].Protocol.Id;
        }

        return string.Join(':', ids);
    }

    public IReadOnlyList<string> Suggest(string partialAbbreviation, int maxResults)
    {
        ArgumentNullException.ThrowIfNull(partialAbbreviation);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxResults);
        var prefix = partialAbbreviation.Trim().ToLowerInvariant();
        var byPrefix = _fields.Keys
            .Where(k => k.StartsWith(prefix, StringComparison.Ordinal))
            .OrderBy(k => k.Length)
            .ThenBy(k => k, StringComparer.Ordinal)
            .Take(maxResults)
            .ToList();
        if (byPrefix.Count > 0 || prefix.Length < 2)
        {
            return byPrefix;
        }

        // Nenhum prefixo corresponde: sugere nomes parecidos ("você quis dizer").
        return _fields.Keys
            .Select(k => (Key: k, Distance: EditDistance(prefix, k)))
            .Where(x => x.Distance <= Math.Max(1, prefix.Length / 4))
            .OrderBy(x => x.Distance)
            .ThenBy(x => x.Key, StringComparer.Ordinal)
            .Take(maxResults)
            .Select(x => x.Key)
            .ToList();
    }

    /// <summary>Distância de edição com transposição de vizinhos (Damerau, alinhamento ótimo): "scr" → "src" custa 1.</summary>
    private static int EditDistance(string a, string b)
    {
        var d = new int[a.Length + 1, b.Length + 1];
        for (var i = 0; i <= a.Length; i++)
        {
            d[i, 0] = i;
        }

        for (var j = 0; j <= b.Length; j++)
        {
            d[0, j] = j;
        }

        for (var i = 1; i <= a.Length; i++)
        {
            for (var j = 1; j <= b.Length; j++)
            {
                var cost = a[i - 1] == b[j - 1] ? 0 : 1;
                d[i, j] = Math.Min(Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1), d[i - 1, j - 1] + cost);
                if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1])
                {
                    d[i, j] = Math.Min(d[i, j], d[i - 2, j - 2] + 1);
                }
            }
        }

        return d[a.Length, b.Length];
    }
}
