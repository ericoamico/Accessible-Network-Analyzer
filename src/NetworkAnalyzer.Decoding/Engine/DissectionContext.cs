using System.Globalization;
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Network;
using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.Decoding.Engine;

/// <summary>O que uma passagem de dissecação precisa produzir.</summary>
[Flags]
internal enum DissectionOutputs
{
    Summary = 0,
    Info = 1 << 0,
    Fields = 1 << 1,
    Tree = 1 << 2,
}

/// <summary>
/// Estado de uma passagem de dissecação sobre um frame. Um único código por protocolo atende aos quatro modos do
/// motor: resumo (sem alocação), coluna Info, extração de campos para filtros e árvore de detalhes.
/// </summary>
/// <remarks>
/// Os dissectors chamam os métodos <c>Add*</c> sempre; o contexto decide, conforme o modo, se monta nós da árvore,
/// entrega o campo ao receptor do filtro ou não faz nada. Textos só são formatados quando a árvore é montada.
/// </remarks>
public sealed class DissectionContext
{
    private readonly DissectorRegistry _registry;
    private readonly List<NodeBuilder> _stack = [];
    private readonly List<NodeBuilder> _roots = [];
    private ReadOnlyMemory<byte> _memory;
    private DissectionOutputs _outputs;
    private FieldInterest? _interest;
    private ProtocolDissector? _dispatched;
    private int _dispatchedOffset;
    private int _dispatchedLength;
    private IFieldSink? _sink;
    private ProtocolPath _protocols;
    private EndpointAddress _linkSource;
    private EndpointAddress _linkDestination;
    private EndpointAddress _networkSource;
    private EndpointAddress _networkDestination;
    private TransportProtocol _transport;
    private ushort _sourcePort;
    private ushort _destinationPort;
    private PacketRecordFlags _flags;
    private string? _info;
    private int _nesting;
    private int _depth;

    internal DissectionContext(DissectorRegistry registry)
    {
        _registry = registry;
    }

    /// <summary>Profundidade máxima de camadas aninhadas, contra pacotes construídos para causar recursão infinita.</summary>
    public const int MaxDepth = 24;

    public FrameView Frame { get; private set; }

    /// <summary>Bytes capturados do frame inteiro. Offsets de campos são relativos ao início do frame.</summary>
    public ReadOnlySpan<byte> Data => _memory.Span;

    public ReadOnlyMemory<byte> Memory => _memory;

    public bool BuildsTree => (_outputs & DissectionOutputs.Tree) != 0;

    public bool WantsInfo => (_outputs & DissectionOutputs.Info) != 0 && _nesting == 0;

    /// <summary>Verdadeiro dentro de dados encapsulados (p.ex. o datagrama original de um erro ICMP).</summary>
    public bool IsNested => _nesting > 0;

    /// <summary>
    /// Transporte da camada que está sendo decodificada (também dentro de conteúdo aninhado), para
    /// protocolos cujo enquadramento depende dele (p.ex. DNS sobre TCP tem prefixo de tamanho).
    /// </summary>
    public TransportProtocol CurrentTransport { get; private set; }

    /// <summary>Protocolo em decodificação, para mensagens de erro.</summary>
    internal DissectorRegistry Registry => _registry;

    /// <summary>Dissector mais interno que lançou exceção nesta passagem (para a mensagem da rede de segurança).</summary>
    internal ProtocolDissector? FailedProtocol { get; private set; }

    private bool RecordFailure(ProtocolDissector dissector)
    {
        FailedProtocol ??= dissector;
        return false;
    }

    internal string? Info => _info;

    internal void Reset(in FrameView frame, DissectionOutputs outputs, FieldInterest? interest = null, IFieldSink? sink = null)
    {
        Frame = frame;
        _memory = frame.Data;
        _outputs = outputs;
        _interest = interest;
        _sink = sink;
        _protocols = default;
        _linkSource = _linkDestination = _networkSource = _networkDestination = default;
        _transport = TransportProtocol.None;
        _sourcePort = _destinationPort = 0;
        _flags = frame.IsTruncated ? PacketRecordFlags.Truncated : PacketRecordFlags.None;
        _info = null;
        _nesting = 0;
        _depth = 0;
        _stack.Clear();
        _roots.Clear();
        FailedProtocol = null;
        CurrentTransport = TransportProtocol.None;
    }

    /// <summary>Libera referências ao frame e ao receptor após a passagem.</summary>
    internal void Clear()
    {
        _memory = default;
        Frame = default;
        _interest = null;
        _sink = null;
        _dispatched = null;
        _stack.Clear();
        _roots.Clear();
    }

    internal PacketSummary BuildSummary() =>
        new(_protocols, _linkSource, _linkDestination, _networkSource, _networkDestination, _transport, _sourcePort, _destinationPort, _flags);

    internal ProtocolPath Protocols => _protocols;

    internal IReadOnlyList<ProtocolTreeNode> BuildTree() => _roots.Select(r => r.Build()).ToList();

    // ---------------------------------------------------------------- resumo

    public void SetLinkAddresses(EndpointAddress source, EndpointAddress destination)
    {
        if (_nesting == 0)
        {
            _linkSource = source;
            _linkDestination = destination;
        }
    }

    public void SetNetworkAddresses(EndpointAddress source, EndpointAddress destination)
    {
        if (_nesting == 0)
        {
            _networkSource = source;
            _networkDestination = destination;
        }
    }

    public void SetTransport(TransportProtocol transport, ushort sourcePort, ushort destinationPort)
    {
        CurrentTransport = transport;
        if (_nesting == 0)
        {
            _transport = transport;
            _sourcePort = sourcePort;
            _destinationPort = destinationPort;
        }
    }

    /// <summary>Define o texto da coluna Info. A camada mais alta prevalece. Chame apenas quando <see cref="WantsInfo"/>.</summary>
    public void SetInfo(string text)
    {
        if (WantsInfo)
        {
            _info = text;
        }
    }

    // ---------------------------------------------------------------- despacho

    /// <summary>
    /// Entrega os bytes ao dissector registrado para <paramref name="key"/> na tabela, se ele aceitar os dados.
    /// </summary>
    /// <returns>Falso se não houver dissector (o chamador decide o que fazer com os bytes).</returns>
    public bool TryDispatch(string table, uint key, int offset, int length)
    {
        length = ClampToCaptured(offset, length);
        if (length <= 0 || !_registry.Tables.TryGet(table, key, out var dissector)
            || !dissector.Accepts(Data.Slice(offset, length)))
        {
            return false;
        }

        Run(dissector, offset, length);
        return true;
    }

    /// <summary>Tenta as chaves na ordem dada e, em seguida, os dissectors heurísticos da tabela.</summary>
    public bool TryDispatchAny(string table, ReadOnlySpan<uint> keys, int offset, int length)
    {
        foreach (var key in keys)
        {
            if (TryDispatch(table, key, offset, length))
            {
                return true;
            }
        }

        length = ClampToCaptured(offset, length);
        if (length <= 0)
        {
            return false;
        }

        foreach (var heuristic in _registry.Tables.Heuristics(table))
        {
            if (heuristic.Accepts(Data.Slice(offset, length)))
            {
                Run(heuristic, offset, length);
                return true;
            }
        }

        return false;
    }

    /// <summary>Despacha e, se nenhum dissector aceitar, mostra os bytes como dados não decodificados.</summary>
    public void DispatchOrData(string table, uint key, int offset, int length)
    {
        if (length > 0 && !TryDispatch(table, key, offset, length))
        {
            DissectData(offset, length);
        }
    }

    /// <summary>Mostra os bytes como dados não decodificados (protocolo <c>data</c>).</summary>
    public void DissectData(int offset, int length)
    {
        length = ClampToCaptured(offset, length);
        if (length > 0)
        {
            Run(_registry.Data, offset, length);
        }
    }

    /// <summary>Decodifica dados encapsulados sem alterar o resumo, a coluna Info nem a coluna Protocolo.</summary>
    public void DispatchNested(string table, uint key, int offset, int length)
    {
        _nesting++;
        try
        {
            DispatchOrData(table, key, offset, length);
        }
        finally
        {
            _nesting--;
        }
    }

    private void Run(ProtocolDissector dissector, int offset, int length)
    {
        if (_depth >= MaxDepth)
        {
            AddExpert(ExpertSeverity.Error, "Pacote com camadas aninhadas demais; a decodificação foi interrompida.", offset, length);
            return;
        }

        _depth++;
        _dispatched = dissector;
        _dispatchedOffset = offset;
        _dispatchedLength = length;
        try
        {
            dissector.Dissect(this, offset, length);
        }
        catch when (RecordFailure(dissector))
        {
            // Nunca executado: o filtro só registra o dissector mais interno que falhou, antes do desempilhamento.
            throw;
        }
        finally
        {
            _depth--;
        }
    }

    // ---------------------------------------------------------------- árvore e campos

    /// <summary>Abre o nó do protocolo, registra-o no caminho de protocolos e emite o campo de presença.</summary>
    /// <param name="headline">Resumo exibido ao lado do nome do protocolo (p.ex. "Origem: 10.0.0.1, Destino: 10.0.0.2").</param>
    public void BeginProtocol(ProtocolDissector dissector, int offset, int length, string? headline = null)
    {
        ArgumentNullException.ThrowIfNull(dissector);
        if (_nesting == 0)
        {
            _protocols.Push(dissector.Number);
        }

        // Para filtros, o protocolo abrange tudo o que lhe foi entregue (cabeçalho e carga), como no Wireshark:
        // "udp contains 81:60:03" procura também na carga. Na árvore, o nó destaca só o cabeçalho.
        var extent = ReferenceEquals(dissector, _dispatched) && offset == _dispatchedOffset ? Math.Max(length, _dispatchedLength) : length;
        Emit(dissector.ProtocolField, FieldValue.None, offset, extent);
        if (BuildsTree)
        {
            Push(new NodeBuilder(ProtocolTreeNodeKind.Protocol, dissector.Protocol.FullName, headline ?? string.Empty, offset, length, dissector.ProtocolField));
        }
    }

    public void EndProtocol() => Pop();

    /// <summary>Ajusta o tamanho do nó aberto (protocolos cujo tamanho só é conhecido após a leitura).</summary>
    public void SetCurrentLength(int length)
    {
        if (BuildsTree && _stack.Count > 0)
        {
            _stack[^1].Length = Math.Max(0, length);
        }
    }

    /// <summary>Abre um agrupador sem valor de filtro (p.ex. "Opções", "Consultas").</summary>
    public void BeginGroup(string label, int offset, int length, string display = "")
    {
        if (BuildsTree)
        {
            Push(new NodeBuilder(ProtocolTreeNodeKind.Text, label, display, offset, length, null));
        }
    }

    public void EndGroup() => Pop();

    /// <summary>Abre um campo que terá filhos (p.ex. o campo de flags, com um filho por bit).</summary>
    public void BeginField(FieldDefinition field, int offset, int length, ulong value, string? display = null)
    {
        var fieldValue = FieldValue.FromUnsigned(value);
        Emit(field, fieldValue, offset, length);
        if (BuildsTree)
        {
            Push(new NodeBuilder(ProtocolTreeNodeKind.Field, field.DisplayName, display ?? FieldFormatter.Format(field, fieldValue), offset, length, field, fieldValue));
        }
    }

    public void EndField() => Pop();

    public void AddUInt(FieldDefinition field, int offset, int length, ulong value, string? display = null) =>
        Add(field, FieldValue.FromUnsigned(value), offset, length, display);

    /// <summary>Bit de uma flag: valor booleano exibido como "Ativado" ou "Desativado".</summary>
    public void AddFlag(FieldDefinition field, int offset, int length, bool set) =>
        Add(field, FieldValue.FromBoolean(set), offset, length, BuildsTree ? FieldFormatter.FormatFlag(set) : null);

    public void AddBoolean(FieldDefinition field, int offset, int length, bool value, string? display = null) =>
        Add(field, FieldValue.FromBoolean(value), offset, length, display);

    public void AddAddress(FieldDefinition field, int offset, int length, EndpointAddress address, string? display = null) =>
        Add(field, FieldValue.FromAddress(address), offset, length, display);

    public void AddBytes(FieldDefinition field, int offset, int length, string? display = null)
    {
        if (!Fits(offset, length))
        {
            return;
        }

        // A árvore sobrevive ao buffer do frame: os bytes são copiados. No modo filtro, o valor referencia o frame.
        var bytes = _memory.Slice(offset, length);
        Add(field, FieldValue.FromBytes(BuildsTree ? bytes.ToArray() : bytes), offset, length, display);
    }

    public void AddString(FieldDefinition field, int offset, int length, string value, string? display = null) =>
        Add(field, FieldValue.FromString(value), offset, length, display);

    public void AddTimestamp(FieldDefinition field, int offset, int length, PacketTimestamp timestamp) =>
        Add(field, FieldValue.FromTimestamp(timestamp), offset, length, null);

    public void AddDuration(FieldDefinition field, int offset, int length, long nanoseconds, string? display = null) =>
        Add(field, FieldValue.FromDuration(nanoseconds), offset, length, display);

    /// <summary>Valor calculado pelo analisador (não lido diretamente dos bytes), exibido entre colchetes.</summary>
    public void AddGenerated(FieldDefinition field, in FieldValue value, string? display = null)
    {
        Emit(field, value, 0, 0);
        if (BuildsTree)
        {
            AddNode(new NodeBuilder(ProtocolTreeNodeKind.Generated, field.DisplayName, display ?? FieldFormatter.Format(field, value), 0, 0, field, value));
        }
    }

    /// <summary>
    /// Campo oculto: só existe para filtros e não aparece na árvore. É o caso dos campos combinados do Wireshark,
    /// como <c>ip.addr</c> e <c>tcp.port</c>, emitidos uma vez para a origem e outra para o destino.
    /// </summary>
    public void AddHidden(FieldDefinition field, in FieldValue value, int offset, int length) =>
        Emit(field, value, offset, length);

    /// <summary>Texto explicativo associado a bytes, sem valor de filtro.</summary>
    public void AddText(string label, int offset, int length, string display = "")
    {
        if (BuildsTree)
        {
            AddNode(new NodeBuilder(ProtocolTreeNodeKind.Text, label, display, offset, length, null));
        }
    }

    /// <summary>Aviso de análise. Erros marcam o pacote como malformado; avisos marcam que há avisos.</summary>
    public void AddExpert(ExpertSeverity severity, string message, int offset, int length)
    {
        _flags |= severity switch
        {
            ExpertSeverity.Error => PacketRecordFlags.Malformed,
            ExpertSeverity.Warning => PacketRecordFlags.HasWarnings,
            _ => PacketRecordFlags.None,
        };

        if (BuildsTree)
        {
            var label = severity switch
            {
                ExpertSeverity.Error => "Erro",
                ExpertSeverity.Warning => "Aviso",
                ExpertSeverity.Note => "Observação",
                _ => "Comentário",
            };
            AddNode(new NodeBuilder(ProtocolTreeNodeKind.ExpertInfo, label, message, Math.Max(0, offset), Math.Max(0, length), null, default, severity));
        }
    }

    /// <summary>
    /// Verifica se há <paramref name="needed"/> bytes a partir de <paramref name="offset"/> dentro de
    /// <paramref name="limit"/>; se não houver, registra o aviso de truncamento e retorna falso.
    /// </summary>
    public bool Require(int offset, int needed, int limit, string what)
    {
        var available = Math.Min(limit, Data.Length) - offset;
        if (needed <= available)
        {
            return true;
        }

        // Faltar bytes no fim de um frame capturado parcialmente é consequência do limite de captura (snaplen),
        // não de um pacote malformado: vira aviso, e a mensagem explica a causa.
        var bySnaplen = Frame.IsTruncated && offset + needed > Data.Length;
        var cause = bySnaplen ? " O pacote foi capturado parcialmente (limite de captura, snaplen)." : string.Empty;
        AddExpert(
            bySnaplen ? ExpertSeverity.Warning : ExpertSeverity.Error,
            string.Create(CultureInfo.InvariantCulture, $"{what} truncado: esperados {needed} bytes, disponíveis {Math.Max(0, available)}.{cause}"),
            Math.Clamp(offset, 0, Data.Length),
            Math.Max(0, Math.Min(available, Data.Length - Math.Clamp(offset, 0, Data.Length))));
        return false;
    }

    /// <summary>
    /// Limita <paramref name="length"/> aos bytes efetivamente capturados a partir de <paramref name="offset"/>.
    /// Cabeçalhos declaram tamanhos do pacote original; com snaplen, a captura pode conter menos.
    /// </summary>
    public int ClampToCaptured(int offset, int length) =>
        offset < 0 || offset > Data.Length ? 0 : Math.Min(length, Data.Length - offset);

    public bool Fits(int offset, int length) => offset >= 0 && length >= 0 && offset <= Data.Length - length;

    private void Add(FieldDefinition field, in FieldValue value, int offset, int length, string? display)
    {
        Emit(field, value, offset, length);
        if (BuildsTree)
        {
            AddNode(new NodeBuilder(ProtocolTreeNodeKind.Field, field.DisplayName, display ?? FieldFormatter.Format(field, value), offset, length, field, value));
        }
    }

    private void Emit(FieldDefinition field, in FieldValue value, int offset, int length)
    {
        if (_sink is not null && _interest!.Contains(field))
        {
            _sink.Add(field, value, offset, length);
        }
    }

    private void Push(NodeBuilder node)
    {
        AddNode(node);
        _stack.Add(node);
    }

    private void Pop()
    {
        if (BuildsTree && _stack.Count > 0)
        {
            _stack.RemoveAt(_stack.Count - 1);
        }
    }

    private void AddNode(NodeBuilder node)
    {
        if (_stack.Count > 0)
        {
            _stack[^1].Children.Add(node);
        }
        else
        {
            _roots.Add(node);
        }
    }

    /// <summary>Acrescenta um filho ao nó raiz do frame depois da dissecação (p.ex. a lista de protocolos).</summary>
    internal void AddToFirstRoot(FieldDefinition field, in FieldValue value, string display)
    {
        Emit(field, value, 0, 0);
        if (BuildsTree && _roots.Count > 0)
        {
            _roots[0].Children.Add(new NodeBuilder(ProtocolTreeNodeKind.Generated, field.DisplayName, display, 0, 0, field, value));
        }
    }

    /// <summary>Fecha nós deixados abertos por um dissector interrompido por erro.</summary>
    internal void UnwindTo(int depth)
    {
        while (_stack.Count > depth)
        {
            _stack.RemoveAt(_stack.Count - 1);
        }
    }

    internal int OpenNodes => _stack.Count;

    private sealed class NodeBuilder(
        ProtocolTreeNodeKind kind,
        string label,
        string display,
        int offset,
        int length,
        FieldDefinition? field,
        FieldValue value = default,
        ExpertSeverity severity = ExpertSeverity.None)
    {
        public List<NodeBuilder> Children { get; } = [];

        public int Length { get; set; } = length;

        public ProtocolTreeNode Build() =>
            new(kind, label, display, offset, Length, field, value, severity, Children.Count == 0 ? null : Children.Select(c => c.Build()).ToList());
    }
}
