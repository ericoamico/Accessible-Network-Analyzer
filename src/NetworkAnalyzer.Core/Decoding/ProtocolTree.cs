namespace NetworkAnalyzer.Core.Decoding;

/// <summary>Natureza de um nó da árvore de detalhes.</summary>
public enum ProtocolTreeNodeKind : byte
{
    /// <summary>Cabeçalho de protocolo (p.ex. "Internet Protocol Version 4").</summary>
    Protocol,
    /// <summary>Campo lido diretamente dos bytes.</summary>
    Field,
    /// <summary>Valor calculado pelo analisador (p.ex. checksum verificado). Exibido entre colchetes, como no Wireshark.</summary>
    Generated,
    /// <summary>Texto explicativo sem valor de filtro.</summary>
    Text,
    /// <summary>Aviso ou erro de análise (pacote malformado, truncado, retransmissão etc.).</summary>
    ExpertInfo,
}

public enum ExpertSeverity : byte
{
    None,
    Comment,
    Chat,
    Note,
    Warning,
    Error,
}

/// <summary>
/// Nó da árvore hierárquica de protocolos de um pacote. Carrega rótulo, valor formatado e valor bruto,
/// além da posição no frame para associação com a visualização hexadecimal.
/// </summary>
public sealed class ProtocolTreeNode
{
    public ProtocolTreeNode(
        ProtocolTreeNodeKind kind,
        string label,
        string displayValue,
        int offset,
        int length,
        FieldDefinition? field = null,
        FieldValue value = default,
        ExpertSeverity severity = ExpertSeverity.None,
        IReadOnlyList<ProtocolTreeNode>? children = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(label);
        ArgumentNullException.ThrowIfNull(displayValue);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        if (kind is ProtocolTreeNodeKind.Field or ProtocolTreeNodeKind.Protocol && field is null)
        {
            throw new ArgumentException($"Nós do tipo {kind} precisam de uma definição de campo.", nameof(field));
        }

        Kind = kind;
        Label = label;
        DisplayValue = displayValue;
        Offset = offset;
        Length = length;
        Field = field;
        Value = value;
        Severity = severity;
        Children = children ?? [];
    }

    public ProtocolTreeNodeKind Kind { get; }

    /// <summary>Rótulo legível, p.ex. "Porta de origem".</summary>
    public string Label { get; }

    /// <summary>Valor formatado para leitura, p.ex. "443 (https)". Vazio para nós sem valor.</summary>
    public string DisplayValue { get; }

    /// <summary>Offset do primeiro byte no frame.</summary>
    public int Offset { get; }

    /// <summary>Quantidade de bytes cobertos; 0 quando o nó não corresponde a bytes (valores gerados, textos).</summary>
    public int Length { get; }

    public FieldDefinition? Field { get; }

    public FieldValue Value { get; }

    public ExpertSeverity Severity { get; }

    public IReadOnlyList<ProtocolTreeNode> Children { get; }

    public bool HasByteRange => Length > 0;

    /// <summary>
    /// Texto anunciado pelo leitor de tela: "Rótulo: valor" quando há valor, ou apenas o rótulo.
    /// Valores gerados são marcados entre colchetes.
    /// </summary>
    public string AccessibleName
    {
        get
        {
            var text = DisplayValue.Length == 0 ? Label : $"{Label}: {DisplayValue}";
            return Kind == ProtocolTreeNodeKind.Generated ? $"[{text}]" : text;
        }
    }

    public bool Covers(int byteOffset) => HasByteRange && byteOffset >= Offset && byteOffset < Offset + Length;

    public override string ToString() => AccessibleName;
}

/// <summary>Árvore de detalhes de um pacote.</summary>
public sealed class ProtocolTree
{
    public ProtocolTree(long frameNumber, int frameLength, IReadOnlyList<ProtocolTreeNode> roots)
    {
        ArgumentNullException.ThrowIfNull(roots);
        FrameNumber = frameNumber;
        FrameLength = frameLength;
        Roots = roots;
    }

    public long FrameNumber { get; }

    public int FrameLength { get; }

    public IReadOnlyList<ProtocolTreeNode> Roots { get; }

    /// <summary>
    /// Nó mais específico (mais profundo e, em empate, de menor extensão) que cobre o byte informado.
    /// Usado para anunciar o campo correspondente à posição atual na visualização hexadecimal.
    /// </summary>
    public ProtocolTreeNode? FindDeepestNodeAt(int byteOffset)
    {
        ProtocolTreeNode? best = null;
        var bestDepth = -1;
        Visit(Roots, 0);
        return best;

        void Visit(IReadOnlyList<ProtocolTreeNode> nodes, int depth)
        {
            foreach (var node in nodes)
            {
                if (node.Covers(byteOffset)
                    && (depth > bestDepth || (depth == bestDepth && node.Length < best!.Length)))
                {
                    best = node;
                    bestDepth = depth;
                }

                // Filhos podem cobrir bytes mesmo quando o pai é um agrupador sem intervalo próprio.
                if (node.Children.Count > 0 && (node.Covers(byteOffset) || !node.HasByteRange))
                {
                    Visit(node.Children, depth + 1);
                }
            }
        }
    }

    /// <summary>Caminho de nós da raiz até <paramref name="target"/> (inclusive), ou vazio se não pertencer à árvore.</summary>
    public IReadOnlyList<ProtocolTreeNode> GetPathTo(ProtocolTreeNode target)
    {
        ArgumentNullException.ThrowIfNull(target);
        var path = new List<ProtocolTreeNode>();
        return Find(Roots) ? path : [];

        bool Find(IReadOnlyList<ProtocolTreeNode> nodes)
        {
            foreach (var node in nodes)
            {
                path.Add(node);
                if (ReferenceEquals(node, target) || Find(node.Children))
                {
                    return true;
                }

                path.RemoveAt(path.Count - 1);
            }

            return false;
        }
    }
}
