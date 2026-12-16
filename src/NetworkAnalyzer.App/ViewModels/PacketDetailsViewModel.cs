using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using NetworkAnalyzer.App.Presentation;
using NetworkAnalyzer.Core.Decoding;

namespace NetworkAnalyzer.App.ViewModels;

/// <summary>
/// Árvore de detalhes e visualização hexadecimal do pacote selecionado, com a associação entre bytes e campos.
/// </summary>
/// <remarks>
/// <para>
/// Ao trocar de pacote, os nós que o usuário tinha expandido continuam expandidos e o campo selecionado continua
/// selecionado (se existir no novo pacote). Assim é possível comparar o mesmo campo pacote a pacote.
/// </para>
/// <para>
/// A seleção de um nó pede à View que destaque seus bytes no hexadecimal (sem mover o foco). O movimento do cursor
/// no hexadecimal seleciona, em silêncio, o campo mais específico daquele byte; Ctrl+Shift+B o anuncia.
/// </para>
/// </remarks>
public sealed partial class PacketDetailsViewModel : ObservableObject
{
    public const string NoPacketText = "Nenhum pacote selecionado.";

    private readonly HashSet<string> _expandedKeys = new(StringComparer.Ordinal);
    private readonly Dictionary<ProtocolTreeNode, DetailNodeViewModel> _byNode = new(ReferenceEqualityComparer.Instance);
    private readonly CultureInfo _culture;
    private string? _preferredSelectionKey;
    private bool _loading;
    private bool _selectingFromHex;

    [ObservableProperty]
    private IReadOnlyList<DetailNodeViewModel> _roots = [];

    [ObservableProperty]
    private HexDump _hex = HexDump.Empty;

    [ObservableProperty]
    private DetailNodeViewModel? _selectedNode;

    [ObservableProperty]
    private string _helpText = NoPacketText;

    [ObservableProperty]
    private string _hexHelpText = NoPacketText;

    public PacketDetailsViewModel(CultureInfo culture)
    {
        ArgumentNullException.ThrowIfNull(culture);
        _culture = culture;
    }

    /// <summary>Pede à View que selecione este trecho do texto hexadecimal (início e tamanho no texto).</summary>
    public event EventHandler<(int Start, int Length)>? HexSelectionRequested;

    public ProtocolTree? Tree { get; private set; }

    public PacketRow? Row { get; private set; }

    /// <summary>Byte de referência para Ctrl+Shift+B: o do cursor no hexadecimal ou o início do campo selecionado.</summary>
    public int CurrentByte { get; private set; } = -1;

    public IReadOnlyCollection<string> ExpandedKeys => _expandedKeys;

    public void Load(PacketRow row, ProtocolTree tree, ReadOnlySpan<byte> bytes)
    {
        ArgumentNullException.ThrowIfNull(row);
        ArgumentNullException.ThrowIfNull(tree);
        _loading = true;
        try
        {
            _byNode.Clear();
            Row = row;
            Tree = tree;
            Hex = HexDump.Create(bytes);
            CurrentByte = -1;
            SelectedNode = null;
            Roots = Build(tree.Roots, parent: null, parentKey: string.Empty);
            HelpText = $"Detalhes do pacote {row.Number.ToString("N0", _culture)}: {row.Protocol}. " +
                "Shift+seta direita expande todos os subnós; Shift+seta esquerda os recolhe.";
            HexHelpText = $"Bytes do pacote {row.Number.ToString("N0", _culture)}, 16 por linha. " +
                "Mover o cursor seleciona o campo correspondente na árvore; Ctrl+Shift+B lê o byte e o campo.";
        }
        finally
        {
            _loading = false;
        }

        // Restaura o campo que estava selecionado no pacote anterior, se ele existir neste.
        if (_preferredSelectionKey is not null && AllNodes().FirstOrDefault(n => n.Key == _preferredSelectionKey) is { } match)
        {
            Reveal(match);
            match.IsSelected = true;
        }
    }

    public void Clear()
    {
        _byNode.Clear();
        Row = null;
        Tree = null;
        Hex = HexDump.Empty;
        CurrentByte = -1;
        SelectedNode = null;
        Roots = [];
        HelpText = NoPacketText;
        HexHelpText = NoPacketText;
    }

    public IEnumerable<DetailNodeViewModel> AllNodes() => Roots.SelectMany(r => r.SelfAndDescendants());

    /// <summary>Expande o nó e todos os seus descendentes (Shift+seta direita).</summary>
    public void ExpandSubtree(DetailNodeViewModel node)
    {
        ArgumentNullException.ThrowIfNull(node);
        foreach (var item in node.SelfAndDescendants().Where(n => n.HasChildren))
        {
            item.IsExpanded = true;
        }
    }

    /// <summary>Recolhe o nó e todos os seus descendentes (Shift+seta esquerda).</summary>
    public void CollapseSubtree(DetailNodeViewModel node)
    {
        ArgumentNullException.ThrowIfNull(node);
        foreach (var item in node.SelfAndDescendants().Where(n => n.HasChildren))
        {
            item.IsExpanded = false;
        }
    }

    /// <summary>
    /// O cursor do hexadecimal foi movido pelo usuário: seleciona o campo mais específico do byte, sem anunciar
    /// e sem devolver a seleção ao hexadecimal.
    /// </summary>
    public void OnHexCaretMoved(int byteOffset)
    {
        if (Tree is null || byteOffset < 0 || byteOffset >= Hex.Length)
        {
            return;
        }

        CurrentByte = byteOffset;
        if (Tree.FindDeepestNodeAt(byteOffset) is { } node && _byNode.TryGetValue(node, out var viewModel) && !viewModel.IsSelected)
        {
            _selectingFromHex = true;
            try
            {
                Reveal(viewModel);
                viewModel.IsSelected = true;
            }
            finally
            {
                _selectingFromHex = false;
            }
        }
    }

    /// <summary>Texto de Ctrl+Shift+B: posição, valor do byte e campo a que pertence.</summary>
    public string DescribeCurrentByte()
    {
        if (Tree is null || Hex.Length == 0)
        {
            return NoPacketText;
        }

        if (CurrentByte < 0)
        {
            return "Nenhum byte selecionado. Mova o cursor no hexadecimal ou selecione um campo na árvore.";
        }

        var value = Hex.Bytes[CurrentByte];
        var character = value is >= 0x20 and < 0x7f ? $", caractere {(char)value}" : string.Empty;
        var position = $"Byte {(CurrentByte + 1).ToString("N0", _culture)} de {Hex.Length.ToString("N0", _culture)}, " +
            $"deslocamento 0x{CurrentByte.ToString("x4", CultureInfo.InvariantCulture)}: " +
            $"valor 0x{value.ToString("x2", CultureInfo.InvariantCulture)}, {value.ToString(CultureInfo.InvariantCulture)} decimal{character}.";
        var node = Tree.FindDeepestNodeAt(CurrentByte);
        return node is null ? $"{position} Nenhum campo decodificado neste byte." : $"{position} Campo: {node.AccessibleName}.";
    }

    internal void OnExpansionChanged(DetailNodeViewModel node)
    {
        if (_loading)
        {
            return;
        }

        if (node.IsExpanded)
        {
            _expandedKeys.Add(node.Key);
        }
        else
        {
            _expandedKeys.Remove(node.Key);
        }
    }

    internal void OnSelectionChanged(DetailNodeViewModel node)
    {
        if (!node.IsSelected)
        {
            if (ReferenceEquals(SelectedNode, node))
            {
                SelectedNode = null;
            }

            return;
        }

        if (SelectedNode is { } previous && !ReferenceEquals(previous, node))
        {
            previous.IsSelected = false;
        }

        SelectedNode = node;
        _preferredSelectionKey = node.Key;
        if (_selectingFromHex)
        {
            return;
        }

        if (node.Node.HasByteRange)
        {
            CurrentByte = node.Node.Offset;
            var range = Hex.TextRangeOfBytes(node.Node.Offset, node.Node.Length);
            HexSelectionRequested?.Invoke(this, range);
        }
    }

    // Expande os ancestrais para que o item exista na árvore visual e possa ser selecionado.
    private static void Reveal(DetailNodeViewModel node)
    {
        for (var parent = node.Parent; parent is not null; parent = parent.Parent)
        {
            parent.IsExpanded = true;
        }
    }

    private List<DetailNodeViewModel> Build(IReadOnlyList<ProtocolTreeNode> nodes, DetailNodeViewModel? parent, string parentKey)
    {
        var result = new List<DetailNodeViewModel>(nodes.Count);
        var seen = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var node in nodes)
        {
            var segment = node.Field?.Abbreviation ?? node.Label;
            var occurrence = seen.TryGetValue(segment, out var count) ? count : 0;
            seen[segment] = occurrence + 1;
            var key = (parentKey.Length == 0 ? segment : $"{parentKey}/{segment}") +
                (occurrence == 0 ? string.Empty : $"#{occurrence.ToString(CultureInfo.InvariantCulture)}");

            var viewModel = new DetailNodeViewModel(this, node, key, parent);
            viewModel.Children = Build(node.Children, viewModel, key);
            if (viewModel.HasChildren && _expandedKeys.Contains(key))
            {
                viewModel.RestoreExpansion(true);
            }

            _byNode[node] = viewModel;
            result.Add(viewModel);
        }

        return result;
    }
}
