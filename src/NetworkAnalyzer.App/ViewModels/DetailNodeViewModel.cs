using CommunityToolkit.Mvvm.ComponentModel;
using NetworkAnalyzer.Core.Decoding;

namespace NetworkAnalyzer.App.ViewModels;

/// <summary>Nó da árvore de detalhes, ligado a um <c>TreeViewItem</c> (expansão e seleção bidirecionais).</summary>
public sealed partial class DetailNodeViewModel : ObservableObject
{
    private readonly PacketDetailsViewModel _owner;
    private bool _isExpanded;
    private bool _isSelected;

    internal DetailNodeViewModel(PacketDetailsViewModel owner, ProtocolTreeNode node, string key, DetailNodeViewModel? parent)
    {
        _owner = owner;
        Node = node;
        Key = key;
        Parent = parent;
    }

    public ProtocolTreeNode Node { get; }

    /// <summary>
    /// Identificador estável do nó entre pacotes (caminho de abreviações, p.ex. <c>ip/ip.flags/ip.flags.df</c>),
    /// usado para lembrar quais nós estavam expandidos e qual estava selecionado.
    /// </summary>
    public string Key { get; }

    public DetailNodeViewModel? Parent { get; }

    public IReadOnlyList<DetailNodeViewModel> Children { get; internal set; } = [];

    /// <summary>Texto exibido e anunciado: "Rótulo: valor".</summary>
    public string AccessibleName => Node.AccessibleName;

    public bool HasChildren => Children.Count > 0;

    public bool IsExpanded
    {
        get => _isExpanded;
        set
        {
            if (SetProperty(ref _isExpanded, value))
            {
                _owner.OnExpansionChanged(this);
            }
        }
    }

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (SetProperty(ref _isSelected, value))
            {
                _owner.OnSelectionChanged(this);
            }
        }
    }

    /// <summary>Define a expansão sem registrar a preferência (usado ao restaurar o estado).</summary>
    internal void RestoreExpansion(bool expanded)
    {
        _isExpanded = expanded;
        OnPropertyChanged(nameof(IsExpanded));
    }

    public IEnumerable<DetailNodeViewModel> SelfAndDescendants()
    {
        yield return this;
        foreach (var child in Children)
        {
            foreach (var node in child.SelfAndDescendants())
            {
                yield return node;
            }
        }
    }

    public override string ToString() => AccessibleName;
}
