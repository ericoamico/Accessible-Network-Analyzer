using System.Collections;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Globalization;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Core.Storage;

namespace NetworkAnalyzer.App.Presentation;

/// <summary>
/// Lista virtual de pacotes sobre um <see cref="IPacketStore"/>: as linhas são criadas apenas quando a lista
/// virtualizada as solicita, e nenhuma cópia dos pacotes é mantida.
/// </summary>
/// <remarks>
/// <para>
/// O crescimento é notificado item a item (<see cref="NotifyCollectionChangedAction.Add"/>), nunca com
/// <see cref="NotifyCollectionChangedAction.Reset"/>, para preservar a seleção, a posição e o foco do leitor de tela.
/// <see cref="GrowTo"/> limita quantos itens são acrescentados por chamada, mantendo a interface responsiva.
/// </para>
/// <para>
/// As linhas são decodificadas sob demanda e guardadas em um cache LRU, de modo que a rolagem e a releitura
/// de linhas próximas não leem o arquivo nem decodificam de novo.
/// </para>
/// <para>Uso exclusivo na thread da interface.</para>
/// </remarks>
public sealed class PacketListCollection : IList, IReadOnlyList<PacketRow>, INotifyCollectionChanged, INotifyPropertyChanged
{
    private static readonly PropertyChangedEventArgs CountChanged = new(nameof(Count));
    private static readonly PropertyChangedEventArgs IndexerChanged = new("Item[]");

    /// <summary>Linhas mantidas no cache: algumas telas de rolagem em cada direção.</summary>
    internal const int CacheCapacity = 4096;

    private readonly PacketRowFactory _factory;
    private readonly LruCache<int, PacketRow> _cache = new(CacheCapacity);
    private IPacketStore? _store;
    private int _count;
    private PacketTimestamp _firstTimestamp;

    public PacketListCollection(PacketRowFactory factory)
    {
        ArgumentNullException.ThrowIfNull(factory);
        _factory = factory;
    }

    public event NotifyCollectionChangedEventHandler? CollectionChanged;

    public event PropertyChangedEventHandler? PropertyChanged;

    /// <summary>Armazenamento exibido; nulo antes da primeira captura.</summary>
    public IPacketStore? Store => _store;

    public int Count => _count;

    /// <summary>Instante do primeiro pacote, origem da coluna Tempo.</summary>
    public PacketTimestamp FirstTimestamp => _firstTimestamp;

    public PacketRowFactory Factory => _factory;

    bool IList.IsFixedSize => false;

    bool IList.IsReadOnly => true;

    bool ICollection.IsSynchronized => false;

    object ICollection.SyncRoot => this;

    public PacketRow this[int index]
    {
        get
        {
            ArgumentOutOfRangeException.ThrowIfNegative(index);
            ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(index, _count);
            if (!_cache.TryGet(index, out var row))
            {
                row = _factory.Create(_store!, index, _firstTimestamp);
                _cache.Set(index, row);
            }

            return row;
        }
    }

    object? IList.this[int index]
    {
        get => this[index];
        set => throw new NotSupportedException();
    }

    /// <summary>Passa a exibir outro armazenamento (nova captura). Única situação em que a lista é reiniciada.</summary>
    public void Reset(IPacketStore? store)
    {
        _store = store;
        _count = 0;
        _cache.Clear();
        _firstTimestamp = default;
        PropertyChanged?.Invoke(this, CountChanged);
        PropertyChanged?.Invoke(this, IndexerChanged);
        CollectionChanged?.Invoke(this, new NotifyCollectionChangedEventArgs(NotifyCollectionChangedAction.Reset));
    }

    /// <summary>Acrescenta até <paramref name="maxItems"/> linhas em direção a <paramref name="target"/>.</summary>
    /// <returns>Quantidade de linhas que ainda faltam para alcançar o alvo.</returns>
    public long GrowTo(long target, int maxItems)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxItems);
        if (_store is null)
        {
            return 0;
        }

        target = Math.Min(Math.Min(target, _store.Count), int.MaxValue);
        if (_count == 0 && target > 0)
        {
            _firstTimestamp = _store.GetRecord(0).Timestamp;
        }

        var added = 0;
        while (_count < target && added < maxItems)
        {
            var index = _count++;
            added++;
            CollectionChanged?.Invoke(this, new NotifyCollectionChangedEventArgs(NotifyCollectionChangedAction.Add, this[index], index));
        }

        if (added > 0)
        {
            PropertyChanged?.Invoke(this, CountChanged);
            PropertyChanged?.Invoke(this, IndexerChanged);
        }

        return target - _count;
    }

    public int IndexOf(object? value) =>
        value is PacketRow row && row.Index >= 0 && row.Index < _count && Equals(this[(int)row.Index], row)
            ? (int)row.Index
            : -1;

    public bool Contains(object? value) => IndexOf(value) >= 0;

    public IEnumerator<PacketRow> GetEnumerator()
    {
        for (var i = 0; i < _count; i++)
        {
            yield return this[i];
        }
    }

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    void ICollection.CopyTo(Array array, int index)
    {
        ArgumentNullException.ThrowIfNull(array);
        for (var i = 0; i < _count; i++)
        {
            array.SetValue(this[i], index + i);
        }
    }

    int IList.Add(object? value) => throw new NotSupportedException();

    void IList.Clear() => throw new NotSupportedException();

    void IList.Insert(int index, object? value) => throw new NotSupportedException();

    void IList.Remove(object? value) => throw new NotSupportedException();

    void IList.RemoveAt(int index) => throw new NotSupportedException();
}
