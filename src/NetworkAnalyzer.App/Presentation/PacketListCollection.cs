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
/// <para>
/// Com um filtro de exibição, a lista mostra apenas os pacotes cujos índices estão em <see cref="SetFilter"/>;
/// <see cref="PacketRow.Index"/> continua sendo o índice no armazenamento, e o cache é indexado por ele, de modo
/// que trocar de filtro não decodifica de novo as linhas já vistas.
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
    private readonly LruCache<long, PacketRow> _cache = new(CacheCapacity);
    private IPacketStore? _store;
    private List<long>? _matches;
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

    /// <summary>Indica se um filtro de exibição está restringindo a lista.</summary>
    public bool IsFiltered => _matches is not null;

    /// <summary>Linhas disponíveis para exibir: os pacotes do armazenamento, ou os que passaram no filtro.</summary>
    public long Available => _matches?.Count ?? _store?.Count ?? 0;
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
            var storeIndex = StoreIndexAt(index);
            if (!_cache.TryGet(storeIndex, out var row))
            {
                row = _factory.Create(_store!, storeIndex, _firstTimestamp);
                _cache.Set(storeIndex, row);
            }

            return row;
        }
    }

    object? IList.this[int index]
    {
        get => this[index];
        set => throw new NotSupportedException();
    }

    /// <summary>
    /// Passa a exibir outro armazenamento (nova captura). Com <paramref name="filtered"/>, começa vazia e só mostra
    /// os pacotes acrescentados por <see cref="AppendMatches"/>.
    /// </summary>
    public void Reset(IPacketStore? store, bool filtered = false)
    {
        _store = store;
        _matches = filtered ? [] : null;
        _count = 0;
        _cache.Clear();
        _firstTimestamp = store is { Count: > 0 } ? store.GetRecord(0).Timestamp : default;
        RaiseReset();
    }

    /// <summary>
    /// Aplica (lista de índices em ordem crescente) ou remove (<c>null</c>) o filtro de exibição. Todas as linhas
    /// disponíveis passam a valer de uma vez; é a única mudança, além da troca de captura, que reinicia a lista.
    /// </summary>
    public void SetFilter(IReadOnlyList<long>? matches)
    {
        if (_store is null)
        {
            _matches = matches is null ? null : [];
            return;
        }

        _matches = matches is null ? null : [.. matches];
        if (_store.Count > 0)
        {
            _firstTimestamp = _store.GetRecord(0).Timestamp;
        }

        _count = (int)Math.Min(Available, int.MaxValue);
        RaiseReset();
    }

    /// <summary>Registra novos pacotes que passaram no filtro; aparecem na lista pelas próximas chamadas a <see cref="GrowTo"/>.</summary>
    public void AppendMatches(IReadOnlyList<long> matches)
    {
        ArgumentNullException.ThrowIfNull(matches);
        if (_matches is null)
        {
            throw new InvalidOperationException("A lista não está filtrada.");
        }

        foreach (var index in matches)
        {
            if (_matches.Count > 0 && index <= _matches[^1])
            {
                throw new ArgumentException("Os índices filtrados precisam ser crescentes.", nameof(matches));
            }

            _matches.Add(index);
        }
    }

    /// <summary>Índice no armazenamento da linha <paramref name="index"/> da lista.</summary>
    public long StoreIndexAt(int index) => _matches is null ? index : _matches[index];

    /// <summary>Linha que exibe o pacote de índice <paramref name="storeIndex"/> no armazenamento, ou -1.</summary>
    public int IndexOfStoreIndex(long storeIndex)
    {
        if (_matches is null)
        {
            return storeIndex >= 0 && storeIndex < _count ? (int)storeIndex : -1;
        }

        var position = _matches.BinarySearch(0, _count, storeIndex, null);
        return position >= 0 ? position : -1;
    }

    /// <summary>
    /// Linha mais próxima do pacote <paramref name="storeIndex"/>: a dele, senão o primeiro pacote exibido depois dele,
    /// senão o último exibido. -1 se a lista está vazia.
    /// </summary>
    public int NearestIndex(long storeIndex)
    {
        if (_count == 0)
        {
            return -1;
        }

        if (_matches is null)
        {
            return (int)Math.Clamp(storeIndex, 0, _count - 1);
        }

        var position = _matches.BinarySearch(0, _count, storeIndex, null);
        return position >= 0 ? position : Math.Min(~position, _count - 1);
    }

    /// <summary>Cópia do mapeamento linha → índice no armazenamento (null sem filtro), para leituras em segundo plano.</summary>
    public long[]? SnapshotIndexMap() => _matches?.GetRange(0, _count).ToArray();

    private void RaiseReset()
    {
        PropertyChanged?.Invoke(this, CountChanged);
        PropertyChanged?.Invoke(this, IndexerChanged);
        CollectionChanged?.Invoke(this, new NotifyCollectionChangedEventArgs(NotifyCollectionChangedAction.Reset));
    }

    /// <summary>
    /// Acrescenta até <paramref name="maxItems"/> linhas em direção a <paramref name="target"/> pacotes do armazenamento
    /// (com filtro, em direção aos pacotes que já passaram nele, e <paramref name="target"/> é ignorado).
    /// </summary>
    /// <returns>Quantidade de linhas que ainda faltam para alcançar o alvo.</returns>
    public long GrowTo(long target, int maxItems)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxItems);
        if (_store is null)
        {
            return 0;
        }

        target = Math.Min(_matches is null ? Math.Min(target, _store.Count) : _matches.Count, int.MaxValue);
        if (_count == 0 && target > 0 && _store.Count > 0)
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
        value is PacketRow row && IndexOfStoreIndex(row.Index) is var index and >= 0 && Equals(this[index], row)
            ? index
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
