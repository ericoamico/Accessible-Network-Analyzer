using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.Storage.PacketStore;

/// <summary>
/// Índice de pacotes em blocos de tamanho fixo: sem objetos por pacote e sem cópias ao crescer.
/// Um único escritor pode anexar enquanto vários leitores consultam índices já publicados.
/// </summary>
/// <remarks>
/// O vetor de blocos tem tamanho fixo (não é realocado), então leitores nunca observam uma realocação.
/// A publicação de novos itens é responsabilidade do chamador (contador com barreira de memória).
/// </remarks>
internal sealed class PacketIndex
{
    internal const int ChunkBits = 16;
    internal const int ChunkSize = 1 << ChunkBits;
    internal const int ChunkMask = ChunkSize - 1;
    internal const int MaxChunks = 1 << 16;

    private readonly PacketRecord[]?[] _chunks = new PacketRecord[]?[MaxChunks];
    private long _count;

    /// <summary>Capacidade máxima: 2^32 pacotes.</summary>
    public static long Capacity => (long)MaxChunks * ChunkSize;

    /// <summary>Quantidade de itens escritos (inclusive ainda não publicados). Lido apenas pelo escritor.</summary>
    public long Count => _count;

    public void Add(in PacketRecord record)
    {
        var index = _count;
        if (index >= Capacity)
        {
            throw new InvalidOperationException("Capacidade máxima do índice de pacotes atingida.");
        }

        var chunkIndex = (int)(index >> ChunkBits);
        var chunk = _chunks[chunkIndex];
        if (chunk is null)
        {
            chunk = new PacketRecord[ChunkSize];
            Volatile.Write(ref _chunks[chunkIndex], chunk);
        }

        chunk[(int)(index & ChunkMask)] = record;
        _count = index + 1;
    }

    /// <summary>Lê um item. O chamador garante que <paramref name="index"/> já foi publicado.</summary>
    public PacketRecord Get(long index)
    {
        var chunk = Volatile.Read(ref _chunks[(int)(index >> ChunkBits)])
            ?? throw new ArgumentOutOfRangeException(nameof(index));
        return chunk[(int)(index & ChunkMask)];
    }

    /// <summary>Memória aproximada ocupada pelos blocos alocados, em bytes.</summary>
    public long ApproximateMemoryBytes
    {
        get
        {
            var chunks = (_count + ChunkSize - 1) >> ChunkBits;
            return chunks * ChunkSize * System.Runtime.CompilerServices.Unsafe.SizeOf<PacketRecord>();
        }
    }
}
