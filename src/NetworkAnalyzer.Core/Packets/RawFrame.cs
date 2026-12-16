using System.Buffers;

namespace NetworkAnalyzer.Core.Packets;

/// <summary>
/// Frame bruto em trânsito no pipeline de captura. É dono de um buffer alugado de
/// <see cref="ArrayPool{T}.Shared"/> e precisa ser liberado (<see cref="Dispose"/>) por quem o consome.
/// </summary>
/// <remarks>
/// O objetivo é ter exatamente uma cópia dos bytes entre o driver e o armazenamento:
/// a thread de captura copia para o buffer alugado; o consumidor grava no armazenamento e devolve o buffer.
/// </remarks>
public sealed class RawFrame : IDisposable
{
    private byte[]? _buffer;
    private readonly int _length;

    private RawFrame(byte[] buffer, int length, PacketTimestamp timestamp, LinkType linkType, int interfaceId, int originalLength)
    {
        _buffer = buffer;
        _length = length;
        Timestamp = timestamp;
        LinkType = linkType;
        InterfaceId = interfaceId;
        OriginalLength = originalLength;
    }

    public PacketTimestamp Timestamp { get; }

    public LinkType LinkType { get; }

    /// <summary>Identificador da interface de origem dentro da sessão ou do arquivo (índice de IDB no PCAPNG).</summary>
    public int InterfaceId { get; }

    /// <summary>Tamanho do pacote no fio. Pode ser maior que <see cref="CapturedLength"/> quando houve corte por snaplen.</summary>
    public int OriginalLength { get; }

    public int CapturedLength => _length;

    /// <summary>Indica que o pacote foi truncado na captura (snaplen menor que o tamanho real).</summary>
    public bool IsTruncated => OriginalLength > _length;

    /// <summary>Bytes capturados. Lança <see cref="ObjectDisposedException"/> após a liberação.</summary>
    public ReadOnlyMemory<byte> Data
    {
        get
        {
            var buffer = _buffer;
            ObjectDisposedException.ThrowIf(buffer is null, this);
            return new ReadOnlyMemory<byte>(buffer, 0, _length);
        }
    }

    public bool IsDisposed => _buffer is null;

    /// <summary>Copia <paramref name="data"/> para um buffer alugado do pool.</summary>
    public static RawFrame Create(ReadOnlySpan<byte> data, PacketTimestamp timestamp, LinkType linkType, int interfaceId = 0, int? originalLength = null)
    {
        var wireLength = originalLength ?? data.Length;
        ArgumentOutOfRangeException.ThrowIfLessThan(wireLength, data.Length, nameof(originalLength));

        var buffer = ArrayPool<byte>.Shared.Rent(Math.Max(data.Length, 1));
        data.CopyTo(buffer);
        return new RawFrame(buffer, data.Length, timestamp, linkType, interfaceId, wireLength);
    }

    /// <summary>Visão imutável, sem cópia, válida enquanto este frame não for liberado.</summary>
    public FrameView AsView(long frameNumber) =>
        new(frameNumber, Timestamp, LinkType, InterfaceId, OriginalLength, Data);

    public void Dispose()
    {
        var buffer = Interlocked.Exchange(ref _buffer, null);
        if (buffer is not null)
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}
