using NetworkAnalyzer.Core.Common;
using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.Core.Storage;

public enum CaptureFileFormat
{
    Unknown,
    /// <summary>PCAP clássico (libpcap), com timestamps em micro ou nanossegundos.</summary>
    Pcap,
    PcapNg,
}

/// <summary>
/// Armazenamento de pacotes de uma captura: bytes em arquivo (spill temporário ou arquivo aberto) e
/// índice compacto em memória. Leituras podem ocorrer em paralelo com a escrita da ingestão.
/// </summary>
public interface IPacketStore : IAsyncDisposable
{
    long Count { get; }

    /// <summary>Registro do pacote no índice (0-based; o número do frame é <c>index + 1</c>).</summary>
    PacketRecord GetRecord(long index);

    /// <summary>Lê os bytes capturados do pacote em <paramref name="destination"/> e retorna a quantidade lida.</summary>
    int ReadFrame(long index, Span<byte> destination);
}

/// <summary>Frame lido de um arquivo, com sua posição para acesso aleatório posterior.</summary>
public sealed record IndexedFrame(long FileOffset, FrameView Frame);

public interface ICaptureFileReader
{
    CaptureFileFormat DetectFormat(Stream stream);

    IAsyncEnumerable<IndexedFrame> ReadAsync(Stream stream, CancellationToken cancellationToken);
}

public interface ICaptureFileWriter
{
    Task WriteAsync(
        Stream output,
        CaptureFileFormat format,
        IAsyncEnumerable<FrameView> frames,
        IProgress<OperationProgress>? progress,
        CancellationToken cancellationToken);
}

public enum ExportFormat
{
    Csv,
    Json,
}

/// <summary>Coluna exportável: título legível e função que produz o valor textual de uma linha.</summary>
public sealed record ExportColumn<T>(string Header, Func<T, string> Value);

/// <summary>Exportação tabular (lista de pacotes, conversações, endpoints) para CSV ou JSON.</summary>
public interface ITabularExporter
{
    Task ExportAsync<T>(
        Stream output,
        ExportFormat format,
        IReadOnlyList<ExportColumn<T>> columns,
        IAsyncEnumerable<T> rows,
        CancellationToken cancellationToken);
}
