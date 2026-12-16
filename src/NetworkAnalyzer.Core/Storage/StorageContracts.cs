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

/// <summary>Armazenamento de pacotes que recebe frames da ingestão (escritor único).</summary>
/// <remarks>
/// Pacotes anexados só ficam visíveis em <see cref="IPacketStore.Count"/> após <see cref="Flush"/>, o que garante
/// que leitores concorrentes nunca vejam um registro cujos bytes ainda não estão no arquivo.
/// </remarks>
public interface IWritablePacketStore : IPacketStore
{
    /// <summary>Anexa o frame e retorna seu registro. Não libera o frame.</summary>
    PacketRecord Append(RawFrame frame);

    /// <summary>Grava os dados pendentes e publica os registros anexados até aqui.</summary>
    void Flush();
}

public interface IPacketStoreFactory
{
    /// <summary>Cria um armazenamento em arquivo temporário (spill PCAPNG) para uma captura ao vivo.</summary>
    /// <param name="sourceName">Nome da origem, gravado nos metadados da interface no arquivo.</param>
    IWritablePacketStore CreateSpillStore(string sourceName);
}

/// <summary>Frame lido de um arquivo, com sua posição para acesso aleatório posterior.</summary>
/// <param name="FileOffset">Offset do bloco ou registro do pacote no arquivo.</param>
/// <param name="Frame">Frame lido. <b>Os bytes são válidos apenas até a próxima iteração</b>; copie-os para retê-los.</param>
public sealed record IndexedFrame(long FileOffset, FrameView Frame);

public interface ICaptureFileReader
{
    /// <summary>Identifica o formato pelos primeiros bytes, sem alterar a posição do fluxo.</summary>
    CaptureFileFormat DetectFormat(Stream stream);

    /// <summary>
    /// Lê os pacotes em sequência, numerando-os a partir de 1. Lança <see cref="CaptureFileFormatException"/>
    /// quando o conteúdo é inválido, depois de entregar todos os pacotes válidos anteriores.
    /// </summary>
    IAsyncEnumerable<IndexedFrame> ReadAsync(Stream stream, CancellationToken cancellationToken);
}

/// <summary>Arquivo de captura inválido ou corrompido.</summary>
/// <param name="offset">Posição no arquivo onde o problema foi encontrado; -1 se desconhecida.</param>
public sealed class CaptureFileFormatException(string message, long offset = -1, Exception? innerException = null)
    : Exception(offset >= 0 ? $"{message} (posição {offset} do arquivo)" : message, innerException)
{
    public long Offset { get; } = offset;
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
