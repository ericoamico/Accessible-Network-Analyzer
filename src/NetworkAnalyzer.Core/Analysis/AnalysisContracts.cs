using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Core.Storage;

namespace NetworkAnalyzer.Core.Analysis;

/// <summary>
/// Agregador incremental (conversações, endpoints, hierarquia, taxas). <see cref="OnPacket"/> é chamado
/// pelo worker de ingestão em uma única thread; <see cref="CreateSnapshot"/> pode ser chamado de qualquer
/// thread e retorna dados imutáveis, consultáveis pela interface sob demanda.
/// </summary>
public interface ICaptureAggregator<out TSnapshot>
{
    void OnPacket(in PacketRecord record, in PacketSummary summary);

    TSnapshot CreateSnapshot();

    void Reset();
}

/// <summary>Sentido dos dados de um fluxo TCP reconstruído.</summary>
public enum StreamDirection : byte
{
    ClientToServer = 0,
    ServerToClient = 1,
}

public enum StreamChunkKind : byte
{
    /// <summary>Bytes efetivamente capturados.</summary>
    Data = 0,
    /// <summary>Lacuna: bytes que existiram no fluxo mas não foram capturados. Nenhum dado é inventado.</summary>
    Gap = 1,
}

/// <summary>Trecho de um fluxo TCP reconstruído.</summary>
/// <param name="StreamOffset">Offset relativo ao número de sequência inicial do sentido.</param>
/// <param name="Length">Tamanho em bytes; para <see cref="StreamChunkKind.Gap"/>, a quantidade de bytes ausentes.</param>
/// <param name="Data">Bytes capturados; vazio para lacunas.</param>
/// <param name="FrameNumbers">Frames que contribuíram para este trecho.</param>
public sealed record TcpStreamChunk(
    StreamDirection Direction,
    long StreamOffset,
    int Length,
    ReadOnlyMemory<byte> Data,
    IReadOnlyList<long> FrameNumbers,
    StreamChunkKind Kind);

/// <summary>Fluxo TCP reconstruído, com os trechos na ordem em que ocorreram na captura.</summary>
public sealed record TcpStream(
    ConversationKey Conversation,
    IReadOnlyList<TcpStreamChunk> Chunks,
    long ClientBytes,
    long ServerBytes,
    long MissingBytes,
    bool CaptureStartedMidStream);

public interface ITcpStreamReassembler
{
    Task<TcpStream> ReassembleAsync(IPacketStore store, ConversationKey conversation, CancellationToken cancellationToken);
}
