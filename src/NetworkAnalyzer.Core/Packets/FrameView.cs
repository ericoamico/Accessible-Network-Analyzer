namespace NetworkAnalyzer.Core.Packets;

/// <summary>
/// Visão somente leitura de um frame numerado, sem posse dos bytes.
/// É a entrada dos dissectors e dos gravadores de arquivo.
/// </summary>
/// <param name="FrameNumber">Número sequencial do frame, iniciando em 1, como no Wireshark.</param>
public readonly record struct FrameView(
    long FrameNumber,
    PacketTimestamp Timestamp,
    LinkType LinkType,
    int InterfaceId,
    int OriginalLength,
    ReadOnlyMemory<byte> Data)
{
    public int CapturedLength => Data.Length;

    public bool IsTruncated => OriginalLength > Data.Length;
}
