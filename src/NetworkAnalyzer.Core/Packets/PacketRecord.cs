namespace NetworkAnalyzer.Core.Packets;

/// <summary>
/// Entrada compacta do índice de pacotes. É um <c>struct</c> sem referências para que milhões de
/// registros fiquem em arrays contíguos, sem um objeto por pacote. Bytes e textos de exibição
/// não ficam aqui: os bytes estão no arquivo (spill ou original) e os textos são gerados sob demanda.
/// </summary>
/// <param name="FrameNumber">Número do frame (1-based).</param>
/// <param name="FileOffset">Offset do bloco do pacote no arquivo de armazenamento.</param>
/// <param name="SourceAddressId">Id do endereço de origem na tabela de interning; <c>-1</c> se ausente.</param>
/// <param name="DestinationAddressId">Id do endereço de destino na tabela de interning; <c>-1</c> se ausente.</param>
/// <param name="TopProtocolId">Id do protocolo mais alto decodificado, no registro de protocolos.</param>
/// <param name="ConversationId">Id da conversação de transporte; <c>-1</c> se não houver.</param>
public readonly record struct PacketRecord(
    long FrameNumber,
    long FileOffset,
    PacketTimestamp Timestamp,
    int CapturedLength,
    int OriginalLength,
    ushort InterfaceId,
    LinkType LinkType,
    int SourceAddressId,
    int DestinationAddressId,
    ushort TopProtocolId,
    int ConversationId,
    PacketRecordFlags Flags);

[Flags]
public enum PacketRecordFlags : ushort
{
    None = 0,
    /// <summary>Capturado com snaplen menor que o tamanho real.</summary>
    Truncated = 1 << 0,
    /// <summary>O dissector encontrou dados malformados.</summary>
    Malformed = 1 << 1,
    /// <summary>Há avisos de expert info (retransmissão, checksum inválido etc.).</summary>
    HasWarnings = 1 << 2,
    /// <summary>Marcado pelo usuário.</summary>
    Marked = 1 << 3,
}
