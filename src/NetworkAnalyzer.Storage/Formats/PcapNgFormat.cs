namespace NetworkAnalyzer.Storage.Formats;

/// <summary>Constantes do formato PCAPNG (draft-ietf-opsawg-pcapng).</summary>
internal static class PcapNgFormat
{
    public const uint SectionHeaderBlock = 0x0A0D0D0A;
    public const uint InterfaceDescriptionBlock = 0x00000001;
    public const uint ObsoletePacketBlock = 0x00000002;
    public const uint SimplePacketBlock = 0x00000003;
    public const uint EnhancedPacketBlock = 0x00000006;

    public const uint ByteOrderMagic = 0x1A2B3C4D;
    public const uint ByteOrderMagicSwapped = 0x4D3C2B1A;

    public const ushort OptionEndOfOptions = 0;
    public const ushort OptionShbUserApplication = 4;
    public const ushort OptionIfName = 2;
    public const ushort OptionIfDescription = 3;
    public const ushort OptionIfTsResolution = 9;
    public const ushort OptionIfTsOffset = 14;

    /// <summary>Tamanho do cabeçalho fixo de um EPB antes dos dados: tipo, tamanho, interface, timestamp (2×4), tamanhos (2×4).</summary>
    public const int EnhancedPacketHeaderLength = 28;

    /// <summary>Limite de sanidade para o tamanho de um bloco (evita alocações absurdas com arquivos corrompidos).</summary>
    public const int MaxBlockLength = 64 * 1024 * 1024;

    public static int Pad4(int length) => (length + 3) & ~3;
}
