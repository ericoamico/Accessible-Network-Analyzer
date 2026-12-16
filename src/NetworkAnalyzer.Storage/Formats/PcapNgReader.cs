using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Core.Storage;

namespace NetworkAnalyzer.Storage.Formats;

/// <summary>
/// Leitor sequencial de PCAPNG: várias seções (inclusive com ordens de bytes diferentes), várias interfaces,
/// <c>if_tsresol</c>, <c>if_tsoffset</c>, Enhanced, Simple e Obsolete Packet Blocks. Blocos desconhecidos são ignorados.
/// </summary>
internal static class PcapNgReader
{
    private sealed record InterfaceInfo(LinkType LinkType, uint SnapLength, ulong UnitsPerSecond, long OffsetSeconds);

    public static bool IsPcapNgMagic(ReadOnlySpan<byte> first4) =>
        first4.Length >= 4 && BinaryPrimitives.ReadUInt32LittleEndian(first4) == PcapNgFormat.SectionHeaderBlock;

    public static async IAsyncEnumerable<IndexedFrame> ReadAsync(Stream stream, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var reader = new SequentialReader(stream);
        var interfaces = new List<InterfaceInfo>();
        var bigEndian = false;
        var sawSection = false;
        long frameNumber = 0;

        while (true)
        {
            var blockOffset = reader.Offset;
            var head = await reader.ReadExactlyOrEndAsync(8, "um cabeçalho de bloco", cancellationToken).ConfigureAwait(false);
            if (head is null)
            {
                if (!sawSection)
                {
                    throw new CaptureFileFormatException("Arquivo PCAPNG vazio.", 0);
                }

                yield break;
            }

            var rawType = BinaryPrimitives.ReadUInt32LittleEndian(head.Value.Span);
            uint totalLength;
            Memory<byte> body;

            if (rawType == PcapNgFormat.SectionHeaderBlock)
            {
                // A ordem de bytes da seção é definida pelo byte-order magic, que vem logo após o tamanho.
                var lengthBytes = BinaryPrimitives.ReadUInt32LittleEndian(head.Value.Span[4..]);
                var bom = await reader.ReadExactlyAsync(4, "o byte-order magic", cancellationToken).ConfigureAwait(false);
                var magic = BinaryPrimitives.ReadUInt32LittleEndian(bom.Span);
                bigEndian = magic switch
                {
                    PcapNgFormat.ByteOrderMagic => false,
                    PcapNgFormat.ByteOrderMagicSwapped => true,
                    _ => throw new CaptureFileFormatException("Byte-order magic inválido no Section Header Block.", blockOffset),
                };

                totalLength = bigEndian ? BinaryPrimitives.ReverseEndianness(lengthBytes) : lengthBytes;
                ValidateLength(totalLength, minimum: 28, blockOffset);
                body = await reader.ReadExactlyAsync((int)totalLength - 12, "o Section Header Block", cancellationToken).ConfigureAwait(false);
                ValidateTrailer(body.Span, totalLength, bigEndian, blockOffset);
                interfaces.Clear();
                sawSection = true;
                continue;
            }

            if (!sawSection)
            {
                throw new CaptureFileFormatException("O arquivo PCAPNG não começa com um Section Header Block.", blockOffset);
            }

            var type = U32(head.Value.Span, bigEndian);
            totalLength = U32(head.Value.Span[4..], bigEndian);
            ValidateLength(totalLength, minimum: 12, blockOffset);
            body = await reader.ReadExactlyAsync((int)totalLength - 8, "o conteúdo de um bloco", cancellationToken).ConfigureAwait(false);
            ValidateTrailer(body.Span, totalLength, bigEndian, blockOffset);
            var content = body[..^4];

            switch (type)
            {
                case PcapNgFormat.InterfaceDescriptionBlock:
                    interfaces.Add(ParseInterface(content.Span, bigEndian, blockOffset));
                    break;

                case PcapNgFormat.EnhancedPacketBlock:
                {
                    var span = content.Span;
                    if (span.Length < 20)
                    {
                        throw new CaptureFileFormatException("Enhanced Packet Block curto demais.", blockOffset);
                    }

                    var interfaceId = (int)U32(span, bigEndian);
                    var iface = GetInterface(interfaces, interfaceId, blockOffset);
                    var units = ((ulong)U32(span[4..], bigEndian) << 32) | U32(span[8..], bigEndian);
                    var captured = U32(span[12..], bigEndian);
                    var original = U32(span[16..], bigEndian);
                    if (captured > span.Length - 20)
                    {
                        throw new CaptureFileFormatException(
                            $"Tamanho capturado ({captured} bytes) maior que o espaço disponível no bloco.", blockOffset);
                    }

                    frameNumber++;
                    yield return new IndexedFrame(blockOffset, new FrameView(
                        frameNumber,
                        ToTimestamp(units, iface),
                        iface.LinkType,
                        interfaceId,
                        (int)Math.Min(int.MaxValue, Math.Max(original, captured)),
                        content.Slice(20, (int)captured)));
                    break;
                }

                case PcapNgFormat.SimplePacketBlock:
                {
                    var span = content.Span;
                    if (span.Length < 4)
                    {
                        throw new CaptureFileFormatException("Simple Packet Block curto demais.", blockOffset);
                    }

                    var iface = GetInterface(interfaces, 0, blockOffset);
                    var original = U32(span, bigEndian);
                    var available = (uint)(span.Length - 4);
                    var captured = Math.Min(original, available);
                    if (iface.SnapLength > 0)
                    {
                        captured = Math.Min(captured, iface.SnapLength);
                    }

                    frameNumber++;
                    // SPB não tem timestamp: o instante é desconhecido e fica como zero (época Unix).
                    yield return new IndexedFrame(blockOffset, new FrameView(
                        frameNumber, PacketTimestamp.Zero, iface.LinkType, 0, (int)Math.Min(int.MaxValue, original), content.Slice(4, (int)captured)));
                    break;
                }

                case PcapNgFormat.ObsoletePacketBlock:
                {
                    var span = content.Span;
                    if (span.Length < 20)
                    {
                        throw new CaptureFileFormatException("Packet Block curto demais.", blockOffset);
                    }

                    var interfaceId = bigEndian ? BinaryPrimitives.ReadUInt16BigEndian(span) : BinaryPrimitives.ReadUInt16LittleEndian(span);
                    var iface = GetInterface(interfaces, interfaceId, blockOffset);
                    var units = ((ulong)U32(span[4..], bigEndian) << 32) | U32(span[8..], bigEndian);
                    var captured = U32(span[12..], bigEndian);
                    var original = U32(span[16..], bigEndian);
                    if (captured > span.Length - 20)
                    {
                        throw new CaptureFileFormatException("Tamanho capturado maior que o espaço disponível no bloco.", blockOffset);
                    }

                    frameNumber++;
                    yield return new IndexedFrame(blockOffset, new FrameView(
                        frameNumber, ToTimestamp(units, iface), iface.LinkType, interfaceId,
                        (int)Math.Min(int.MaxValue, Math.Max(original, captured)), content.Slice(20, (int)captured)));
                    break;
                }

                default:
                    // Blocos não usados para pacotes (estatísticas, resolução de nomes, comentários etc.) são ignorados.
                    break;
            }
        }
    }

    private static InterfaceInfo ParseInterface(ReadOnlySpan<byte> span, bool bigEndian, long blockOffset)
    {
        if (span.Length < 8)
        {
            throw new CaptureFileFormatException("Interface Description Block curto demais.", blockOffset);
        }

        var linkType = (LinkType)(bigEndian ? BinaryPrimitives.ReadUInt16BigEndian(span) : BinaryPrimitives.ReadUInt16LittleEndian(span));
        var snapLength = U32(span[4..], bigEndian);
        ulong unitsPerSecond = 1_000_000;
        long offsetSeconds = 0;

        var options = span[8..];
        while (options.Length >= 4)
        {
            var code = bigEndian ? BinaryPrimitives.ReadUInt16BigEndian(options) : BinaryPrimitives.ReadUInt16LittleEndian(options);
            var length = bigEndian ? BinaryPrimitives.ReadUInt16BigEndian(options[2..]) : BinaryPrimitives.ReadUInt16LittleEndian(options[2..]);
            if (code == PcapNgFormat.OptionEndOfOptions)
            {
                break;
            }

            if (4 + length > options.Length)
            {
                throw new CaptureFileFormatException("Opção de interface ultrapassa o fim do bloco.", blockOffset);
            }

            var value = options.Slice(4, length);
            if (code == PcapNgFormat.OptionIfTsResolution && length >= 1)
            {
                unitsPerSecond = ParseResolution(value[0], blockOffset);
            }
            else if (code == PcapNgFormat.OptionIfTsOffset && length >= 8)
            {
                offsetSeconds = bigEndian ? BinaryPrimitives.ReadInt64BigEndian(value) : BinaryPrimitives.ReadInt64LittleEndian(value);
            }

            var advance = 4 + PcapNgFormat.Pad4(length);
            options = advance <= options.Length ? options[advance..] : [];
        }

        return new InterfaceInfo(linkType, snapLength, unitsPerSecond, offsetSeconds);
    }

    /// <summary>Bit mais significativo 0: resolução 10^-v; 1: resolução 2^-v.</summary>
    private static ulong ParseResolution(byte value, long blockOffset)
    {
        var exponent = value & 0x7F;
        var isPowerOfTwo = (value & 0x80) != 0;
        if ((isPowerOfTwo && exponent > 63) || (!isPowerOfTwo && exponent > 19))
        {
            throw new CaptureFileFormatException($"Resolução de timestamp não suportada (if_tsresol = 0x{value:X2}).", blockOffset);
        }

        if (isPowerOfTwo)
        {
            return 1UL << exponent;
        }

        ulong result = 1;
        for (var i = 0; i < exponent; i++)
        {
            result *= 10;
        }

        return result;
    }

    private static PacketTimestamp ToTimestamp(ulong units, InterfaceInfo iface)
    {
        var seconds = units / iface.UnitsPerSecond;
        var fraction = units % iface.UnitsPerSecond;
        var nanos = (long)((UInt128)fraction * 1_000_000_000UL / iface.UnitsPerSecond);
        return new PacketTimestamp(checked(((long)seconds + iface.OffsetSeconds) * 1_000_000_000L + nanos));
    }

    private static InterfaceInfo GetInterface(List<InterfaceInfo> interfaces, int id, long blockOffset) =>
        id >= 0 && id < interfaces.Count
            ? interfaces[id]
            : throw new CaptureFileFormatException($"Pacote referencia a interface {id}, que não foi descrita no arquivo.", blockOffset);

    private static void ValidateLength(uint totalLength, uint minimum, long blockOffset)
    {
        if (totalLength < minimum || totalLength % 4 != 0 || totalLength > PcapNgFormat.MaxBlockLength)
        {
            throw new CaptureFileFormatException($"Tamanho de bloco inválido ({totalLength} bytes). O arquivo parece estar corrompido.", blockOffset);
        }
    }

    private static void ValidateTrailer(ReadOnlySpan<byte> bodyIncludingTrailer, uint totalLength, bool bigEndian, long blockOffset)
    {
        var trailer = U32(bodyIncludingTrailer[^4..], bigEndian);
        if (trailer != totalLength)
        {
            throw new CaptureFileFormatException(
                $"Tamanho final do bloco ({trailer}) difere do inicial ({totalLength}). O arquivo parece estar corrompido.", blockOffset);
        }
    }

    private static uint U32(ReadOnlySpan<byte> span, bool bigEndian) =>
        bigEndian ? BinaryPrimitives.ReadUInt32BigEndian(span) : BinaryPrimitives.ReadUInt32LittleEndian(span);
}
