using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Core.Storage;

namespace NetworkAnalyzer.Storage.Formats;

/// <summary>Leitor do formato PCAP clássico (libpcap), em qualquer ordem de bytes, com timestamps em µs ou ns.</summary>
internal static class PcapReader
{
    public const uint MagicMicroseconds = 0xA1B2C3D4;
    public const uint MagicNanoseconds = 0xA1B23C4D;
    public const int GlobalHeaderLength = 24;
    public const int RecordHeaderLength = 16;

    /// <summary>Limite de sanidade para o tamanho de um registro.</summary>
    public const int MaxRecordLength = 64 * 1024 * 1024;

    public static bool IsPcapMagic(ReadOnlySpan<byte> first4)
    {
        if (first4.Length < 4)
        {
            return false;
        }

        var le = BinaryPrimitives.ReadUInt32LittleEndian(first4);
        var be = BinaryPrimitives.ReadUInt32BigEndian(first4);
        return le is MagicMicroseconds or MagicNanoseconds || be is MagicMicroseconds or MagicNanoseconds;
    }

    public static async IAsyncEnumerable<IndexedFrame> ReadAsync(Stream stream, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var reader = new SequentialReader(stream);
        var header = await reader.ReadExactlyAsync(GlobalHeaderLength, "o cabeçalho PCAP", cancellationToken).ConfigureAwait(false);

        var (bigEndian, unitsPerSecond) = ParseMagic(header.Span[..4]);
        var linkTypeRaw = ReadUInt32(header.Span[20..], bigEndian);
        var linkType = (LinkType)(ushort)(linkTypeRaw & 0xFFFF);

        long frameNumber = 0;
        while (true)
        {
            var recordOffset = reader.Offset;
            var recordHeader = await reader.ReadExactlyOrEndAsync(RecordHeaderLength, "um cabeçalho de pacote", cancellationToken).ConfigureAwait(false);
            if (recordHeader is null)
            {
                yield break;
            }

            var span = recordHeader.Value.Span;
            var seconds = ReadUInt32(span, bigEndian);
            var fraction = ReadUInt32(span[4..], bigEndian);
            var capturedLength = ReadUInt32(span[8..], bigEndian);
            var originalLength = ReadUInt32(span[12..], bigEndian);

            if (capturedLength > MaxRecordLength)
            {
                throw new CaptureFileFormatException(
                    $"Pacote com tamanho capturado inválido ({capturedLength} bytes). O arquivo parece estar corrompido.", recordOffset);
            }

            if (fraction >= unitsPerSecond)
            {
                throw new CaptureFileFormatException(
                    $"Timestamp inválido: fração {fraction} fora do intervalo para a resolução do arquivo.", recordOffset);
            }

            var data = await reader.ReadExactlyAsync((int)capturedLength, "os dados de um pacote", cancellationToken).ConfigureAwait(false);
            frameNumber++;
            var timestamp = PacketTimestamp.FromSecondsAndFraction(seconds, fraction, unitsPerSecond);
            var wireLength = (int)Math.Min(int.MaxValue, Math.Max(originalLength, capturedLength));
            yield return new IndexedFrame(recordOffset, new FrameView(frameNumber, timestamp, linkType, 0, wireLength, data));
        }
    }

    private static (bool BigEndian, long UnitsPerSecond) ParseMagic(ReadOnlySpan<byte> magic)
    {
        var le = BinaryPrimitives.ReadUInt32LittleEndian(magic);
        var be = BinaryPrimitives.ReadUInt32BigEndian(magic);
        return le switch
        {
            MagicMicroseconds => (false, 1_000_000),
            MagicNanoseconds => (false, 1_000_000_000),
            _ => be switch
            {
                MagicMicroseconds => (true, 1_000_000),
                MagicNanoseconds => (true, 1_000_000_000),
                _ => throw new CaptureFileFormatException("Assinatura PCAP não reconhecida.", 0),
            },
        };
    }

    private static uint ReadUInt32(ReadOnlySpan<byte> span, bool bigEndian) =>
        bigEndian ? BinaryPrimitives.ReadUInt32BigEndian(span) : BinaryPrimitives.ReadUInt32LittleEndian(span);
}
