using NetworkAnalyzer.Core.Storage;

namespace NetworkAnalyzer.Storage.Formats;

/// <summary>Leitor de arquivos PCAP e PCAPNG com detecção automática de formato.</summary>
public sealed class CaptureFileReader : ICaptureFileReader
{
    public CaptureFileFormat DetectFormat(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanSeek)
        {
            throw new ArgumentException("A detecção de formato requer um fluxo com posicionamento (seek).", nameof(stream));
        }

        var start = stream.Position;
        Span<byte> magic = stackalloc byte[4];
        var read = stream.ReadAtLeast(magic, 4, throwOnEndOfStream: false);
        stream.Position = start;
        if (read < 4)
        {
            return CaptureFileFormat.Unknown;
        }

        if (PcapNgReader.IsPcapNgMagic(magic))
        {
            return CaptureFileFormat.PcapNg;
        }

        return PcapReader.IsPcapMagic(magic) ? CaptureFileFormat.Pcap : CaptureFileFormat.Unknown;
    }

    public IAsyncEnumerable<IndexedFrame> ReadAsync(Stream stream, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        return DetectFormat(stream) switch
        {
            CaptureFileFormat.Pcap => PcapReader.ReadAsync(stream, cancellationToken),
            CaptureFileFormat.PcapNg => PcapNgReader.ReadAsync(stream, cancellationToken),
            _ => throw new CaptureFileFormatException("O arquivo não é uma captura PCAP nem PCAPNG reconhecida.", 0),
        };
    }
}
