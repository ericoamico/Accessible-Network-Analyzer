using System.Globalization;
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Core.Storage;

namespace NetworkAnalyzer.App.Presentation;

/// <summary>Lê os bytes de um pacote do armazenamento e monta a linha da lista (decodificação sob demanda).</summary>
/// <remarks>Segura para uso concorrente (a pesquisa usa em segundo plano).</remarks>
public sealed class PacketRowFactory
{
    private readonly IPacketDissector _dissector;
    private readonly CultureInfo _culture;

    public PacketRowFactory(IPacketDissector dissector, CultureInfo culture)
    {
        ArgumentNullException.ThrowIfNull(dissector);
        ArgumentNullException.ThrowIfNull(culture);
        _dissector = dissector;
        _culture = culture;
    }

    public IPacketDissector Dissector => _dissector;

    public CultureInfo Culture => _culture;

    public PacketRow Create(IPacketStore store, long index, PacketTimestamp firstTimestamp)
    {
        ArgumentNullException.ThrowIfNull(store);
        var record = store.GetRecord(index);
        if (!FrameLoader.TryLoad(store, index, record, out var frame, out var error))
        {
            return PacketRow.Unavailable(index, record, firstTimestamp, error, _culture);
        }

        return PacketRow.Create(index, record, _dissector.Describe(frame), firstTimestamp, _culture);
    }
}

/// <summary>Reconstrói o <see cref="FrameView"/> de um pacote do armazenamento.</summary>
public static class FrameLoader
{
    public static bool TryLoad(IPacketStore store, long index, in PacketRecord record, out FrameView frame, out string error)
    {
        ArgumentNullException.ThrowIfNull(store);
        try
        {
            var bytes = new byte[record.CapturedLength];
            var read = store.ReadFrame(index, bytes);
            frame = new FrameView(record.FrameNumber, record.Timestamp, record.LinkType, record.InterfaceId, record.OriginalLength, bytes.AsMemory(0, read));
            error = string.Empty;
            return true;
        }
        catch (Exception ex) when (ex is System.IO.IOException or ObjectDisposedException or UnauthorizedAccessException or ArgumentException)
        {
            // O armazenamento de uma captura anterior pode ter sido descartado enquanto a lista ainda o exibia.
            frame = default;
            error = $"Bytes do pacote indisponíveis: {ex.Message}";
            return false;
        }
    }
}
