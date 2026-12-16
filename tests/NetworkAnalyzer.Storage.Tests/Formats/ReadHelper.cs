using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Core.Storage;
using NetworkAnalyzer.Storage.Formats;

namespace NetworkAnalyzer.Storage.Tests.Formats;

internal sealed record ReadFrame(long FileOffset, long FrameNumber, PacketTimestamp Timestamp, LinkType LinkType, int InterfaceId, int OriginalLength, byte[] Data);

internal static class ReadHelper
{
    /// <summary>Lê todos os frames copiando os bytes (o leitor reutiliza o buffer entre iterações).</summary>
    public static async Task<List<ReadFrame>> ReadAllAsync(byte[] file)
    {
        using var stream = new MemoryStream(file);
        var frames = new List<ReadFrame>();
        await foreach (var f in new CaptureFileReader().ReadAsync(stream, TestContext.Current.CancellationToken))
        {
            frames.Add(new ReadFrame(f.FileOffset, f.Frame.FrameNumber, f.Frame.Timestamp, f.Frame.LinkType, f.Frame.InterfaceId, f.Frame.OriginalLength, f.Frame.Data.ToArray()));
        }

        return frames;
    }
}
