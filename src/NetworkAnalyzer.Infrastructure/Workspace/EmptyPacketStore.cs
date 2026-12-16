using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Core.Storage;

namespace NetworkAnalyzer.Infrastructure.Workspace;

/// <summary>Armazenamento vazio usado antes da primeira captura.</summary>
internal sealed class EmptyPacketStore : IPacketStore
{
    public static EmptyPacketStore Instance { get; } = new();

    public long Count => 0;

    public PacketRecord GetRecord(long index) => throw new ArgumentOutOfRangeException(nameof(index));

    public int ReadFrame(long index, Span<byte> destination) => throw new ArgumentOutOfRangeException(nameof(index));

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}
