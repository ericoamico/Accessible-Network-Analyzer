using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.Core.Analysis;

/// <summary>Estatísticas acumuladas de uma conversação (snapshot imutável).</summary>
public sealed record ConversationStats(
    ConversationKey Key,
    long PacketsAToB,
    long BytesAToB,
    long PacketsBToA,
    long BytesBToA,
    PacketTimestamp FirstSeen,
    PacketTimestamp LastSeen,
    FlowDirection FirstPacketDirection)
{
    public long TotalPackets => PacketsAToB + PacketsBToA;

    public long TotalBytes => BytesAToB + BytesBToA;

    public TimeSpan Duration => LastSeen.Subtract(FirstSeen);
}

/// <summary>Estatísticas acumuladas de um endpoint (snapshot imutável).</summary>
public sealed record EndpointStats(
    Network.EndpointAddress Address,
    long PacketsSent,
    long BytesSent,
    long PacketsReceived,
    long BytesReceived,
    PacketTimestamp FirstSeen,
    PacketTimestamp LastSeen)
{
    public long TotalPackets => PacketsSent + PacketsReceived;

    public long TotalBytes => BytesSent + BytesReceived;
}

/// <summary>Nó da hierarquia de protocolos (p.ex. Ethernet → IPv4 → TCP → TLS).</summary>
public sealed record ProtocolHierarchyNode(
    string ProtocolId,
    string DisplayName,
    long Packets,
    long Bytes,
    IReadOnlyList<ProtocolHierarchyNode> Children);
