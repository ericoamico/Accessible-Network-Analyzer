using NetworkAnalyzer.Core.Network;

namespace NetworkAnalyzer.Core.Analysis;

/// <summary>Sentido de um pacote em relação a uma conversação normalizada.</summary>
public enum FlowDirection : byte
{
    /// <summary>Do endpoint A para o endpoint B.</summary>
    AToB = 0,
    /// <summary>Do endpoint B para o endpoint A.</summary>
    BToA = 1,
}

/// <summary>
/// Identifica uma conversação de transporte de forma independente do sentido:
/// os pacotes de X:p1 → Y:p2 e de Y:p2 → X:p1 produzem a mesma chave.
/// </summary>
/// <remarks>
/// A normalização ordena os endpoints por (endereço, porta), de modo que <see cref="A"/> é sempre o menor.
/// Isso é determinístico e independe da ordem de chegada. A apresentação "quem iniciou" é responsabilidade
/// das estatísticas (<see cref="ConversationStats"/>), que registram o sentido do primeiro pacote.
/// </remarks>
public readonly record struct ConversationKey
{
    private ConversationKey(TransportProtocol protocol, EndpointAddress a, ushort portA, EndpointAddress b, ushort portB)
    {
        Protocol = protocol;
        A = a;
        PortA = portA;
        B = b;
        PortB = portB;
    }

    public TransportProtocol Protocol { get; }

    public EndpointAddress A { get; }

    public ushort PortA { get; }

    public EndpointAddress B { get; }

    public ushort PortB { get; }

    /// <summary>Cria a chave normalizada e informa o sentido do pacote que a originou.</summary>
    public static ConversationKey Create(
        TransportProtocol protocol,
        EndpointAddress source, ushort sourcePort,
        EndpointAddress destination, ushort destinationPort,
        out FlowDirection direction)
    {
        if (source.Kind != destination.Kind)
        {
            throw new ArgumentException("Origem e destino de uma conversação precisam ser do mesmo tipo de endereço.");
        }

        var sourceFirst = Compare(source, sourcePort, destination, destinationPort) <= 0;
        direction = sourceFirst ? FlowDirection.AToB : FlowDirection.BToA;
        return sourceFirst
            ? new ConversationKey(protocol, source, sourcePort, destination, destinationPort)
            : new ConversationKey(protocol, destination, destinationPort, source, sourcePort);
    }

    public static ConversationKey Create(
        TransportProtocol protocol,
        EndpointAddress source, ushort sourcePort,
        EndpointAddress destination, ushort destinationPort) =>
        Create(protocol, source, sourcePort, destination, destinationPort, out _);

    /// <summary>Sentido de um pacote (origem → destino) dentro desta conversação.</summary>
    public FlowDirection DirectionOf(EndpointAddress source, ushort sourcePort)
    {
        if (source == A && sourcePort == PortA)
        {
            return FlowDirection.AToB;
        }

        if (source == B && sourcePort == PortB)
        {
            return FlowDirection.BToA;
        }

        throw new ArgumentException("O endpoint informado não pertence a esta conversação.");
    }

    public override string ToString() =>
        $"{Protocol.ToString().ToUpperInvariant()} {FormatEndpoint(A, PortA)} ↔ {FormatEndpoint(B, PortB)}";

    private static string FormatEndpoint(EndpointAddress address, ushort port) =>
        address.Kind == AddressKind.IPv6 ? $"[{address}]:{port}" : $"{address}:{port}";

    private static int Compare(EndpointAddress a, ushort portA, EndpointAddress b, ushort portB)
    {
        var byAddress = a.CompareTo(b);
        return byAddress != 0 ? byAddress : portA.CompareTo(portB);
    }
}
