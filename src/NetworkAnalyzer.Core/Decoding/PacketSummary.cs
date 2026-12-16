using NetworkAnalyzer.Core.Network;
using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.Core.Decoding;

/// <summary>
/// Resultado da decodificação rápida (caminho quente) de um pacote: apenas os dados necessários para
/// índice, colunas básicas, conversações, endpoints e hierarquia. Não contém textos de exibição;
/// a coluna Info é gerada sob demanda por <see cref="IPacketDissector.DescribeInfo"/>.
/// </summary>
/// <param name="LinkSource">Endereço de origem da camada de enlace (MAC), se houver.</param>
/// <param name="NetworkSource">Endereço de origem da camada de rede (IPv4/IPv6), se houver.</param>
/// <param name="SourcePort">Porta de origem; válida apenas quando <see cref="Transport"/> é TCP ou UDP.</param>
public readonly record struct PacketSummary(
    ProtocolPath Protocols,
    EndpointAddress LinkSource,
    EndpointAddress LinkDestination,
    EndpointAddress NetworkSource,
    EndpointAddress NetworkDestination,
    TransportProtocol Transport,
    ushort SourcePort,
    ushort DestinationPort,
    PacketRecordFlags Flags)
{
    /// <summary>Endereço de origem a exibir: o de rede, se existir; senão o de enlace.</summary>
    public EndpointAddress DisplaySource => NetworkSource.IsNone ? LinkSource : NetworkSource;

    /// <summary>Endereço de destino a exibir: o de rede, se existir; senão o de enlace.</summary>
    public EndpointAddress DisplayDestination => NetworkDestination.IsNone ? LinkDestination : NetworkDestination;

    public bool HasTransportPorts => Transport is TransportProtocol.Tcp or TransportProtocol.Udp && !NetworkSource.IsNone;
}
