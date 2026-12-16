namespace NetworkAnalyzer.Core.Network;

/// <summary>Protocolos de transporte para os quais existe noção de conversação por portas.</summary>
public enum TransportProtocol : byte
{
    None = 0,
    Tcp = 6,
    Udp = 17,
}
