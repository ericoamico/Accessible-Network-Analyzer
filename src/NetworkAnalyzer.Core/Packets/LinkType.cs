namespace NetworkAnalyzer.Core.Packets;

/// <summary>
/// Tipo de camada de enlace de um frame, com os valores numéricos do registro oficial
/// (<c>LINKTYPE_*</c>, https://www.tcpdump.org/linktypes.html), usados em PCAP e PCAPNG.
/// </summary>
/// <remarks>Valores não listados são preservados numericamente via conversão explícita.</remarks>
public enum LinkType : ushort
{
    /// <summary>BSD loopback (família de protocolo em 4 bytes, ordem do host). Usado pelo adaptador loopback do Npcap.</summary>
    Null = 0,
    Ethernet = 1,
    /// <summary>IPv4 ou IPv6 sem cabeçalho de enlace.</summary>
    Raw = 101,
    Ieee80211 = 105,
    /// <summary>OpenBSD loopback (família de protocolo em ordem de rede).</summary>
    Loop = 108,
    LinuxSll = 113,
    Ieee80211Radiotap = 127,
    Ipv4 = 228,
    Ipv6 = 229,
    LinuxSll2 = 276,
}
