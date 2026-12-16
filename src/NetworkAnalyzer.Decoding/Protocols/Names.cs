namespace NetworkAnalyzer.Decoding.Protocols;

/// <summary>Tabelas de nomes compartilhadas entre protocolos.</summary>
internal static class Names
{
    public static readonly Dictionary<ulong, string> EtherTypes = new()
    {
        [0x0800] = "IPv4",
        [0x0806] = "ARP",
        [0x8100] = "VLAN 802.1Q",
        [0x86dd] = "IPv6",
        [0x88a8] = "VLAN 802.1ad (QinQ)",
        [0x8847] = "MPLS",
        [0x8863] = "PPPoE Discovery",
        [0x8864] = "PPPoE Session",
        [0x88cc] = "LLDP",
        [0x888e] = "EAPOL (802.1X)",
        [0x8035] = "RARP",
    };

    public static readonly Dictionary<ulong, string> IpProtocols = new()
    {
        [0] = "Hop-by-Hop do IPv6",
        [1] = "ICMP",
        [2] = "IGMP",
        [4] = "IPv4 encapsulado",
        [6] = "TCP",
        [17] = "UDP",
        [41] = "IPv6 encapsulado",
        [43] = "Roteamento do IPv6",
        [44] = "Fragmento do IPv6",
        [47] = "GRE",
        [50] = "ESP",
        [51] = "AH",
        [58] = "ICMPv6",
        [59] = "Sem próximo cabeçalho",
        [60] = "Opções de destino do IPv6",
        [89] = "OSPF",
        [103] = "PIM",
        [112] = "VRRP",
        [132] = "SCTP",
    };

    /// <summary>Serviços conhecidos por porta (TCP e UDP), exibidos ao lado do número da porta.</summary>
    public static readonly Dictionary<ulong, string> Ports = new()
    {
        [20] = "ftp-data",
        [21] = "ftp",
        [22] = "ssh",
        [23] = "telnet",
        [25] = "smtp",
        [53] = "domain",
        [67] = "bootps",
        [68] = "bootpc",
        [69] = "tftp",
        [80] = "http",
        [110] = "pop3",
        [123] = "ntp",
        [137] = "netbios-ns",
        [138] = "netbios-dgm",
        [139] = "netbios-ssn",
        [143] = "imap",
        [161] = "snmp",
        [162] = "snmptrap",
        [389] = "ldap",
        [443] = "https",
        [445] = "microsoft-ds",
        [465] = "smtps",
        [514] = "syslog",
        [587] = "submission",
        [636] = "ldaps",
        [853] = "domain-s",
        [993] = "imaps",
        [995] = "pop3s",
        [1433] = "ms-sql-s",
        [1900] = "ssdp",
        [3306] = "mysql",
        [3389] = "ms-wbt-server",
        [5353] = "mdns",
        [5355] = "llmnr",
        [5432] = "postgresql",
        [8080] = "http-alt",
        [8443] = "https-alt",
    };
}
