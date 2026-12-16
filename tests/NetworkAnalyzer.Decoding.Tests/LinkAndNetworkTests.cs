using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Packets;
using static NetworkAnalyzer.Decoding.Tests.Build;

namespace NetworkAnalyzer.Decoding.Tests;

public class LinkAndNetworkTests
{
    [Fact]
    public void Frame_ReportsLengthsNumberAndHeadline()
    {
        var decoded = Decoder.Decode(EthIPv4Udp(40000, 40001, [1, 2, 3]));
        Assert.Equal(1UL, decoded.UInt("frame.number"));
        Assert.Equal((ulong)decoded.Frame.CapturedLength, decoded.UInt("frame.len"));
        Assert.Equal((ulong)decoded.Frame.CapturedLength, decoded.UInt("frame.cap_len"));
        Assert.Equal("frame:eth:ip:udp:data", decoded.Text("frame.protocols"));
        var frameNode = decoded.Tree.Roots[0];
        Assert.Equal("Frame: número 1, 45 bytes no fio, 45 bytes capturados", frameNode.AccessibleName);
    }

    [Fact]
    public void Vlan_IsDecodedBetweenEthernetAndIp()
    {
        var vlan = Concat(U16((5 << 13) | 100), U16(0x0800), IPv4(17, Udp(40000, 40001, [9])));
        var decoded = Decoder.Decode(Ethernet(0x8100, vlan));
        Assert.Equal("frame:eth:vlan:ip:udp:data", decoded.Path);
        Assert.Equal(100UL, decoded.UInt("vlan.id"));
        Assert.Equal(5UL, decoded.UInt("vlan.priority"));
        Assert.Equal("192.168.0.10", decoded.Summary.NetworkSource.ToString());
    }

    [Fact]
    public void Ieee8023LengthField_IsNotTreatedAsEtherType()
    {
        var decoded = Decoder.Decode(Ethernet(6, [0xaa, 0xaa, 0x03, 0, 0, 0, 1, 2]));
        Assert.Equal(6UL, decoded.UInt("eth.len"));
        Assert.False(decoded.Has("eth.type"));
        Assert.Equal("frame:eth:data", decoded.Path);
        Assert.Equal("Ethernet", decoded.Protocol);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void NullLoopback_DetectsCaptureByteOrder(bool littleEndian)
    {
        byte[] family = littleEndian ? [2, 0, 0, 0] : [0, 0, 0, 2];
        var decoded = Decoder.Decode(Concat(family, IPv4(17, Udp(1000, 2000, [1]))), LinkType.Null);
        Assert.Equal(2UL, decoded.UInt("null.family"));
        Assert.Equal("frame:null:ip:udp:data", decoded.Path);
    }

    [Fact]
    public void NullLoopback_WindowsIPv6Family()
    {
        var decoded = Decoder.Decode(Concat([23, 0, 0, 0], IPv6(17, Udp(1000, 2000, [1]))), LinkType.Null);
        Assert.Equal("frame:null:ipv6:udp:data", decoded.Path);
    }

    [Fact]
    public void OpenBsdLoop_UsesNetworkOrder()
    {
        var decoded = Decoder.Decode(Concat([0, 0, 0, 2], IPv4(17, Udp(1000, 2000, [1]))), LinkType.Loop);
        Assert.Equal("frame:null:ip:udp:data", decoded.Path);
    }

    [Theory]
    [InlineData(LinkType.Raw)]
    [InlineData(LinkType.Ipv4)]
    public void RawIp_PicksVersionFromFirstNibble(LinkType link)
    {
        // Sem cabeçalho de enlace, não há nó próprio: o IP aparece logo abaixo do frame.
        var decoded = Decoder.Decode(IPv4(17, Udp(1000, 2000, [1])), link);
        Assert.Equal("frame:ip:udp:data", decoded.Path);
        Assert.Equal("UDP", decoded.Protocol);
    }

    [Fact]
    public void RawIp_UnknownVersion_IsMalformed()
    {
        var decoded = Decoder.Decode([0x70, 0, 0, 0], LinkType.Raw);
        Assert.True(decoded.Summary.Flags.HasFlag(PacketRecordFlags.Malformed));
    }

    [Fact]
    public void LinuxSll_V1AndV2()
    {
        var sll = Concat(U16(0), U16(1), U16(6), MacA, [0, 0], U16(0x0800), IPv4(17, Udp(1000, 2000, [1])));
        var decoded = Decoder.Decode(sll, LinkType.LinuxSll);
        Assert.Equal("frame:sll:ip:udp:data", decoded.Path);
        Assert.Equal("00:11:22:33:44:55", decoded.Address("sll.src.eth"));

        var sll2 = Concat(U16(0x86dd), U16(0), U32(3), U16(1), [4, 6], MacA, [0, 0], IPv6(17, Udp(1000, 2000, [1])));
        var decoded2 = Decoder.Decode(sll2, LinkType.LinuxSll2);
        Assert.Equal("frame:sll:ipv6:udp:data", decoded2.Path);
        Assert.Equal(3UL, decoded2.UInt("sll.ifindex"));
        Assert.Equal(4UL, decoded2.UInt("sll.pkttype"));
    }

    [Fact]
    public void UnsupportedLinkType_ShowsDataWithNote()
    {
        var decoded = Decoder.Decode([1, 2, 3, 4], LinkType.Ieee80211);
        Assert.Equal("frame:data", decoded.Path);
        Assert.Contains(decoded.Experts(), e => e.Severity == ExpertSeverity.Note);
        Assert.Equal("4 bytes", decoded.Info);
    }

    [Fact]
    public void Arp_RequestReplyAndGratuitousInfo()
    {
        static byte[] Arp(int op, byte[] senderIp, byte[] targetIp) =>
            Ethernet(0x0806, Concat(U16(1), U16(0x0800), [6, 4], U16(op), MacA, senderIp, new byte[6], targetIp));

        Assert.Equal("Quem tem 8.8.8.8? Responder para 192.168.0.10", Decoder.Decode(Arp(1, Ip4A, Ip4B)).Info);
        Assert.Equal("192.168.0.10 está em 00:11:22:33:44:55", Decoder.Decode(Arp(2, Ip4A, Ip4B)).Info);
        Assert.Equal("ARP gratuito para 192.168.0.10", Decoder.Decode(Arp(1, Ip4A, Ip4A)).Info);
    }

    [Fact]
    public void IPv4_EthernetPaddingIsExcludedFromDatagram()
    {
        // Datagrama UDP de 1 byte (29 bytes de IP) preenchido até o mínimo Ethernet de 46 bytes.
        var ip = IPv4(17, Udp(40000, 40001, [7]));
        var decoded = Decoder.Decode(Ethernet(0x0800, Concat(ip, new byte[46 - ip.Length])));
        Assert.Equal(1UL, decoded.UInt("udp.payload_len"));
        Assert.Equal(1UL, decoded.UInt("data.len"));
        Assert.Empty(decoded.Experts(ExpertSeverity.Warning));
    }

    [Fact]
    public void IPv4_FlagsAndDscp()
    {
        var ip = IPv4(17, Udp(1, 2, []), flagsAndOffset: 0x4000);
        ip[1] = (46 << 2) | 1;
        var decoded = Decoder.Decode(Ethernet(0x0800, ip));
        Assert.True(decoded.Bool("ip.flags.df"));
        Assert.False(decoded.Bool("ip.flags.mf"));
        Assert.Equal(46UL, decoded.UInt("ip.dsfield.dscp"));
        Assert.Equal(1UL, decoded.UInt("ip.dsfield.ecn"));
        Assert.Equal(0UL, decoded.UInt("ip.frag_offset"));
    }

    [Fact]
    public void IPv4_Options_AreListed()
    {
        // Alerta de roteador (148, 4 bytes) seguido de NOP NOP EOL... completando 8 bytes.
        byte[] options = [148, 4, 0, 0, 1, 1, 0, 0];
        var decoded = Decoder.Decode(Ethernet(0x0800, IPv4(17, Udp(1000, 2000, [1]), options: options)));
        Assert.Equal(28UL, decoded.UInt("ip.hdr_len"));
        Assert.Contains(decoded.All("ip.opt.type"), f => f.Value.UnsignedValue == 148);
        Assert.Equal("frame:eth:ip:udp:data", decoded.Path);
    }

    [Fact]
    public void IPv4_Fragment_IsShownAsDataWithInfo()
    {
        var decoded = Decoder.Decode(Ethernet(0x0800, IPv4(17, new byte[24], flagsAndOffset: 0x2000 | 185)));
        Assert.Equal("frame:eth:ip:data", decoded.Path);
        Assert.Equal("IPv4", decoded.Protocol);
        Assert.Equal("Fragmento IPv4 (UDP, deslocamento 1480, há mais fragmentos)", decoded.Info);
    }

    [Fact]
    public void IPv4_InvalidHeaderLength_IsMalformed()
    {
        var ip = IPv4(17, Udp(1, 2, []));
        ip[0] = 0x44;
        var decoded = Decoder.Decode(Ethernet(0x0800, ip));
        Assert.True(decoded.Summary.Flags.HasFlag(PacketRecordFlags.Malformed));
        Assert.Contains(decoded.Experts(ExpertSeverity.Error), e => e.Label.Contains("Erro", StringComparison.Ordinal) || e.DisplayValue.Contains("16 bytes", StringComparison.Ordinal));
        Assert.Equal("frame:eth:ip", decoded.Path);
    }

    [Fact]
    public void IPv4_TotalLengthBeyondData_WarnsUnlessSnaplen()
    {
        var bytes = Ethernet(0x0800, IPv4(17, Udp(1, 2, [1, 2]), totalLength: 200));
        var decoded = Decoder.Decode(bytes);
        Assert.True(decoded.Summary.Flags.HasFlag(PacketRecordFlags.HasWarnings));

        var truncated = Decoder.Decode(bytes, originalLength: 14 + 200);
        Assert.True(truncated.Summary.Flags.HasFlag(PacketRecordFlags.Truncated));
        Assert.False(truncated.Summary.Flags.HasFlag(PacketRecordFlags.HasWarnings));
        Assert.Contains(truncated.Experts(ExpertSeverity.Note), e => e.DisplayValue.Contains("limite de captura", StringComparison.Ordinal));
    }

    [Fact]
    public void Snaplen_TruncatedTcpHeader_ExplainsCapture()
    {
        var full = EthIPv4Tcp(50000, 80, []);
        var cut = full[..(14 + 20 + 10)];
        var decoded = Decoder.Decode(cut, originalLength: full.Length);
        var expert = Assert.Single(decoded.Experts(ExpertSeverity.Warning), e => e.DisplayValue.Contains("Cabeçalho TCP truncado", StringComparison.Ordinal));
        Assert.Contains("snaplen", expert.DisplayValue, StringComparison.Ordinal);

        // Truncamento por limite de captura não torna o pacote malformado.
        Assert.False(decoded.Summary.Flags.HasFlag(PacketRecordFlags.Malformed));
        Assert.Empty(decoded.Experts(ExpertSeverity.Error));
    }

    [Fact]
    public void IPv6_ExtensionHeaders_AreWalked()
    {
        // Hop-by-hop (PadN de 4 bytes) → Opções de destino (8 bytes) → UDP.
        byte[] hopByHop = [60, 0, 1, 4, 0, 0, 0, 0];
        byte[] destination = [17, 0, 1, 4, 0, 0, 0, 0];
        var decoded = Decoder.Decode(Ethernet(0x86dd, IPv6(0, Concat(hopByHop, destination, Udp(1000, 2000, [5])))));
        Assert.Equal("frame:eth:ipv6:udp:data", decoded.Path);
        Assert.Equal(new ulong[] { 60, 17 }, decoded.All("ipv6.exthdr.nxt").Select(f => f.Value.UnsignedValue));
        Assert.Equal(1UL, decoded.UInt("udp.payload_len"));
        Assert.Contains(decoded.Nodes(), n => n.Label == "Hop-by-Hop do IPv6");
    }

    [Fact]
    public void IPv6_Fragment_IsShownAsData()
    {
        var fragment = Concat([17, 0], U16((0 << 3) | 1), U32(0xdeadbeef));
        var decoded = Decoder.Decode(Ethernet(0x86dd, IPv6(44, Concat(fragment, new byte[16]))));
        Assert.Equal("frame:eth:ipv6:data", decoded.Path);
        Assert.Equal(0xdeadbeefUL, decoded.UInt("ipv6.fragment.id"));
        Assert.True(decoded.Bool("ipv6.fragment.more"));
        Assert.StartsWith("Fragmento IPv6 (UDP", decoded.Info, StringComparison.Ordinal);
    }

    [Fact]
    public void IcmpEcho_Info()
    {
        var icmp = Concat([8, 0, 0, 0], U16(0x1a2b), U16(7), new byte[32]);
        var decoded = Decoder.Decode(Ethernet(0x0800, IPv4(1, icmp)));
        Assert.Equal("Requisição de eco (ping) id=0x1a2b, seq=7", decoded.Info);
        Assert.Equal("ICMP", decoded.Protocol);
    }

    [Fact]
    public void IcmpError_NestedDatagram_DoesNotChangeSummaryOrColumns()
    {
        var original = IPv4(17, Udp(53000, 53, new byte[4]), source: Ip4B, destination: [10, 0, 0, 1]);
        var icmp = Concat([3, 3, 0, 0, 0, 0, 0, 0], original);
        var decoded = Decoder.Decode(Ethernet(0x0800, IPv4(1, icmp, source: [10, 0, 0, 1], destination: Ip4B)));

        Assert.Equal("frame:eth:ip:icmp", decoded.Path);
        Assert.Equal("ICMP", decoded.Protocol);
        Assert.Equal("Destino inalcançável (porta inalcançável)", decoded.Info);
        Assert.Equal("10.0.0.1", decoded.Summary.NetworkSource.ToString());
        Assert.Equal(Core.Network.TransportProtocol.None, decoded.Summary.Transport);

        // Os campos internos existem para filtros e árvore, como no Wireshark.
        Assert.Equal(2, decoded.All("ip.src").Count());
        Assert.Equal(53UL, decoded.UInt("udp.dstport"));
    }

    [Fact]
    public void Icmpv6_NeighborSolicitation()
    {
        var target = Ip6B;
        var ns = Concat([135, 0, 0, 0, 0, 0, 0, 0], target, [1, 1], MacA);
        var decoded = Decoder.Decode(Ethernet(0x86dd, IPv6(58, ns)));
        Assert.Equal("Solicitação de vizinho para 2001:4860:4860::8888", decoded.Info);
        Assert.Equal("00:11:22:33:44:55", decoded.Address("icmpv6.opt.linkaddr"));
    }

    [Fact]
    public void Icmpv6_InvalidOptionLength_IsMalformed()
    {
        var ns = Concat([135, 0, 0, 0, 0, 0, 0, 0], Ip6B, [1, 0, 0, 0, 0, 0, 0, 0]);
        var decoded = Decoder.Decode(Ethernet(0x86dd, IPv6(58, ns)));
        Assert.True(decoded.Summary.Flags.HasFlag(PacketRecordFlags.Malformed));
    }
}
