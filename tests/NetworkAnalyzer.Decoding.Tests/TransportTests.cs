using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Packets;
using static NetworkAnalyzer.Decoding.Tests.Build;

namespace NetworkAnalyzer.Decoding.Tests;

public class TransportTests
{
    private const int Syn = 0x002;
    private const int Ack = 0x010;
    private const int Fin = 0x001;
    private const int Psh = 0x008;

    [Fact]
    public void TcpSyn_WithOptions_ProducesWiresharkLikeInfo()
    {
        // MSS 1460, SACK permitido, carimbos de tempo, NOP, escala de janela 7 (40 bytes de cabeçalho).
        byte[] options = [2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 100, 0, 0, 0, 0, 1, 3, 3, 7];
        var tcp = Tcp(51515, 443, 1_000_000, 0, Syn, options);
        var decoded = Decoder.Decode(Ethernet(0x0800, IPv4(6, tcp)));

        Assert.Equal("51515 → 443 [SYN] Seq=1000000 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=100 TSecr=0 WS=128", decoded.Info);
        Assert.Equal(40UL, decoded.UInt("tcp.hdr_len"));
        Assert.Equal(1460UL, decoded.UInt("tcp.options.mss_val"));
        Assert.Equal(7UL, decoded.UInt("tcp.options.wscale.shift"));
        Assert.Equal(100UL, decoded.UInt("tcp.options.timestamp.tsval"));
        Assert.True(decoded.Bool("tcp.flags.syn"));
        Assert.Equal(1_000_001UL, decoded.UInt("tcp.nxtseq"));
        Assert.Equal("TCP", decoded.Protocol);
    }

    [Fact]
    public void TcpFlagsCombination_IsListedInInfo()
    {
        var decoded = Decoder.Decode(Ethernet(0x0800, IPv4(6, Tcp(80, 50000, 5, 9, Fin | Psh | Ack, payload: [1, 2, 3]))));
        Assert.Equal("80 → 50000 [FIN, PSH, ACK] Seq=5 Ack=9 Win=64240 Len=3", decoded.Info);
        Assert.Equal(9UL, decoded.UInt("tcp.nxtseq"));
        Assert.Equal(3UL, decoded.UInt("tcp.len"));
    }

    [Fact]
    public void TcpFlagsNode_HasOneChildPerBit()
    {
        var decoded = Decoder.Decode(Ethernet(0x0800, IPv4(6, Tcp(80, 50000, 5, 9, Syn | Ack))));
        var flags = decoded.Nodes().Single(n => n.Field?.Abbreviation == "tcp.flags");
        Assert.Equal("Sinalizadores: 0x012 (SYN, ACK)", flags.AccessibleName);
        Assert.Contains(flags.Children, c => c.AccessibleName == "Sincronização (SYN): Ativado");
        Assert.Contains(flags.Children, c => c.AccessibleName == "Finalização (FIN): Desativado");
    }

    [Fact]
    public void TcpSack_BlocksAreDecoded()
    {
        byte[] options = [1, 1, 5, 10, 0, 0, 0, 10, 0, 0, 0, 20];
        var decoded = Decoder.Decode(Ethernet(0x0800, IPv4(6, Tcp(80, 50000, 5, 9, Ack, options))));
        Assert.Equal(10UL, decoded.UInt("tcp.options.sack_le"));
        Assert.Equal(20UL, decoded.UInt("tcp.options.sack_re"));
        Assert.EndsWith("SLE=10 SRE=20", decoded.Info, StringComparison.Ordinal);
    }

    [Fact]
    public void TcpOptionWithBadLength_IsMalformedButHeaderIsKept()
    {
        byte[] options = [2, 40, 0, 0];
        var decoded = Decoder.Decode(Ethernet(0x0800, IPv4(6, Tcp(80, 50000, 5, 9, Ack, options))));
        Assert.True(decoded.Summary.Flags.HasFlag(PacketRecordFlags.Malformed));
        Assert.Equal(80UL, decoded.UInt("tcp.srcport"));
    }

    [Fact]
    public void TcpMssWithWrongSize_IsReported()
    {
        byte[] options = [2, 3, 5, 1];
        var decoded = Decoder.Decode(Ethernet(0x0800, IPv4(6, Tcp(80, 50000, 5, 9, Ack, options))));
        Assert.Contains(decoded.Experts(ExpertSeverity.Error), e => e.DisplayValue.Contains("Tamanho máximo de segmento", StringComparison.Ordinal));
    }

    [Fact]
    public void TcpDataOffsetBelowMinimum_IsMalformed()
    {
        var tcp = Tcp(80, 50000, 5, 9, Ack);
        tcp[12] = 0x40;
        var decoded = Decoder.Decode(Ethernet(0x0800, IPv4(6, tcp)));
        Assert.True(decoded.Summary.Flags.HasFlag(PacketRecordFlags.Malformed));
    }

    [Fact]
    public void Udp_InfoAndLengths()
    {
        var decoded = Decoder.Decode(EthIPv4Udp(40000, 40001, new byte[10]));
        Assert.Equal("40000 → 40001 Tamanho=10", decoded.Info);
        Assert.Equal(18UL, decoded.UInt("udp.length"));
        Assert.Equal(10UL, decoded.UInt("udp.payload_len"));
    }

    [Fact]
    public void UdpLengthBelowHeader_IsMalformed()
    {
        var udp = Udp(1000, 2000, [1, 2]);
        udp[4] = 0;
        udp[5] = 4;
        var decoded = Decoder.Decode(Ethernet(0x0800, IPv4(17, udp)));
        Assert.True(decoded.Summary.Flags.HasFlag(PacketRecordFlags.Malformed));
    }

    [Fact]
    public void WellKnownPorts_ShowServiceNames()
    {
        var decoded = Decoder.Decode(EthIPv4Tcp(50000, 443, []));
        var port = decoded.Nodes().Single(n => n.Field?.Abbreviation == "tcp.dstport");
        Assert.Equal("Porta de destino: https (443)", port.AccessibleName);
    }
}
