using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Packets;
using static NetworkAnalyzer.Decoding.Tests.Build;

namespace NetworkAnalyzer.Decoding.Tests;

public class ApplicationTests
{
    private static readonly byte[] WwwExampleCom = Concat([3], Ascii("www"), [7], Ascii("example"), [3], Ascii("com"), [0]);

    private static byte[] DnsQuery() =>
        Concat(U16(0x1a2b), U16(0x0100), U16(1), U16(0), U16(0), U16(0), WwwExampleCom, U16(1), U16(1));

    private static byte[] DnsResponse() => Concat(
        U16(0x1a2b), U16(0x8180), U16(1), U16(2), U16(0), U16(0),
        WwwExampleCom, U16(1), U16(1),
        // CNAME: nome comprimido para a pergunta (0x0c), dados apontando para "example.com" (0x10).
        [0xc0, 0x0c], U16(5), U16(1), U32(300), U16(2), [0xc0, 0x10],
        [0xc0, 0x10], U16(1), U16(1), U32(60), U16(4), [93, 184, 216, 34]);

    [Fact]
    public void DnsQuery_Info()
    {
        var decoded = Decoder.Decode(EthIPv4Udp(53000, 53, DnsQuery()));
        Assert.Equal("Consulta padrão 0x1a2b A www.example.com", decoded.Info);
        Assert.Equal("DNS", decoded.Protocol);
        Assert.Equal("www.example.com", decoded.Text("dns.qry.name"));
        Assert.Equal(1UL, decoded.UInt("dns.qry.type"));
        Assert.False(decoded.Bool("dns.flags.response"));
        Assert.True(decoded.Bool("dns.flags.recdesired"));
    }

    [Fact]
    public void DnsResponse_WithCompression()
    {
        var decoded = Decoder.Decode(EthIPv4Udp(53, 53000, DnsResponse()));
        Assert.Equal("Resposta de consulta padrão 0x1a2b A www.example.com CNAME example.com A 93.184.216.34", decoded.Info);
        Assert.Equal("example.com", decoded.Text("dns.cname"));
        Assert.Equal("93.184.216.34", decoded.Address("dns.a"));
        Assert.Equal(new[] { "www.example.com", "example.com" }, decoded.All("dns.resp.name").Select(f => f.Value.StringValue));
        Assert.Equal(300UL, decoded.All("dns.resp.ttl").First().Value.UnsignedValue);
        Assert.Contains(decoded.Nodes(), n => n.Label == "Respostas" && n.DisplayValue == "2");
    }

    [Fact]
    public void DnsNameError_IsShownInInfo()
    {
        var response = DnsQuery();
        response[2] = 0x81;
        response[3] = 0x83;
        var decoded = Decoder.Decode(EthIPv4Udp(53, 53000, response));
        Assert.Equal("Resposta de consulta padrão 0x1a2b nome inexistente A www.example.com", decoded.Info);
        Assert.Equal(3UL, decoded.UInt("dns.flags.rcode"));
    }

    [Fact]
    public void DnsCompressionLoop_IsMalformed_NotAnException()
    {
        var message = Concat(U16(1), U16(0x0100), U16(1), U16(0), U16(0), U16(0), [0xc0, 0x0c], U16(1), U16(1));
        var decoded = Decoder.Decode(EthIPv4Udp(53000, 53, message));
        Assert.True(decoded.Summary.Flags.HasFlag(PacketRecordFlags.Malformed));
    }

    [Fact]
    public void DnsOverTcp_UsesLengthPrefix()
    {
        var query = DnsQuery();
        var decoded = Decoder.Decode(EthIPv4Tcp(53000, 53, Concat(U16(query.Length), query)));
        Assert.Equal("Consulta padrão 0x1a2b A www.example.com", decoded.Info);
        Assert.Equal((ulong)query.Length, decoded.UInt("dns.length"));
    }

    [Fact]
    public void DnsOverTcp_PartialMessage_IsExplained()
    {
        var query = DnsQuery();
        var decoded = Decoder.Decode(EthIPv4Tcp(53000, 53, Concat(U16(500), query)));
        Assert.Contains(decoded.Experts(), e => e.DisplayValue.Contains("continua em outro segmento", StringComparison.Ordinal));
    }

    [Fact]
    public void Mdns_UsesDnsDissector()
    {
        var decoded = Decoder.Decode(EthIPv4Udp(5353, 5353, DnsQuery()));
        Assert.Equal("DNS", decoded.Protocol);
    }

    [Fact]
    public void DhcpDiscover()
    {
        var fixedPart = new byte[236];
        fixedPart[0] = 1;
        fixedPart[1] = 1;
        fixedPart[2] = 6;
        U32(0x3903f326).CopyTo(fixedPart, 4);
        fixedPart[10] = 0x80;
        MacA.CopyTo(fixedPart, 28);
        var options = Concat([53, 1, 1], [55, 3, 1, 3, 6], [12, 4], Ascii("host"), [255]);
        var dhcp = Concat(fixedPart, U32(0x63825363), options);
        var decoded = Decoder.Decode(Ethernet(0x0800, IPv4(17, Udp(68, 67, dhcp), source: [0, 0, 0, 0], destination: [255, 255, 255, 255])));

        Assert.Equal("DHCP Discover - ID da transação 0x3903f326", decoded.Info);
        Assert.Equal("DHCP", decoded.Protocol);
        Assert.Equal(1UL, decoded.UInt("dhcp.option.dhcp"));
        Assert.Equal("host", decoded.Text("dhcp.option.hostname"));
        Assert.Equal("00:11:22:33:44:55", decoded.Address("dhcp.hw.mac_addr"));
        Assert.True(decoded.Bool("dhcp.flags.bc"));
        Assert.Equal(new ulong[] { 1, 3, 6 }, decoded.All("dhcp.option.request_list_item").Select(f => f.Value.UnsignedValue));
    }

    [Fact]
    public void DhcpTruncatedOption_IsMalformed()
    {
        var dhcp = Concat(new byte[236], U32(0x63825363), [53, 5, 1]);
        dhcp[0] = 1;
        var decoded = Decoder.Decode(EthIPv4Udp(68, 67, dhcp));
        Assert.True(decoded.Summary.Flags.HasFlag(PacketRecordFlags.Malformed));
    }

    [Fact]
    public void HttpRequest()
    {
        var request = Ascii("GET /index.html HTTP/1.1\r\nHost: exemplo.com\r\nUser-Agent: teste\r\nAccept: */*\r\n\r\n");
        var decoded = Decoder.Decode(EthIPv4Tcp(50000, 80, request));
        Assert.Equal("GET /index.html HTTP/1.1", decoded.Info);
        Assert.Equal("HTTP", decoded.Protocol);
        Assert.Equal("GET", decoded.Text("http.request.method"));
        Assert.Equal("/index.html", decoded.Text("http.request.uri"));
        Assert.Equal("HTTP/1.1", decoded.Text("http.request.version"));
        Assert.Equal("exemplo.com", decoded.Text("http.host"));
        Assert.Equal("teste", decoded.Text("http.user_agent"));
        Assert.Equal("Accept: */*", decoded.Text("http.request.line"));
    }

    [Fact]
    public void HttpResponse_WithBody()
    {
        var response = Ascii("HTTP/1.1 404 Not Found\r\nContent-Length: 50\r\nContent-Type: text/plain\r\n\r\nhello");
        var decoded = Decoder.Decode(EthIPv4Tcp(80, 50000, response));
        Assert.Equal("HTTP/1.1 404 Not Found", decoded.Info);
        Assert.Equal(404UL, decoded.UInt("http.response.code"));
        Assert.Equal("Not Found", decoded.Text("http.response.phrase"));
        Assert.Equal(50UL, decoded.UInt("http.content_length"));
        Assert.Equal(5UL, decoded.UInt("http.file_data_len"));
        Assert.Contains(decoded.Nodes(), n => n.Label == "Corpo da mensagem" && n.DisplayValue.Contains("5 de 50 bytes", StringComparison.Ordinal));
        Assert.Contains(decoded.Nodes(), n => n.AccessibleName == "Código de status: 404 (erro do cliente)");
    }

    [Fact]
    public void Http_OnNonStandardPort_FoundByHeuristic()
    {
        var decoded = Decoder.Decode(EthIPv4Tcp(50000, 3000, Ascii("POST /api HTTP/1.1\r\nHost: x\r\n\r\n")));
        Assert.Equal("HTTP", decoded.Protocol);
    }

    [Fact]
    public void HttpContinuationSegment_IsData()
    {
        var decoded = Decoder.Decode(EthIPv4Tcp(80, 50000, Ascii("o mundo, continuação do corpo")));
        Assert.Equal("frame:eth:ip:tcp:data", decoded.Path);
        Assert.StartsWith("80 → 50000", decoded.Info, StringComparison.Ordinal);
    }

    [Fact]
    public void HttpHeadersSplitAcrossSegments_AreExplained()
    {
        var decoded = Decoder.Decode(EthIPv4Tcp(50000, 80, Ascii("GET / HTTP/1.1\r\nHost: exem")));
        Assert.Equal("GET / HTTP/1.1", decoded.Info);
        Assert.Contains(decoded.Experts(), e => e.DisplayValue.Contains("continuam em outro segmento", StringComparison.Ordinal));
    }

    [Fact]
    public void TlsClientHello_SniAlpnVersionsAndSuites()
    {
        var decoded = Decoder.Decode(EthIPv4Tcp(50000, 443, TlsSamples.ClientHello("exemplo.com")));
        Assert.Equal("Client Hello (SNI=exemplo.com, ALPN=h2,http/1.1)", decoded.Info);
        Assert.Equal("TLS", decoded.Protocol);
        Assert.Equal("exemplo.com", decoded.Text("tls.handshake.extensions_server_name"));
        Assert.Equal(new[] { "h2", "http/1.1" }, decoded.All("tls.handshake.extensions_alpn_str").Select(f => f.Value.StringValue));
        Assert.Equal(new ulong[] { 0x0a0a, 0x1301, 0xc02f }, decoded.All("tls.handshake.ciphersuite").Select(f => f.Value.UnsignedValue));
        Assert.Equal(new ulong[] { 0x0304, 0x0303 }, decoded.All("tls.handshake.extensions.supported_version").Select(f => f.Value.UnsignedValue));
        Assert.Contains(decoded.Nodes(), n => n.AccessibleName == "Suíte de cifra: GREASE (0x0a0a)");
        Assert.Contains(decoded.Nodes(), n => n.AccessibleName == "Suíte de cifra: TLS_AES_128_GCM_SHA256 (0x1301)");
        Assert.Contains(decoded.Nodes(), n => n.AccessibleName == "Grupo suportado: x25519 (0x001d)");
        Assert.Equal(0x0301UL, decoded.UInt("tls.record.version"));
    }

    [Fact]
    public void TlsServerHello13_FollowedByCcsAndApplicationData()
    {
        var segment = Concat(TlsSamples.ServerHello13(), Hex("14 0303 0001 01"), Hex("17 0303 0005 0102030405"));
        var decoded = Decoder.Decode(EthIPv4Tcp(443, 50000, segment));
        Assert.Equal("Server Hello (TLS 1.3, TLS_AES_128_GCM_SHA256), Change Cipher Spec, Application Data", decoded.Info);
        Assert.Equal(0x001dUL, decoded.UInt("tls.handshake.extensions_key_share_group"));
        Assert.Equal(5UL, decoded.UInt("tls.app_data_len"));
    }

    [Fact]
    public void TlsAlert_IsReadable()
    {
        var decoded = Decoder.Decode(EthIPv4Tcp(443, 50000, Hex("15 0303 0002 02 28")));
        Assert.Equal("Alert (nível fatal, handshake_failure)", decoded.Info);
    }

    [Fact]
    public void TlsRecordSpanningSegments_IsExplained()
    {
        var decoded = Decoder.Decode(EthIPv4Tcp(443, 50000, Concat(Hex("17 0303 03e8"), new byte[50])));
        Assert.Equal("Application Data", decoded.Info);
        Assert.Contains(decoded.Experts(), e => e.DisplayValue.Contains("1000 bytes", StringComparison.Ordinal));
    }

    [Fact]
    public void Tls_OnNonStandardPort_FoundByHeuristic()
    {
        var decoded = Decoder.Decode(EthIPv4Tcp(50000, 9443, TlsSamples.ClientHello("a.b")));
        Assert.Equal("TLS", decoded.Protocol);
    }

    [Fact]
    public void TlsEncryptedHandshakeAfterCcs_IsNotParsed()
    {
        var decoded = Decoder.Decode(EthIPv4Tcp(443, 50000, Concat(Hex("14 0303 0001 01"), Hex("16 0303 0004 deadbeef"))));
        Assert.Equal("Change Cipher Spec, Mensagem de handshake criptografada", decoded.Info);
        Assert.False(decoded.Has("tls.handshake.type"));
    }
}

internal static class TlsSamples
{
    public static byte[] ClientHello(string serverName)
    {
        var name = Ascii(serverName);
        var sni = Concat(U16(name.Length + 3), [0], U16(name.Length), name);
        var alpn = Concat(U16(12), [2], Ascii("h2"), [8], Ascii("http/1.1"));
        var extensions = Concat(
            U16(0x0a0a), U16(0),
            U16(0), U16(sni.Length), sni,
            U16(16), U16(alpn.Length), alpn,
            U16(43), U16(5), [4, 3, 4, 3, 3],
            U16(10), U16(6), U16(4), U16(0x001d), U16(0x0017));
        var body = Concat(
            U16(0x0303), new byte[32], [32], new byte[32],
            U16(6), U16(0x0a0a), U16(0x1301), U16(0xc02f),
            [1, 0],
            U16(extensions.Length), extensions);
        return Record(0x0301, Handshake(1, body));
    }

    public static byte[] ServerHello13()
    {
        var keyShare = Concat(U16(0x001d), U16(32), new byte[32]);
        var extensions = Concat(U16(43), U16(2), U16(0x0304), U16(51), U16(keyShare.Length), keyShare);
        var body = Concat(U16(0x0303), new byte[32], [32], new byte[32], U16(0x1301), [0], U16(extensions.Length), extensions);
        return Record(0x0303, Handshake(2, body));
    }

    private static byte[] Handshake(byte type, byte[] body) =>
        Concat([type, (byte)(body.Length >> 16), (byte)(body.Length >> 8), (byte)body.Length], body);

    private static byte[] Record(int version, byte[] payload) => Concat([22], U16(version), U16(payload.Length), payload);
}
