using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Decoding.Engine;

namespace NetworkAnalyzer.Decoding.Tests;

public class RegistryTests
{
    [Fact]
    public void AllPlannedProtocols_AreRegistered()
    {
        string[] expected = ["frame", "data", "eth", "vlan", "null", "raw", "sll", "arp", "ip", "ipv6", "icmp", "icmpv6", "udp", "tcp", "dns", "dhcp", "http", "tls"];
        Assert.Equal(expected.Order(), Decoder.Registry.Protocols.Select(p => p.Id).Order());
    }

    [Fact]
    public void EveryField_StartsWithItsProtocolId_AndHasReadableName()
    {
        foreach (var field in Decoder.Registry.Fields)
        {
            Assert.True(field.Abbreviation == field.ProtocolId || field.Abbreviation.StartsWith(field.ProtocolId + ".", StringComparison.Ordinal),
                $"{field.Abbreviation} não começa com {field.ProtocolId}.");
            Assert.False(string.IsNullOrWhiteSpace(field.DisplayName));
        }
    }

    [Fact]
    public void ProtocolNumbers_RoundTrip_AndZeroIsReserved()
    {
        foreach (var protocol in Decoder.Registry.Protocols)
        {
            Assert.True(Decoder.Registry.TryGetProtocolNumber(protocol.Id, out var number));
            Assert.NotEqual(0, number);
            Assert.Same(protocol, Decoder.Registry.GetProtocolByNumber(number));
        }
    }

    [Fact]
    public void WiresharkStyleAbbreviations_AreAvailable()
    {
        foreach (var name in new[] { "ip.src", "ip.dst", "ip.ttl", "ipv6.src", "tcp.srcport", "tcp.flags.syn", "udp.dstport", "dns.qry.name", "dns.a", "http.request.method", "tls.handshake.extensions_server_name", "dhcp.option.dhcp", "arp.opcode", "eth.src", "frame.len" })
        {
            Assert.True(Decoder.Registry.TryGetField(name, out _), name);
        }
    }

    [Fact]
    public void Suggest_PrefersPrefixMatches_ThenCloseSpellings()
    {
        var prefix = Decoder.Registry.Suggest("tcp.fl", 5);
        Assert.NotEmpty(prefix);
        Assert.All(prefix, s => Assert.StartsWith("tcp.fl", s, StringComparison.Ordinal));

        var typo = Decoder.Registry.Suggest("ip.scr", 3);
        Assert.Contains("ip.src", typo);
    }

    [Fact]
    public void DuplicateProtocol_IsRejected()
    {
        var error = Assert.Throws<InvalidOperationException>(() => new DissectorRegistry([new Protocols.UdpDissector(), new Protocols.UdpDissector()]));
        Assert.Contains("udp", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ConflictingDispatchKey_IsRejected()
    {
        var error = Assert.Throws<InvalidOperationException>(() => new DissectorRegistry([new Protocols.IPv4Dissector(), new ConflictingIpv4()]));
        Assert.Contains("ethertype", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void DisplayProtocol_SkipsPayloadOnlyProtocols()
    {
        var decoded = Decoder.Decode(Build.EthIPv4Udp(40000, 40001, [1, 2, 3]));
        Assert.Equal("frame:eth:ip:udp:data", decoded.Path);
        Assert.Equal("UDP", decoded.Protocol);
    }

    private sealed class ConflictingIpv4 : ProtocolDissector
    {
        public ConflictingIpv4()
            : base("fakeip", "Falso", "Protocolo falso")
        {
        }

        public override void Register(DispatchTables tables) => tables.Add(DispatchTables.EtherType, 0x0800, this);

        public override void Dissect(DissectionContext context, int offset, int length)
        {
        }
    }
}
