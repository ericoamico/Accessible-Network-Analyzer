using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Packets;
using static NetworkAnalyzer.Decoding.Tests.Build;

namespace NetworkAnalyzer.Decoding.Tests;

/// <summary>
/// Pacotes truncados, malformados e aleatórios: o motor nunca pode lançar exceção (isso esconderia o pacote
/// da lista) e deve sempre produzir uma árvore coerente. <see cref="Decoder.Decode(FrameView)"/> falha o teste
/// se algum dissector depender da rede de segurança do motor.
/// </summary>
public class RobustnessTests
{
    public static TheoryData<string, byte[], LinkType> Samples()
    {
        var dnsQuery = Concat(U16(0x1a2b), U16(0x0100), U16(1), U16(0), U16(0), U16(0), [7], Ascii("example"), [3], Ascii("com"), [0], U16(1), U16(1));
        var dhcp = Concat(new byte[236], U32(0x63825363), [53, 1, 1, 55, 2, 1, 3, 255]);
        return new TheoryData<string, byte[], LinkType>
        {
            { "tcp-syn", Ethernet(0x0800, IPv4(6, Tcp(5000, 443, 1, 0, 0x002, [2, 4, 5, 0xb4, 1, 3, 3, 7]))), LinkType.Ethernet },
            { "udp", EthIPv4Udp(4000, 4001, [1, 2, 3, 4]), LinkType.Ethernet },
            { "dns", EthIPv4Udp(53000, 53, dnsQuery), LinkType.Ethernet },
            { "dns-tcp", EthIPv4Tcp(53000, 53, Concat(U16(dnsQuery.Length), dnsQuery)), LinkType.Ethernet },
            { "dhcp", EthIPv4Udp(68, 67, dhcp), LinkType.Ethernet },
            { "http", EthIPv4Tcp(5000, 80, Ascii("GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc")), LinkType.Ethernet },
            { "tls", EthIPv4Tcp(5000, 443, TlsSamples.ClientHello("exemplo.com")), LinkType.Ethernet },
            { "tls-server", EthIPv4Tcp(443, 5000, TlsSamples.ServerHello13()), LinkType.Ethernet },
            { "arp", Ethernet(0x0806, Concat(U16(1), U16(0x0800), [6, 4], U16(1), MacA, Ip4A, new byte[6], Ip4B)), LinkType.Ethernet },
            { "icmp-error", Ethernet(0x0800, IPv4(1, Concat([3, 3, 0, 0, 0, 0, 0, 0], IPv4(17, Udp(1, 53, [1, 2]))))), LinkType.Ethernet },
            { "ipv6-ext", Ethernet(0x86dd, IPv6(0, Concat([17, 0, 1, 4, 0, 0, 0, 0], Udp(1, 2, [3])))), LinkType.Ethernet },
            { "icmpv6-ns", Ethernet(0x86dd, IPv6(58, Concat([135, 0, 0, 0, 0, 0, 0, 0], Ip6B, [1, 1], MacA))), LinkType.Ethernet },
            { "vlan", Ethernet(0x8100, Concat(U16(10), U16(0x0800), IPv4(17, Udp(1, 2, [3])))), LinkType.Ethernet },
            { "null", Concat([2, 0, 0, 0], IPv4(17, Udp(1, 2, [3]))), LinkType.Null },
            { "sll", Concat(U16(0), U16(1), U16(6), MacA, [0, 0], U16(0x0800), IPv4(17, Udp(1, 2, [3]))), LinkType.LinuxSll },
            { "sll2", Concat(U16(0x0800), U16(0), U32(1), U16(1), [0, 6], MacA, [0, 0], IPv4(17, Udp(1, 2, [3]))), LinkType.LinuxSll2 },
        };
    }

    [Theory]
    [MemberData(nameof(Samples))]
    public void EveryTruncation_IsHandled(string name, byte[] packet, LinkType link)
    {
        for (var length = 0; length <= packet.Length; length++)
        {
            // Como um arquivo corrompido (sem snaplen) e como uma captura com snaplen.
            var cut = packet[..length];
            Decoder.Decode(cut, link);
            var snapped = Decoder.Decode(cut, link, originalLength: packet.Length);
            if (length < packet.Length)
            {
                Assert.True(snapped.Summary.Flags.HasFlag(PacketRecordFlags.Truncated), $"{name} com {length} bytes");
            }
        }
    }

    [Theory]
    [MemberData(nameof(Samples))]
    public void RandomMutations_AreHandled(string name, byte[] packet, LinkType link)
    {
        var random = new Random(name.Length * 7919 + packet.Length);
        for (var i = 0; i < 400; i++)
        {
            var mutated = (byte[])packet.Clone();
            var changes = random.Next(1, 6);
            for (var c = 0; c < changes; c++)
            {
                mutated[random.Next(mutated.Length)] = (byte)random.Next(256);
            }

            Decoder.Decode(mutated, link);
        }
    }

    [Theory]
    [InlineData(LinkType.Ethernet)]
    [InlineData(LinkType.Null)]
    [InlineData(LinkType.Raw)]
    [InlineData(LinkType.LinuxSll)]
    [InlineData(LinkType.LinuxSll2)]
    public void RandomBytes_AreHandled(LinkType link)
    {
        var random = new Random((int)link);
        for (var i = 0; i < 1500; i++)
        {
            var bytes = new byte[random.Next(0, 200)];
            random.NextBytes(bytes);

            // Força cabeçalhos plausíveis em parte das amostras para alcançar camadas mais altas.
            if (link == LinkType.Ethernet && bytes.Length > 14 && i % 2 == 0)
            {
                bytes[12] = i % 4 == 0 ? (byte)0x08 : (byte)0x86;
                bytes[13] = i % 4 == 0 ? (byte)0x00 : (byte)0xdd;
                bytes[14] = i % 4 == 0 ? (byte)0x45 : (byte)0x60;
            }

            Decoder.Decode(bytes, link);
        }
    }

    [Fact]
    public void RandomPayloads_OnDispatchedPorts_AreHandled()
    {
        var random = new Random(42);
        int[] tcpPorts = [53, 80, 443, 8080];
        int[] udpPorts = [53, 67, 5353];
        for (var i = 0; i < 2000; i++)
        {
            var payload = new byte[random.Next(0, 300)];
            random.NextBytes(payload);
            if (i % 3 == 0 && payload.Length >= 3)
            {
                // Começo de registro TLS ou de requisição HTTP, para passar pelos testes de aceitação.
                payload[0] = (byte)random.Next(20, 25);
                payload[1] = 3;
                payload[2] = (byte)random.Next(0, 5);
            }

            var packet = i % 2 == 0
                ? EthIPv4Tcp(50000, tcpPorts[random.Next(tcpPorts.Length)], payload)
                : EthIPv4Udp(50000, udpPorts[random.Next(udpPorts.Length)], payload);
            Decoder.Decode(packet);
        }
    }

    [Fact]
    public void DeeplyNestedTunnels_StopAtMaximumDepth()
    {
        // IPv4 dentro de IPv4 repetidamente (protocolo 4).
        var packet = Udp(1, 2, [1]);
        packet = IPv4(17, packet);
        for (var i = 0; i < 40; i++)
        {
            packet = IPv4(4, packet);
        }

        var decoded = Decoder.Decode(Ethernet(0x0800, packet));
        Assert.Contains(decoded.Experts(ExpertSeverity.Error), e => e.DisplayValue.Contains("aninhadas demais", StringComparison.Ordinal));
    }

    [Fact]
    public void ConcurrentUse_ProducesSameResults()
    {
        var packets = Samples().Select(row => (row.Data.Item2, row.Data.Item3)).ToArray();
        var expected = packets.Select(p => Decoder.Dissector.Describe(Decoder.Frame(p.Item1, p.Item2))).ToArray();
        Parallel.For(0, 4000, i =>
        {
            var (bytes, link) = packets[i % packets.Length];
            var actual = Decoder.Dissector.Describe(Decoder.Frame(bytes, link));
            Assert.Equal(expected[i % packets.Length], actual);
        });
    }
}
