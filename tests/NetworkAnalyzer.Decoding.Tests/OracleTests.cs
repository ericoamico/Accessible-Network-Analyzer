using System.Net;
using System.Net.NetworkInformation;
using NetworkAnalyzer.Core.Network;
using PacketDotNet;
using PacketDotNet.Utils;
using LinkType = NetworkAnalyzer.Core.Packets.LinkType;

namespace NetworkAnalyzer.Decoding.Tests;

/// <summary>
/// Compara o motor com o PacketDotNet, que monta e interpreta os mesmos bytes de forma independente.
/// Os pacotes são gerados com valores aleatórios (semente fixa para reprodutibilidade).
/// </summary>
public class OracleTests
{
    private const int Iterations = 300;

    [Fact]
    public void IPv4Tcp_MatchesOracle()
    {
        var random = new Random(20261216);
        for (var i = 0; i < Iterations; i++)
        {
            var tcp = new TcpPacket(RandomPort(random), RandomPort(random))
            {
                SequenceNumber = (uint)random.NextInt64(0, uint.MaxValue),
                AcknowledgmentNumber = (uint)random.NextInt64(0, uint.MaxValue),
                Flags = (ushort)random.Next(0, 0x200),
                WindowSize = (ushort)random.Next(0, 65536),
                UrgentPointer = (ushort)random.Next(0, 65536),
                PayloadData = RandomBytes(random, random.Next(0, 200)),
            };
            var ip = RandomIPv4(random, tcp);
            var bytes = Wrap(random, EthernetType.IPv4, ip);

            var oracle = Packet.ParsePacket(LinkLayers.Ethernet, bytes);
            var expectedIp = oracle.Extract<IPv4Packet>();
            var expectedTcp = oracle.Extract<TcpPacket>();
            var decoded = Decoder.Decode(bytes);

            CheckEthernet(decoded, oracle.Extract<EthernetPacket>());
            CheckIPv4(decoded, expectedIp);
            Assert.Equal(expectedTcp.SourcePort, decoded.UInt("tcp.srcport"));
            Assert.Equal(expectedTcp.DestinationPort, decoded.UInt("tcp.dstport"));
            Assert.Equal(expectedTcp.SequenceNumber, decoded.UInt("tcp.seq"));
            Assert.Equal(expectedTcp.AcknowledgmentNumber, decoded.UInt("tcp.ack"));
            Assert.Equal((ulong)expectedTcp.DataOffset * 4, decoded.UInt("tcp.hdr_len"));
            Assert.Equal(expectedTcp.WindowSize, decoded.UInt("tcp.window_size_value"));
            Assert.Equal((ulong)(ushort)expectedTcp.UrgentPointer, decoded.UInt("tcp.urgent_pointer"));
            Assert.Equal(expectedTcp.Checksum, decoded.UInt("tcp.checksum"));
            Assert.Equal(expectedTcp.Synchronize, decoded.Bool("tcp.flags.syn"));
            Assert.Equal(expectedTcp.Acknowledgment, decoded.Bool("tcp.flags.ack"));
            Assert.Equal(expectedTcp.Finished, decoded.Bool("tcp.flags.fin"));
            Assert.Equal(expectedTcp.Reset, decoded.Bool("tcp.flags.reset"));
            Assert.Equal(expectedTcp.Push, decoded.Bool("tcp.flags.push"));
            Assert.Equal(expectedTcp.Urgent, decoded.Bool("tcp.flags.urg"));
            Assert.Equal(expectedTcp.ExplicitCongestionNotificationEcho, decoded.Bool("tcp.flags.ece"));
            Assert.Equal(expectedTcp.CongestionWindowReduced, decoded.Bool("tcp.flags.cwr"));
            Assert.Equal((ulong)(expectedTcp.PayloadData?.Length ?? 0), decoded.UInt("tcp.len"));
            Assert.Equal(TransportProtocol.Tcp, decoded.Summary.Transport);
            Assert.Equal(expectedTcp.SourcePort, decoded.Summary.SourcePort);
            Assert.Equal(expectedTcp.DestinationPort, decoded.Summary.DestinationPort);
        }
    }

    [Fact]
    public void IPv4Udp_MatchesOracle()
    {
        var random = new Random(1);
        for (var i = 0; i < Iterations; i++)
        {
            var udp = new UdpPacket(RandomPort(random), RandomPort(random)) { PayloadData = RandomBytes(random, random.Next(0, 300)) };
            var ip = RandomIPv4(random, udp);
            udp.UpdateCalculatedValues();
            var bytes = Wrap(random, EthernetType.IPv4, ip);

            var oracle = Packet.ParsePacket(LinkLayers.Ethernet, bytes);
            var expected = oracle.Extract<UdpPacket>();
            var decoded = Decoder.Decode(bytes);

            CheckIPv4(decoded, oracle.Extract<IPv4Packet>());
            Assert.Equal(expected.SourcePort, decoded.UInt("udp.srcport"));
            Assert.Equal(expected.DestinationPort, decoded.UInt("udp.dstport"));
            Assert.Equal((ulong)expected.Length, decoded.UInt("udp.length"));
            Assert.Equal(expected.Checksum, decoded.UInt("udp.checksum"));
            Assert.Equal(TransportProtocol.Udp, decoded.Summary.Transport);
        }
    }

    [Fact]
    public void IPv6TcpAndUdp_MatchOracle()
    {
        var random = new Random(6);
        for (var i = 0; i < Iterations; i++)
        {
            Packet transport = random.Next(2) == 0
                ? new TcpPacket(RandomPort(random), RandomPort(random)) { SequenceNumber = (uint)random.NextInt64(0, uint.MaxValue), Flags = 0x18, PayloadData = RandomBytes(random, random.Next(0, 100)) }
                : new UdpPacket(RandomPort(random), RandomPort(random)) { PayloadData = RandomBytes(random, random.Next(0, 100)) };
            var ip = new IPv6Packet(new IPAddress(RandomBytes(random, 16)), new IPAddress(RandomBytes(random, 16)))
            {
                HopLimit = (byte)random.Next(1, 256),
                TrafficClass = (byte)random.Next(0, 256),
                FlowLabel = random.Next(0, 0x100000),
                PayloadPacket = transport,
            };
            ip.UpdateCalculatedValues();
            transport.UpdateCalculatedValues();
            var bytes = Wrap(random, EthernetType.IPv6, ip);

            var oracle = Packet.ParsePacket(LinkLayers.Ethernet, bytes);
            var expected = oracle.Extract<IPv6Packet>();
            var decoded = Decoder.Decode(bytes);

            Assert.Equal(expected.SourceAddress, IPAddress.Parse(decoded.Address("ipv6.src")));
            Assert.Equal(expected.DestinationAddress, IPAddress.Parse(decoded.Address("ipv6.dst")));
            Assert.Equal((ulong)expected.HopLimit, decoded.UInt("ipv6.hlim"));
            Assert.Equal((ulong)expected.TrafficClass, decoded.UInt("ipv6.tclass"));
            Assert.Equal((ulong)expected.FlowLabel, decoded.UInt("ipv6.flow"));
            Assert.Equal(expected.PayloadLength, decoded.UInt("ipv6.plen"));
            Assert.Equal((ulong)expected.NextHeader, decoded.UInt("ipv6.nxt"));
            Assert.Equal(expected.SourceAddress, IPAddress.Parse(decoded.Summary.NetworkSource.ToString()));
            if (transport is TcpPacket)
            {
                Assert.Equal(oracle.Extract<TcpPacket>().SequenceNumber, decoded.UInt("tcp.seq"));
            }
            else
            {
                Assert.Equal((ulong)oracle.Extract<UdpPacket>().Length, decoded.UInt("udp.length"));
            }
        }
    }

    [Fact]
    public void Arp_MatchesOracle()
    {
        var random = new Random(806);
        for (var i = 0; i < Iterations; i++)
        {
            var operation = random.Next(2) == 0 ? ArpOperation.Request : ArpOperation.Response;
            var arp = new ArpPacket(operation, new PhysicalAddress(RandomBytes(random, 6)), new IPAddress(RandomBytes(random, 4)),
                new PhysicalAddress(RandomBytes(random, 6)), new IPAddress(RandomBytes(random, 4)));
            var bytes = Wrap(random, EthernetType.Arp, arp);

            var expected = Packet.ParsePacket(LinkLayers.Ethernet, bytes).Extract<ArpPacket>();
            var decoded = Decoder.Decode(bytes);

            Assert.Equal((ulong)expected.Operation, decoded.UInt("arp.opcode"));
            Assert.Equal(Mac(expected.SenderHardwareAddress), decoded.Address("arp.src.hw_mac"));
            Assert.Equal(Mac(expected.TargetHardwareAddress), decoded.Address("arp.dst.hw_mac"));
            Assert.Equal(expected.SenderProtocolAddress.ToString(), decoded.Address("arp.src.proto_ipv4"));
            Assert.Equal(expected.TargetProtocolAddress.ToString(), decoded.Address("arp.dst.proto_ipv4"));
            Assert.Equal("ARP", decoded.Protocol);
        }
    }

    [Fact]
    public void Icmpv4Echo_MatchesOracle()
    {
        var random = new Random(8);
        for (var i = 0; i < Iterations; i++)
        {
            var type = random.Next(2) == 0 ? 8 : 0;
            var icmpBytes = Build.Concat([(byte)type, 0, 0, 0], Build.U16(random.Next(65536)), Build.U16(random.Next(65536)), RandomBytes(random, random.Next(0, 64)));
            var icmp = new IcmpV4Packet(new ByteArraySegment(icmpBytes));
            var ip = RandomIPv4(random, icmp);
            ip.Protocol = ProtocolType.Icmp;
            var bytes = Wrap(random, EthernetType.IPv4, ip);

            var expected = Packet.ParsePacket(LinkLayers.Ethernet, bytes).Extract<IcmpV4Packet>();
            var decoded = Decoder.Decode(bytes);

            Assert.Equal((ulong)((ushort)expected.TypeCode >> 8), decoded.UInt("icmp.type"));
            Assert.Equal(expected.Id, decoded.UInt("icmp.ident"));
            Assert.Equal(expected.Sequence, decoded.UInt("icmp.seq"));
            Assert.Equal("ICMP", decoded.Protocol);
        }
    }

    [Fact]
    public void NullLoopback_MatchesOracle()
    {
        var random = new Random(0);
        for (var i = 0; i < 50; i++)
        {
            var udp = new UdpPacket(RandomPort(random), RandomPort(random)) { PayloadData = RandomBytes(random, 10) };
            var ip = RandomIPv4(random, udp);
            var loopback = new NullPacket(NullPacketType.IPv4) { PayloadPacket = ip };
            var bytes = loopback.Bytes;

            var expected = Packet.ParsePacket(LinkLayers.Null, bytes).Extract<IPv4Packet>();
            var decoded = Decoder.Decode(bytes, LinkType.Null);

            Assert.Equal(expected.SourceAddress.ToString(), decoded.Address("ip.src"));
            Assert.Equal(2UL, decoded.UInt("null.family"));
        }
    }

    private static void CheckEthernet(Decoded decoded, EthernetPacket expected)
    {
        Assert.Equal(Mac(expected.SourceHardwareAddress), decoded.Address("eth.src"));
        Assert.Equal(Mac(expected.DestinationHardwareAddress), decoded.Address("eth.dst"));
        Assert.Equal((ulong)expected.Type, decoded.UInt("eth.type"));
        Assert.Equal(Mac(expected.SourceHardwareAddress), decoded.Summary.LinkSource.ToString());
    }

    private static void CheckIPv4(Decoded decoded, IPv4Packet expected)
    {
        Assert.Equal(expected.SourceAddress.ToString(), decoded.Address("ip.src"));
        Assert.Equal(expected.DestinationAddress.ToString(), decoded.Address("ip.dst"));
        Assert.Equal(expected.TimeToLive, (int)decoded.UInt("ip.ttl"));
        Assert.Equal(expected.Id, decoded.UInt("ip.id"));
        Assert.Equal(expected.TotalLength, (int)decoded.UInt("ip.len"));
        Assert.Equal(expected.HeaderLength * 4, (int)decoded.UInt("ip.hdr_len"));
        Assert.Equal((ulong)expected.Protocol, decoded.UInt("ip.proto"));
        Assert.Equal(expected.Checksum, decoded.UInt("ip.checksum"));
        Assert.Equal(expected.TypeOfService, (int)decoded.UInt("ip.dsfield"));
        Assert.Equal(expected.SourceAddress.ToString(), decoded.Summary.NetworkSource.ToString());
        Assert.Equal(expected.DestinationAddress.ToString(), decoded.Summary.NetworkDestination.ToString());
    }

    private static IPv4Packet RandomIPv4(Random random, Packet payload)
    {
        var ip = new IPv4Packet(new IPAddress(RandomBytes(random, 4)), new IPAddress(RandomBytes(random, 4)))
        {
            TimeToLive = random.Next(1, 256),
            Id = (ushort)random.Next(0, 65536),
            TypeOfService = random.Next(0, 256),
            PayloadPacket = payload,
        };
        ip.UpdateCalculatedValues();
        ip.UpdateIPChecksum();
        return ip;
    }

    private static byte[] Wrap(Random random, EthernetType type, Packet payload)
    {
        var ethernet = new EthernetPacket(new PhysicalAddress(RandomBytes(random, 6)), new PhysicalAddress(RandomBytes(random, 6)), type)
        {
            PayloadPacket = payload,
        };
        return ethernet.Bytes;
    }

    private static string Mac(PhysicalAddress address) =>
        EndpointAddress.FromBytes(AddressKind.Mac, address.GetAddressBytes()).ToString();

    // Portas acima de 1024 e fora das tabelas de despacho, para que o conteúdo seja tratado como dados.
    private static ushort RandomPort(Random random) => (ushort)random.Next(10000, 30000);

    private static byte[] RandomBytes(Random random, int length)
    {
        var bytes = new byte[length];
        random.NextBytes(bytes);
        return bytes;
    }
}
