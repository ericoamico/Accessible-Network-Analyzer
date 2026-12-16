using System.Globalization;
using NetworkAnalyzer.App.Presentation;
using NetworkAnalyzer.App.ViewModels;
using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.App.Tests;

public class HexDumpTests
{
    private static readonly byte[] Sample = Enumerable.Range(0, 40).Select(i => (byte)(i + 0x30)).ToArray();

    [Fact]
    public void Text_HasOffsetHexAndAscii()
    {
        var hex = HexDump.Create(Sample);
        var lines = hex.Text.Split(HexDump.NewLine);

        Assert.Equal(3, lines.Length);
        Assert.Equal("0000  30 31 32 33 34 35 36 37  38 39 3a 3b 3c 3d 3e 3f  0123456789:;<=>?", lines[0]);
        Assert.Equal("0020  50 51 52 53 54 55 56 57                           PQRSTUVW", lines[2]);
    }

    [Fact]
    public void NonPrintableBytes_AreDots()
    {
        var hex = HexDump.Create([0x00, 0x41, 0xff]);
        Assert.EndsWith(".A.", hex.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void ByteAndTextPositions_RoundTrip()
    {
        var hex = HexDump.Create(Sample);
        for (var offset = 0; offset < Sample.Length; offset++)
        {
            var index = hex.TextIndexOfByte(offset);
            Assert.Equal(Sample[offset].ToString("x2", CultureInfo.InvariantCulture), hex.Text.Substring(index, 2));
            Assert.Equal(offset, hex.ByteAtTextIndex(index));
            Assert.Equal(offset, hex.ByteAtTextIndex(index + 1));
        }
    }

    [Fact]
    public void CaretInAsciiOrOffset_MapsToTheLine()
    {
        var hex = HexDump.Create(Sample);
        var secondLine = hex.Text.IndexOf("0010", StringComparison.Ordinal);
        Assert.Equal(16, hex.ByteAtTextIndex(secondLine));
        var ascii = hex.Text.IndexOf("@ABC", StringComparison.Ordinal);
        Assert.Equal(16 + 2, hex.ByteAtTextIndex(ascii + 2));
    }

    [Fact]
    public void RangeSelection_CoversFirstToLastByte()
    {
        var hex = HexDump.Create(Sample);
        var (start, length) = hex.TextRangeOfBytes(14, 4);
        Assert.Equal(hex.TextIndexOfByte(14), start);
        Assert.Equal(hex.TextIndexOfByte(17) + 2, start + length);
        Assert.Equal((14, 4), hex.BytesOfTextRange(start, length));
        Assert.Equal("3e 3f 40 41", hex.FormatBytes(14, 4));
    }

    [Fact]
    public void EmptyDump_IsSafe()
    {
        var hex = HexDump.Create([]);
        Assert.Equal(string.Empty, hex.Text);
        Assert.Equal(-1, hex.ByteAtTextIndex(0));
        Assert.Equal((0, 0), hex.TextRangeOfBytes(0, 4));
        Assert.Equal(string.Empty, hex.FormatBytes(0, 1));
    }
}

public class PacketDetailsViewModelTests
{
    private static readonly CultureInfo PtBr = CultureInfo.GetCultureInfo("pt-BR");

    private static void Load(PacketDetailsViewModel details, long index)
    {
        var bytes = TestPackets.Bytes(index);
        var frame = new FrameView(index + 1, new PacketTimestamp(1), LinkType.Ethernet, 0, bytes.Length, bytes);
        var record = new PacketRecord(index + 1, 0, frame.Timestamp, bytes.Length, bytes.Length, 0, LinkType.Ethernet, 0, 0, 0, 0, PacketRecordFlags.None);
        var row = PacketRow.Create(index, record, TestDecoding.Dissector.Describe(frame), default, PtBr);
        details.Load(row, TestDecoding.Dissector.Dissect(frame), bytes);
    }

    private static DetailNodeViewModel Node(PacketDetailsViewModel details, string key) =>
        details.AllNodes().Single(n => n.Key == key);

    [Fact]
    public void Load_BuildsCollapsedTreeWithStableKeys()
    {
        var details = new PacketDetailsViewModel(PtBr);
        Load(details, 0);

        Assert.Equal(["frame", "eth", "ip", "udp", "data"], details.Roots.Select(r => r.Key));
        Assert.All(details.Roots, r => Assert.False(r.IsExpanded));
        Assert.Equal("Origem: 10.0.0.1", Node(details, "ip/ip.src").AccessibleName);
        Assert.Contains("Detalhes do pacote 1", details.HelpText, StringComparison.Ordinal);
        Assert.NotEmpty(details.Hex.Text);
    }

    [Fact]
    public void ExpansionAndSelection_ArePreservedAcrossPackets()
    {
        var details = new PacketDetailsViewModel(PtBr);
        Load(details, 0);
        Node(details, "ip").IsExpanded = true;
        Node(details, "ip/ip.ttl").IsSelected = true;

        Load(details, 1);

        Assert.True(Node(details, "ip").IsExpanded);
        Assert.False(Node(details, "udp").IsExpanded);
        Assert.True(Node(details, "ip/ip.ttl").IsSelected);
        Assert.Same(Node(details, "ip/ip.ttl"), details.SelectedNode);
        Assert.Contains("ip", details.ExpandedKeys);
    }

    [Fact]
    public void SelectingANode_RequestsItsBytesInTheHexView()
    {
        var details = new PacketDetailsViewModel(PtBr);
        Load(details, 0);
        (int Start, int Length)? requested = null;
        details.HexSelectionRequested += (_, range) => requested = range;

        var source = Node(details, "ip/ip.src");
        source.IsSelected = true;

        Assert.Equal(details.Hex.TextRangeOfBytes(26, 4), requested);
        Assert.Equal(26, details.CurrentByte);
        Assert.Contains("Campo: Origem: 10.0.0.1", details.DescribeCurrentByte(), StringComparison.Ordinal);
    }

    [Fact]
    public void HexCaret_SelectsDeepestFieldSilently()
    {
        var details = new PacketDetailsViewModel(PtBr);
        Load(details, 0);
        var requests = 0;
        details.HexSelectionRequested += (_, _) => requests++;

        details.OnHexCaretMoved(36); // Porta de destino UDP (34–35 é a origem, 36–37 o destino).

        Assert.Equal("udp/udp.dstport", details.SelectedNode?.Key);
        Assert.True(Node(details, "udp").IsExpanded);
        Assert.Equal(0, requests);
        Assert.Equal(
            "Byte 37 de 46, deslocamento 0x0024: valor 0x27, 39 decimal, caractere '. Campo: Porta de destino: 9999.",
            details.DescribeCurrentByte());
    }

    [Fact]
    public void ExpandAndCollapseSubtree()
    {
        var details = new PacketDetailsViewModel(PtBr);
        Load(details, 0);
        var ip = Node(details, "ip");

        details.ExpandSubtree(ip);
        Assert.True(ip.IsExpanded);
        Assert.True(Node(details, "ip/ip.flags").IsExpanded);

        details.CollapseSubtree(ip);
        Assert.False(ip.IsExpanded);
        Assert.False(Node(details, "ip/ip.flags").IsExpanded);
    }

    [Fact]
    public void Clear_ResetsEverything()
    {
        var details = new PacketDetailsViewModel(PtBr);
        Load(details, 0);
        details.Clear();

        Assert.Empty(details.Roots);
        Assert.Null(details.Tree);
        Assert.Equal(PacketDetailsViewModel.NoPacketText, details.HelpText);
        Assert.Equal(PacketDetailsViewModel.NoPacketText, details.DescribeCurrentByte());
    }

    [Fact]
    public void PacketText_ContainsSummaryAndIndentedTree()
    {
        var details = new PacketDetailsViewModel(PtBr);
        Load(details, 4);

        var text = PacketTextFormatter.Format(details.Row!, details.Tree!);

        Assert.StartsWith("Pacote 5, DNS", text, StringComparison.Ordinal);
        Assert.Contains(Environment.NewLine + "Domain Name System: Consulta padrão 0x1234" + Environment.NewLine, text, StringComparison.Ordinal);
        Assert.Contains(Environment.NewLine + "    Identificador da transação: 0x1234" + Environment.NewLine, text, StringComparison.Ordinal);
    }
}
