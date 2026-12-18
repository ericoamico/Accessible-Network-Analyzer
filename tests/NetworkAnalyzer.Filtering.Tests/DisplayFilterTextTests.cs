using NetworkAnalyzer.Core.Decoding;

namespace NetworkAnalyzer.Filtering.Tests;

public class DisplayFilterTextTests
{
    public static TheoryData<string> SamplePackets => new() { "dns", "syn", "http", "arp", "udp6" };

    private static byte[] Sample(string name) => name switch
    {
        "dns" => Packets.Dns(),
        "syn" => Packets.TcpSyn(),
        "http" => Packets.Http(),
        "arp" => Packets.Arp(),
        _ => Packets.Udp6(),
    };

    private static IEnumerable<ProtocolTreeNode> Nodes(IEnumerable<ProtocolTreeNode> nodes) =>
        nodes.SelectMany(n => new[] { n }.Concat(Nodes(n.Children)));

    /// <summary>"Aplicar como filtro" em qualquer campo da árvore gera um filtro válido que seleciona o próprio pacote.</summary>
    [Theory]
    [MemberData(nameof(SamplePackets))]
    public void EveryTreeField_RoundTripsThroughTheCompiler(string sample)
    {
        var packet = Sample(sample);
        var tree = Filters.Dissector.Dissect(Filters.Frame(packet));
        var fields = Nodes(tree.Roots).Where(n => n.Field is not null).ToList();
        Assert.NotEmpty(fields);

        foreach (var node in fields)
        {
            var expression = DisplayFilterText.ForField(node.Field!, node.Value);
            Assert.NotNull(expression);
            var result = Filters.Compiler.Compile(expression!);
            Assert.True(result.Success, $"{expression}: {string.Join(" | ", result.Diagnostics.Select(d => d.Describe()))}");
            Assert.True(Filters.Matches(expression!, packet), $"“{expression}” deveria selecionar o pacote de origem.");
        }
    }

    [Fact]
    public void Strings_AreQuotedAndEscaped()
    {
        Assert.Equal("\"a\\\"b\\\\c\\n\\x01\"", DisplayFilterText.Quote("a\"b\\c\n\u0001"));
        Assert.True(Filters.Compiler.Compile($"http.host == {DisplayFilterText.Quote("a\"b\\c\n\u0001")}").Success);
    }

    [Fact]
    public void ExpressionsUseWiresharkSyntax()
    {
        Filters.Registry.TryGetField("ip.src", out var source);
        Filters.Registry.TryGetField("dns", out var dns);
        Filters.Registry.TryGetField("tcp.flags.syn", out var syn);

        Assert.Equal("ip.src == 10.0.0.1", DisplayFilterText.ForField(source, FieldValue.FromAddress(Core.Network.EndpointAddress.FromIPv4(0x0A000001))));
        Assert.Equal("dns", DisplayFilterText.ForField(dns, FieldValue.None));
        Assert.Equal("tcp.flags.syn == 1", DisplayFilterText.ForField(syn, FieldValue.FromBoolean(true)));
    }
}
