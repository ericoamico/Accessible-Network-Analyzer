using NetworkAnalyzer.Core.Decoding;

namespace NetworkAnalyzer.Core.Tests.Decoding;

public class ProtocolTreeTests
{
    private static readonly FieldDefinition Ip = new("ip", "Internet Protocol Version 4", FieldType.Protocol);
    private static readonly FieldDefinition Version = new("ip.version", "Versão", FieldType.UInt8, bitmask: 0xF0);
    private static readonly FieldDefinition Ttl = new("ip.ttl", "Tempo de vida", FieldType.UInt8);

    private static (ProtocolTree Tree, ProtocolTreeNode Ip, ProtocolTreeNode Version, ProtocolTreeNode Ttl, ProtocolTreeNode Generated) Build()
    {
        var version = new ProtocolTreeNode(ProtocolTreeNodeKind.Field, "Versão", "4", 14, 1, Version, FieldValue.FromUnsigned(4));
        var ttl = new ProtocolTreeNode(ProtocolTreeNodeKind.Field, "Tempo de vida", "64", 22, 1, Ttl, FieldValue.FromUnsigned(64));
        var generated = new ProtocolTreeNode(ProtocolTreeNodeKind.Generated, "Status do checksum", "Correto", 0, 0);
        var ip = new ProtocolTreeNode(ProtocolTreeNodeKind.Protocol, "Internet Protocol Version 4", "", 14, 20, Ip,
            children: [version, ttl, generated]);
        return (new ProtocolTree(152, 74, [ip]), ip, version, ttl, generated);
    }

    [Fact]
    public void FindDeepestNodeAt_ReturnsMostSpecificField()
    {
        var (tree, ip, version, ttl, _) = Build();

        Assert.Same(version, tree.FindDeepestNodeAt(14));
        Assert.Same(ttl, tree.FindDeepestNodeAt(22));
        Assert.Same(ip, tree.FindDeepestNodeAt(20));
        Assert.Null(tree.FindDeepestNodeAt(0));
        Assert.Null(tree.FindDeepestNodeAt(34));
    }

    [Fact]
    public void AccessibleName_CombinesLabelAndValue_AndMarksGenerated()
    {
        var (_, ip, version, _, generated) = Build();

        Assert.Equal("Versão: 4", version.AccessibleName);
        Assert.Equal("Internet Protocol Version 4", ip.AccessibleName);
        Assert.Equal("[Status do checksum: Correto]", generated.AccessibleName);
        Assert.False(generated.HasByteRange);
    }

    [Fact]
    public void GetPathTo_ReturnsAncestors()
    {
        var (tree, ip, _, ttl, _) = Build();

        Assert.Equal(new[] { ip, ttl }, tree.GetPathTo(ttl));
        var foreign = new ProtocolTreeNode(ProtocolTreeNodeKind.Text, "Outro", "", 0, 0);
        Assert.Empty(tree.GetPathTo(foreign));
    }

    [Fact]
    public void FieldNodeWithoutDefinition_Throws()
    {
        Assert.Throws<ArgumentException>(() =>
            new ProtocolTreeNode(ProtocolTreeNodeKind.Field, "Sem definição", "1", 0, 1));
    }
}
