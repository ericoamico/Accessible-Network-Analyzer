using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Decoding.Engine;
using static NetworkAnalyzer.Decoding.Tests.Build;

namespace NetworkAnalyzer.Decoding.Tests;

/// <summary>Um dissector com defeito não pode derrubar a lista: o pacote aparece como malformado.</summary>
public class SafetyNetTests
{
    [Fact]
    public void FaultyDissector_IsContained_AndReported()
    {
        var logger = new RecordingLogger();
        var registry = new DissectorRegistry([new Protocols.EthernetDissector(), new Faulty()]);
        var dissector = new PacketDissector(registry, logger);
        var frame = Decoder.Frame(Ethernet(0x0800, new byte[20]));

        var summary = dissector.Summarize(frame);
        var tree = dissector.Dissect(frame);
        var description = dissector.Describe(frame);

        Assert.True(summary.Flags.HasFlag(PacketRecordFlags.Malformed));
        Assert.Equal("frame:eth:faulty", registry.FormatPath(summary.Protocols));
        Assert.Equal("Defeituoso", description.Protocol);
        Assert.Contains(tree.Roots.SelectMany(Flatten), n => n.Severity == ExpertSeverity.Error && n.DisplayValue.Contains("Defeituoso", StringComparison.Ordinal));
        Assert.NotEmpty(logger.Entries);

        // A árvore continua bem formada: o frame continua sendo o primeiro nó e os protocolos anteriores ficam intactos.
        Assert.Equal("frame", tree.Roots[0].Field?.Abbreviation);
        Assert.Contains(tree.Roots, n => n.Field?.Abbreviation == "eth");
    }

    private static IEnumerable<ProtocolTreeNode> Flatten(ProtocolTreeNode node) =>
        new[] { node }.Concat(node.Children.SelectMany(Flatten));

    private sealed class Faulty : ProtocolDissector
    {
        public Faulty()
            : base("faulty", "Defeituoso", "Dissector defeituoso")
        {
        }

        public override void Register(DispatchTables tables) => tables.Add(DispatchTables.EtherType, 0x0800, this);

        public override void Dissect(DissectionContext context, int offset, int length)
        {
            context.BeginProtocol(this, offset, length);
            context.BeginGroup("Grupo aberto", offset, 1);
            _ = context.Data[context.Data.Length + 5];
        }
    }
}
