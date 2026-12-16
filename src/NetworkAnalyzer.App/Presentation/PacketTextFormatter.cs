using System.Text;
using NetworkAnalyzer.Core.Decoding;

namespace NetworkAnalyzer.App.Presentation;

/// <summary>Texto de um pacote para a área de transferência: resumo seguido da árvore completa, indentada.</summary>
public static class PacketTextFormatter
{
    public static string Format(PacketRow row, ProtocolTree tree)
    {
        ArgumentNullException.ThrowIfNull(row);
        ArgumentNullException.ThrowIfNull(tree);
        var text = new StringBuilder(1024);
        text.Append(row.AutomationName).Append(Environment.NewLine);
        foreach (var root in tree.Roots)
        {
            Append(text, root, 0);
        }

        return text.ToString();
    }

    private static void Append(StringBuilder text, ProtocolTreeNode node, int depth)
    {
        text.Append(' ', depth * 4).Append(node.AccessibleName).Append(Environment.NewLine);
        foreach (var child in node.Children)
        {
            Append(text, child, depth + 1);
        }
    }
}
