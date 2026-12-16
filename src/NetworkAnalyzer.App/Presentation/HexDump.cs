using System.Globalization;
using System.Text;

namespace NetworkAnalyzer.App.Presentation;

/// <summary>
/// Texto da visualização hexadecimal e conversão entre posições no texto e offsets de bytes, nos dois sentidos.
/// </summary>
/// <remarks>
/// Cada linha tem 16 bytes: deslocamento, os bytes em hexadecimal (com um espaço extra após o oitavo) e os
/// caracteres ASCII imprimíveis. Por exemplo:
/// <c>0000  45 00 00 3c 1c 46 40 00  40 06 b1 e6 ac 10 00 0c  E..&lt;.F@.@.......</c>.
/// O leitor de tela lê uma linha por vez; a posição do cursor é convertida no byte correspondente.
/// </remarks>
public sealed class HexDump
{
    public const int BytesPerLine = 16;
    public const string NewLine = "\r\n";

    // Área hexadecimal: 16 × "xx " mais o espaço extra do meio; depois um espaço antes do ASCII.
    private const int HexAreaWidth = (BytesPerLine * 3) + 1;

    private readonly int _offsetWidth;

    private HexDump(byte[] bytes, int offsetWidth, string text)
    {
        Bytes = bytes;
        _offsetWidth = offsetWidth;
        Text = text;
    }

    public static HexDump Empty { get; } = new([], 4, string.Empty);

    public byte[] Bytes { get; }

    public string Text { get; }

    public int Length => Bytes.Length;

    private int HexStart => _offsetWidth + 2;

    private int AsciiStart => HexStart + HexAreaWidth + 1;

    private int LineStride => AsciiStart + BytesPerLine + NewLine.Length;

    public static HexDump Create(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return Empty;
        }

        var offsetWidth = data.Length > 0x10000 ? 8 : 4;
        var lines = (data.Length + BytesPerLine - 1) / BytesPerLine;
        var text = new StringBuilder(lines * (offsetWidth + 2 + HexAreaWidth + 1 + BytesPerLine + NewLine.Length));
        for (var line = 0; line < lines; line++)
        {
            if (line > 0)
            {
                text.Append(NewLine);
            }

            var start = line * BytesPerLine;
            var count = Math.Min(BytesPerLine, data.Length - start);
            text.Append(start.ToString(offsetWidth == 4 ? "x4" : "x8", CultureInfo.InvariantCulture)).Append("  ");
            for (var i = 0; i < BytesPerLine; i++)
            {
                if (i < count)
                {
                    text.Append(data[start + i].ToString("x2", CultureInfo.InvariantCulture)).Append(' ');
                }
                else
                {
                    text.Append("   ");
                }

                if (i == 7)
                {
                    text.Append(' ');
                }
            }

            text.Append(' ');
            for (var i = 0; i < count; i++)
            {
                var b = data[start + i];
                text.Append(b is >= 0x20 and < 0x7f ? (char)b : '.');
            }
        }

        return new HexDump(data.ToArray(), offsetWidth, text.ToString());
    }

    /// <summary>Byte sob a posição do cursor no texto (na área hexadecimal, ASCII ou no deslocamento da linha).</summary>
    /// <returns>Offset do byte, ou -1 se não houver bytes.</returns>
    public int ByteAtTextIndex(int textIndex)
    {
        if (Length == 0)
        {
            return -1;
        }

        textIndex = Math.Clamp(textIndex, 0, Text.Length);
        var line = textIndex / LineStride;
        var column = textIndex % LineStride;
        int inLine;
        if (column < HexStart)
        {
            inLine = 0;
        }
        else if (column < HexStart + HexAreaWidth)
        {
            var relative = column - HexStart;
            inLine = relative >= 25 ? (relative - 1) / 3 : relative / 3;
        }
        else if (column >= AsciiStart)
        {
            inLine = column - AsciiStart;
        }
        else
        {
            inLine = BytesPerLine - 1;
        }

        return Math.Clamp((line * BytesPerLine) + Math.Min(inLine, BytesPerLine - 1), 0, Length - 1);
    }

    /// <summary>Posição no texto do primeiro dígito hexadecimal do byte.</summary>
    public int TextIndexOfByte(int offset)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(offset, Math.Max(1, Length));
        var line = offset / BytesPerLine;
        var inLine = offset % BytesPerLine;
        return (line * LineStride) + HexStart + (inLine * 3) + (inLine >= 8 ? 1 : 0);
    }

    /// <summary>Trecho do texto a selecionar para destacar os bytes (do primeiro ao último dígito hexadecimal).</summary>
    public (int Start, int Length) TextRangeOfBytes(int offset, int length)
    {
        if (Length == 0 || length <= 0 || offset >= Length)
        {
            return (0, 0);
        }

        offset = Math.Max(0, offset);
        var last = Math.Min(Length, offset + length) - 1;
        var start = TextIndexOfByte(offset);
        var end = TextIndexOfByte(last) + 2;
        return (start, end - start);
    }

    /// <summary>Bytes cobertos por uma seleção de texto (pelo menos o byte sob o cursor).</summary>
    public (int Offset, int Length) BytesOfTextRange(int start, int length)
    {
        if (Length == 0)
        {
            return (0, 0);
        }

        var first = ByteAtTextIndex(start);
        var last = length > 0 ? ByteAtTextIndex(start + length - 1) : first;
        if (last < first)
        {
            (first, last) = (last, first);
        }

        return (first, last - first + 1);
    }

    /// <summary>Bytes em hexadecimal separados por espaço, p.ex. "45 00 00 3c".</summary>
    public string FormatBytes(int offset, int length)
    {
        if (Length == 0 || length <= 0)
        {
            return string.Empty;
        }

        offset = Math.Clamp(offset, 0, Length - 1);
        length = Math.Min(length, Length - offset);
        return string.Join(' ', Bytes.Skip(offset).Take(length).Select(b => b.ToString("x2", CultureInfo.InvariantCulture)));
    }
}
