using System.Globalization;
using System.Text;
using NetworkAnalyzer.Core.Decoding;

namespace NetworkAnalyzer.Decoding.Engine;

/// <summary>Formatação dos valores exibidos na árvore de detalhes e lidos pelo leitor de tela.</summary>
public static class FieldFormatter
{
    /// <summary>Quantidade máxima de bytes mostrados no valor de um campo de bytes; o restante é resumido.</summary>
    public const int MaxBytesShown = 24;

    public static string Format(FieldDefinition field, in FieldValue value)
    {
        ArgumentNullException.ThrowIfNull(field);
        return value.Kind switch
        {
            FieldValueKind.None => string.Empty,
            FieldValueKind.Boolean => value.BooleanValue ? "Sim" : "Não",
            FieldValueKind.Unsigned => FormatUnsigned(field, value.UnsignedValue),
            FieldValueKind.Signed => value.SignedValue.ToString(CultureInfo.InvariantCulture),
            FieldValueKind.Address => value.AddressValue.ToString(),
            FieldValueKind.Bytes => FormatBytes(value.BytesValue.Span),
            FieldValueKind.String => value.StringValue,
            FieldValueKind.Timestamp => FormatTimestamp(value),
            FieldValueKind.Duration => FormatSeconds(value.DurationNanoseconds),
            _ => value.ToString(),
        };
    }

    /// <summary>Valor de bit de uma flag: "Ativado" ou "Desativado".</summary>
    public static string FormatFlag(bool set) => set ? "Ativado" : "Desativado";

    public static string FormatUnsigned(FieldDefinition field, ulong number)
    {
        var digits = field.Type switch
        {
            FieldType.UInt8 => 2,
            FieldType.UInt16 => 4,
            FieldType.UInt24 => 6,
            FieldType.UInt32 => 8,
            FieldType.UInt48 => 12,
            _ => 16,
        };
        if (field.Bitmask != 0)
        {
            digits = Math.Max(1, (int)Math.Ceiling(Math.Log2((double)(field.Bitmask >> System.Numerics.BitOperations.TrailingZeroCount(field.Bitmask)) + 1) / 4));
        }

        var text = field.IntegerDisplay switch
        {
            IntegerDisplay.Hexadecimal => "0x" + number.ToString("x" + digits, CultureInfo.InvariantCulture),
            IntegerDisplay.DecimalAndHexadecimal =>
                $"{number.ToString(CultureInfo.InvariantCulture)} (0x{number.ToString("x" + digits, CultureInfo.InvariantCulture)})",
            _ => number.ToString(CultureInfo.InvariantCulture),
        };

        return field.ValueNames is not null && field.ValueNames.TryGetValue(number, out var name)
            ? $"{name} ({text})"
            : text;
    }

    /// <summary>Bytes em hexadecimal separados por dois-pontos; sequências longas são resumidas.</summary>
    public static string FormatBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty)
        {
            return "<vazio>";
        }

        var shown = Math.Min(bytes.Length, MaxBytesShown);
        var builder = new StringBuilder((shown * 3) + 32);
        for (var i = 0; i < shown; i++)
        {
            if (i > 0)
            {
                builder.Append(':');
            }

            builder.Append(bytes[i].ToString("x2", CultureInfo.InvariantCulture));
        }

        if (bytes.Length > shown)
        {
            builder.Append("… (").Append(bytes.Length.ToString(CultureInfo.InvariantCulture)).Append(" bytes)");
        }

        return builder.ToString();
    }

    public static string FormatSeconds(long nanoseconds) =>
        (nanoseconds / 1e9).ToString("0.000000000", CultureInfo.InvariantCulture) + " segundos";

    private static string FormatTimestamp(in FieldValue value)
    {
        var timestamp = value.TimestampValue;
        var local = timestamp.ToDateTimeOffset().ToLocalTime();
        return local.ToString("dd/MM/yyyy HH:mm:ss", CultureInfo.InvariantCulture)
            + "," + timestamp.NanosecondOfSecond.ToString("D9", CultureInfo.InvariantCulture)
            + " (horário local, UTC" + local.ToString("zzz", CultureInfo.InvariantCulture) + ")";
    }

    /// <summary>Texto imprimível de bytes ASCII, com caracteres de controle substituídos por ponto.</summary>
    public static string ToPrintableAscii(ReadOnlySpan<byte> bytes)
    {
        var chars = new char[bytes.Length];
        for (var i = 0; i < bytes.Length; i++)
        {
            chars[i] = bytes[i] is >= 0x20 and < 0x7f ? (char)bytes[i] : '.';
        }

        return new string(chars);
    }
}
