using System.Globalization;
using System.Text;
using NetworkAnalyzer.Core.Decoding;

namespace NetworkAnalyzer.Filtering;

/// <summary>Gera o texto de filtro para um campo e seu valor (comando "Aplicar como filtro").</summary>
public static class DisplayFilterText
{
    /// <summary>Nome da operação de aplicar filtro, usado no progresso.</summary>
    public const string ApplyingOperation = Evaluation.DisplayFilterScanner.OperationName;

    /// <summary>
    /// Expressão que seleciona pacotes com este valor (p.ex. <c>ip.src == 10.0.0.1</c>, <c>dns</c>),
    /// ou <c>null</c> quando o campo não pode ser filtrado por valor.
    /// </summary>
    public static string? ForField(FieldDefinition field, in FieldValue value)
    {
        ArgumentNullException.ThrowIfNull(field);
        if (field.Type is FieldType.Protocol or FieldType.None)
        {
            return field.Abbreviation;
        }

        var literal = value.Kind switch
        {
            FieldValueKind.Unsigned => value.UnsignedValue.ToString(CultureInfo.InvariantCulture),
            FieldValueKind.Signed => value.SignedValue.ToString(CultureInfo.InvariantCulture),
            FieldValueKind.Boolean => value.BooleanValue ? "1" : "0",
            FieldValueKind.Address => value.AddressValue.ToString(),
            FieldValueKind.String => Quote(value.StringValue),
            FieldValueKind.Bytes when value.BytesValue.Length > 0 => Convert.ToHexStringLower(value.BytesValue.Span) is var hex
                ? string.Join(':', Enumerable.Range(0, hex.Length / 2).Select(i => hex.Substring(i * 2, 2)))
                : null,
            FieldValueKind.Timestamp => Quote(value.TimestampValue.ToDateTimeOffset().UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)
                + "." + value.TimestampValue.NanosecondOfSecond.ToString("D9", CultureInfo.InvariantCulture) + "Z"),
            FieldValueKind.Duration => (value.DurationNanoseconds / 1e9m).ToString("0.#########", CultureInfo.InvariantCulture),
            _ => null,
        };
        return literal is null ? null : $"{field.Abbreviation} == {literal}";
    }

    /// <summary>Texto entre aspas, com os escapes da sintaxe de filtros.</summary>
    public static string Quote(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var builder = new StringBuilder(text.Length + 2).Append('"');
        foreach (var c in text)
        {
            _ = c switch
            {
                '"' => builder.Append("\\\""),
                '\\' => builder.Append("\\\\"),
                '\n' => builder.Append("\\n"),
                '\r' => builder.Append("\\r"),
                '\t' => builder.Append("\\t"),
                < ' ' => builder.Append(CultureInfo.InvariantCulture, $"\\x{(int)c:x2}"),
                _ => builder.Append(c),
            };
        }

        return builder.Append('"').ToString();
    }
}
