using NetworkAnalyzer.Core.Decoding;

namespace NetworkAnalyzer.Filtering.Binding;

/// <summary>Comparação entre valores de campos e literais já convertidos para o mesmo tipo.</summary>
internal static class ValueComparer
{
    /// <summary>Ordem entre dois valores, ou <c>null</c> se os tipos não são comparáveis.</summary>
    public static int? Compare(in FieldValue left, in FieldValue right)
    {
        switch (left.Kind, right.Kind)
        {
            case (FieldValueKind.Unsigned or FieldValueKind.Signed, FieldValueKind.Unsigned or FieldValueKind.Signed):
                return AsInt128(left).CompareTo(AsInt128(right));
            case (FieldValueKind.Boolean, FieldValueKind.Boolean):
                return left.BooleanValue.CompareTo(right.BooleanValue);
            case (FieldValueKind.Address, FieldValueKind.Address):
                var a = left.AddressValue;
                var b = right.AddressValue;
                return a.Kind == b.Kind ? a.CompareTo(b) : null;
            case (FieldValueKind.String, FieldValueKind.String):
                return Math.Sign(string.CompareOrdinal(left.StringValue, right.StringValue));
            case (FieldValueKind.Bytes, FieldValueKind.Bytes):
                return Math.Sign(left.BytesValue.Span.SequenceCompareTo(right.BytesValue.Span));
            case (FieldValueKind.Timestamp, FieldValueKind.Timestamp):
                return left.TimestampValue.CompareTo(right.TimestampValue);
            case (FieldValueKind.Duration, FieldValueKind.Duration):
                return left.DurationNanoseconds.CompareTo(right.DurationNanoseconds);
            default:
                return null;
        }
    }

    /// <summary><c>contains</c>: subtexto (diferencia maiúsculas, como no Wireshark) ou subsequência de bytes.</summary>
    public static bool Contains(in FieldValue haystack, in FieldValue needle) => (haystack.Kind, needle.Kind) switch
    {
        (FieldValueKind.String, FieldValueKind.String) => haystack.StringValue.Contains(needle.StringValue, StringComparison.Ordinal),
        (FieldValueKind.Bytes, FieldValueKind.Bytes) => haystack.BytesValue.Span.IndexOf(needle.BytesValue.Span) >= 0,
        _ => false,
    };

    private static Int128 AsInt128(in FieldValue value) =>
        value.Kind == FieldValueKind.Signed ? value.SignedValue : (Int128)value.UnsignedValue;
}
