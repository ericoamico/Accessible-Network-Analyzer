using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Network;

namespace NetworkAnalyzer.Filtering.Binding;

/// <summary>
/// Literal convertido para o tipo do campo. Pode ser um valor, um prefixo de rede (CIDR) ou vários valores,
/// quando um nome conhecido corresponde a mais de um número (p.ex. um nome de valor repetido).
/// </summary>
internal sealed class Literal
{
    private readonly FieldValue[] _values;

    private Literal(FieldValue[] values, EndpointAddress prefixAddress, int prefixBits)
    {
        _values = values;
        PrefixAddress = prefixAddress;
        PrefixBits = prefixBits;
    }

    /// <summary>Quantidade de bits do prefixo, ou -1 se não é um prefixo de rede.</summary>
    public int PrefixBits { get; }

    public EndpointAddress PrefixAddress { get; }

    public bool IsPrefix => PrefixBits >= 0;

    public bool IsSingle => !IsPrefix && _values.Length == 1;

    public FieldValue Value => _values[0];

    public static Literal Of(FieldValue value) => new([value], default, -1);

    public static Literal OfAny(IEnumerable<FieldValue> values) => new(values.ToArray(), default, -1);

    public static Literal OfPrefix(EndpointAddress network, int bits) => new([FieldValue.FromAddress(network)], network, bits);

    /// <summary>Igualdade do Wireshark: com prefixo, "pertence à rede"; com vários valores, "é algum deles".</summary>
    public bool Matches(in FieldValue value)
    {
        if (IsPrefix)
        {
            return value.Kind == FieldValueKind.Address && InPrefix(value.AddressValue);
        }

        foreach (var candidate in _values)
        {
            if (ValueComparer.Compare(value, candidate) == 0)
            {
                return true;
            }
        }

        return false;
    }

    private bool InPrefix(EndpointAddress address)
    {
        if (address.Kind != PrefixAddress.Kind)
        {
            return false;
        }

        Span<byte> left = stackalloc byte[16];
        Span<byte> right = stackalloc byte[16];
        address.WriteBytes(left);
        PrefixAddress.WriteBytes(right);
        var fullBytes = PrefixBits / 8;
        if (!left[..fullBytes].SequenceEqual(right[..fullBytes]))
        {
            return false;
        }

        var remaining = PrefixBits % 8;
        if (remaining == 0)
        {
            return true;
        }

        var mask = (byte)(0xFF << (8 - remaining));
        return (left[fullBytes] & mask) == (right[fullBytes] & mask);
    }
}
