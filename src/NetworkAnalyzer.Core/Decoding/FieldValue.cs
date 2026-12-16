using System.Globalization;
using NetworkAnalyzer.Core.Network;
using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.Core.Decoding;

public enum FieldValueKind : byte
{
    None,
    Boolean,
    Unsigned,
    Signed,
    Address,
    Bytes,
    String,
    Timestamp,
    Duration,
}

/// <summary>
/// Valor tipado de um campo extraído de um pacote. Usado por filtros, cópia e exportação.
/// </summary>
/// <remarks>
/// Para <see cref="FieldValueKind.Bytes"/>, o valor referencia memória do frame; quem precisar retê-lo
/// além do tempo de vida do frame deve copiá-lo (<see cref="Detach"/>).
/// </remarks>
public readonly struct FieldValue : IEquatable<FieldValue>
{
    private readonly ulong _bits;
    private readonly EndpointAddress _address;
    private readonly object? _reference;

    private FieldValue(FieldValueKind kind, ulong bits = 0, EndpointAddress address = default, object? reference = null, ReadOnlyMemory<byte> bytes = default)
    {
        Kind = kind;
        _bits = bits;
        _address = address;
        _reference = reference;
        BytesValue = bytes;
    }

    public static FieldValue None => default;

    public FieldValueKind Kind { get; }

    public bool IsNone => Kind == FieldValueKind.None;

    public static FieldValue FromBoolean(bool value) => new(FieldValueKind.Boolean, value ? 1UL : 0UL);

    public static FieldValue FromUnsigned(ulong value) => new(FieldValueKind.Unsigned, value);

    public static FieldValue FromSigned(long value) => new(FieldValueKind.Signed, unchecked((ulong)value));

    public static FieldValue FromAddress(EndpointAddress value) => new(FieldValueKind.Address, address: value);

    public static FieldValue FromBytes(ReadOnlyMemory<byte> value) => new(FieldValueKind.Bytes, bytes: value);

    public static FieldValue FromString(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return new(FieldValueKind.String, reference: value);
    }

    public static FieldValue FromTimestamp(PacketTimestamp value) => new(FieldValueKind.Timestamp, unchecked((ulong)value.UnixNanoseconds));

    /// <summary>Duração relativa em nanossegundos.</summary>
    public static FieldValue FromDuration(long nanoseconds) => new(FieldValueKind.Duration, unchecked((ulong)nanoseconds));

    public bool BooleanValue => Expect(FieldValueKind.Boolean)._bits != 0;

    public ulong UnsignedValue => Expect(FieldValueKind.Unsigned)._bits;

    public long SignedValue => unchecked((long)Expect(FieldValueKind.Signed)._bits);

    public EndpointAddress AddressValue => Expect(FieldValueKind.Address)._address;

    public ReadOnlyMemory<byte> BytesValue { get; }

    public string StringValue => (string)Expect(FieldValueKind.String)._reference!;

    public PacketTimestamp TimestampValue => new(unchecked((long)Expect(FieldValueKind.Timestamp)._bits));

    public long DurationNanoseconds => unchecked((long)Expect(FieldValueKind.Duration)._bits);

    /// <summary>Retorna uma cópia que não referencia a memória do frame.</summary>
    public FieldValue Detach() =>
        Kind == FieldValueKind.Bytes ? FromBytes(BytesValue.ToArray()) : this;

    public bool Equals(FieldValue other)
    {
        if (Kind != other.Kind)
        {
            return false;
        }

        return Kind switch
        {
            FieldValueKind.None => true,
            FieldValueKind.Address => _address == other._address,
            FieldValueKind.Bytes => BytesValue.Span.SequenceEqual(other.BytesValue.Span),
            FieldValueKind.String => string.Equals((string?)_reference, (string?)other._reference, StringComparison.Ordinal),
            _ => _bits == other._bits,
        };
    }

    public override bool Equals(object? obj) => obj is FieldValue other && Equals(other);

    public override int GetHashCode()
    {
        switch (Kind)
        {
            case FieldValueKind.Address:
                return HashCode.Combine(Kind, _address);
            case FieldValueKind.String:
                return HashCode.Combine(Kind, StringComparer.Ordinal.GetHashCode((string)_reference!));
            case FieldValueKind.Bytes:
                var hash = new HashCode();
                hash.Add(Kind);
                hash.AddBytes(BytesValue.Span);
                return hash.ToHashCode();
            default:
                return HashCode.Combine(Kind, _bits);
        }
    }

    public static bool operator ==(FieldValue left, FieldValue right) => left.Equals(right);

    public static bool operator !=(FieldValue left, FieldValue right) => !left.Equals(right);

    /// <summary>Representação neutra (invariante) do valor bruto, sem nomes de valores.</summary>
    public override string ToString() => Kind switch
    {
        FieldValueKind.None => string.Empty,
        FieldValueKind.Boolean => BooleanValue ? "True" : "False",
        FieldValueKind.Unsigned => UnsignedValue.ToString(CultureInfo.InvariantCulture),
        FieldValueKind.Signed => SignedValue.ToString(CultureInfo.InvariantCulture),
        FieldValueKind.Address => _address.ToString(),
        FieldValueKind.Bytes => Convert.ToHexStringLower(BytesValue.Span),
        FieldValueKind.String => StringValue,
        FieldValueKind.Timestamp => TimestampValue.ToString(),
        FieldValueKind.Duration => (DurationNanoseconds / 1e9).ToString("0.000000000", CultureInfo.InvariantCulture) + " s",
        _ => string.Empty,
    };

    private FieldValue Expect(FieldValueKind kind)
    {
        if (Kind != kind)
        {
            throw new InvalidOperationException($"O valor é do tipo {Kind}, não {kind}.");
        }

        return this;
    }
}
