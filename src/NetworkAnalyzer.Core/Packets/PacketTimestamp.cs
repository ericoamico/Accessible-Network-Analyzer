using System.Globalization;

namespace NetworkAnalyzer.Core.Packets;

/// <summary>
/// Instante de captura de um pacote com precisão de nanossegundos desde a época Unix (UTC).
/// </summary>
/// <remarks>
/// PCAPNG permite resolução de nanossegundos, enquanto <see cref="DateTime"/> tem resolução de 100 ns.
/// Por isso o valor canônico é mantido como nanossegundos inteiros, e conversões para tipos do BCL
/// são explícitas e documentam a perda de precisão.
/// </remarks>
public readonly record struct PacketTimestamp(long UnixNanoseconds) : IComparable<PacketTimestamp>
{
    private const long NanosecondsPerTick = 100;
    private const long NanosecondsPerSecond = 1_000_000_000;

    public static PacketTimestamp Zero => default;

    /// <summary>Cria a partir de segundos e fração em uma resolução arbitrária (p.ex. microssegundos do PCAP).</summary>
    /// <param name="seconds">Segundos desde a época Unix.</param>
    /// <param name="fraction">Parte fracionária, expressa em unidades de <paramref name="unitsPerSecond"/>.</param>
    /// <param name="unitsPerSecond">Unidades por segundo da fração (1 000 000 para µs, 1 000 000 000 para ns).</param>
    public static PacketTimestamp FromSecondsAndFraction(long seconds, long fraction, long unitsPerSecond)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(unitsPerSecond);
        ArgumentOutOfRangeException.ThrowIfNegative(fraction);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(fraction, unitsPerSecond);

        var fractionNs = unitsPerSecond == NanosecondsPerSecond
            ? fraction
            : (long)((Int128)fraction * NanosecondsPerSecond / unitsPerSecond);

        return new PacketTimestamp(checked(seconds * NanosecondsPerSecond + fractionNs));
    }

    public static PacketTimestamp FromDateTimeOffset(DateTimeOffset value) =>
        new((value.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) * NanosecondsPerTick);

    /// <summary>Segundos inteiros desde a época Unix (arredondado para baixo).</summary>
    public long Seconds => Math.DivRem(UnixNanoseconds, NanosecondsPerSecond, out var rem) - (rem < 0 ? 1 : 0);

    /// <summary>Nanossegundos dentro do segundo (0 a 999 999 999).</summary>
    public long NanosecondOfSecond
    {
        get
        {
            var rem = UnixNanoseconds % NanosecondsPerSecond;
            return rem < 0 ? rem + NanosecondsPerSecond : rem;
        }
    }

    /// <summary>Converte para <see cref="DateTimeOffset"/> em UTC, truncando para a resolução de 100 ns.</summary>
    public DateTimeOffset ToDateTimeOffset() =>
        DateTimeOffset.UnixEpoch.AddTicks(Math.DivRem(UnixNanoseconds, NanosecondsPerTick, out var rem) - (rem < 0 ? 1 : 0));

    /// <summary>Diferença exata entre dois instantes, em nanossegundos.</summary>
    public long NanosecondsSince(PacketTimestamp earlier) => checked(UnixNanoseconds - earlier.UnixNanoseconds);

    /// <summary>Diferença como <see cref="TimeSpan"/> (truncada para 100 ns).</summary>
    public TimeSpan Subtract(PacketTimestamp earlier) => TimeSpan.FromTicks(NanosecondsSince(earlier) / NanosecondsPerTick);

    public int CompareTo(PacketTimestamp other) => UnixNanoseconds.CompareTo(other.UnixNanoseconds);

    public static bool operator <(PacketTimestamp left, PacketTimestamp right) => left.UnixNanoseconds < right.UnixNanoseconds;
    public static bool operator >(PacketTimestamp left, PacketTimestamp right) => left.UnixNanoseconds > right.UnixNanoseconds;
    public static bool operator <=(PacketTimestamp left, PacketTimestamp right) => left.UnixNanoseconds <= right.UnixNanoseconds;
    public static bool operator >=(PacketTimestamp left, PacketTimestamp right) => left.UnixNanoseconds >= right.UnixNanoseconds;

    /// <summary>Formato ISO 8601 em UTC com nanossegundos, p.ex. <c>2026-12-16T10:41:02.123456789Z</c>.</summary>
    public override string ToString()
    {
        var whole = DateTimeOffset.FromUnixTimeSeconds(Seconds);
        return string.Create(CultureInfo.InvariantCulture, $"{whole:yyyy-MM-ddTHH:mm:ss}.{NanosecondOfSecond:D9}Z");
    }
}
