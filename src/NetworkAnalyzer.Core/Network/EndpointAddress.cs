using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;

namespace NetworkAnalyzer.Core.Network;

public enum AddressKind : byte
{
    None = 0,
    Mac = 1,
    IPv4 = 2,
    IPv6 = 3,
}

/// <summary>
/// Endereço de endpoint (MAC, IPv4 ou IPv6) em um valor de 17 bytes sem alocação,
/// comparável e utilizável como chave de dicionário em agregações de alto volume.
/// </summary>
/// <remarks>
/// Os bytes são guardados em ordem de rede, alinhados à esquerda em 128 bits
/// (<see cref="_high"/> contém os 8 primeiros bytes). A ordenação é: tipo, depois bytes em ordem de rede,
/// o que coincide com a ordem numérica natural dos endereços.
/// </remarks>
public readonly struct EndpointAddress : IEquatable<EndpointAddress>, IComparable<EndpointAddress>
{
    private readonly ulong _high;
    private readonly ulong _low;

    private EndpointAddress(AddressKind kind, ulong high, ulong low)
    {
        Kind = kind;
        _high = high;
        _low = low;
    }

    public static EndpointAddress None => default;

    public AddressKind Kind { get; }

    /// <summary>Quantidade de bytes do endereço: 6 (MAC), 4 (IPv4), 16 (IPv6) ou 0.</summary>
    public int ByteLength => GetByteLength(Kind);

    public bool IsNone => Kind == AddressKind.None;

    /// <summary>Cria a partir dos bytes em ordem de rede. O tamanho precisa corresponder ao tipo.</summary>
    public static EndpointAddress FromBytes(AddressKind kind, ReadOnlySpan<byte> bytes)
    {
        var expected = GetByteLength(kind);
        if (kind == AddressKind.None || bytes.Length != expected)
        {
            throw new ArgumentException(
                $"Endereço {kind} requer {expected} bytes, mas foram fornecidos {bytes.Length}.", nameof(bytes));
        }

        Span<byte> padded = stackalloc byte[16];
        padded.Clear();
        bytes.CopyTo(padded);
        return new EndpointAddress(
            kind,
            BinaryPrimitives.ReadUInt64BigEndian(padded),
            BinaryPrimitives.ReadUInt64BigEndian(padded[8..]));
    }

    public static EndpointAddress FromIPv4(uint networkOrderValue)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, networkOrderValue);
        return FromBytes(AddressKind.IPv4, bytes);
    }

    public static EndpointAddress FromIPAddress(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        Span<byte> bytes = stackalloc byte[16];
        if (!address.TryWriteBytes(bytes, out var written))
        {
            throw new ArgumentException("Não foi possível obter os bytes do endereço IP.", nameof(address));
        }

        return written switch
        {
            4 => FromBytes(AddressKind.IPv4, bytes[..4]),
            16 => FromBytes(AddressKind.IPv6, bytes),
            _ => throw new ArgumentException($"Tamanho de endereço IP inesperado: {written} bytes.", nameof(address)),
        };
    }

    public static EndpointAddress FromPhysicalAddress(PhysicalAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return FromBytes(AddressKind.Mac, address.GetAddressBytes());
    }

    /// <summary>Interpreta texto em notação MAC (<c>aa:bb:cc:dd:ee:ff</c>, <c>aa-bb-…</c>), IPv4 ou IPv6.</summary>
    public static bool TryParse(string? text, out EndpointAddress address)
    {
        address = default;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        text = text.Trim();
        if (TryParseMac(text, out address))
        {
            return true;
        }

        if (IPAddress.TryParse(text, out var ip))
        {
            // IPAddress.TryParse aceita formas como "1" ou "1.2"; exigimos a forma pontuada completa para IPv4.
            if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && text.Count(c => c == '.') != 3)
            {
                return false;
            }

            address = FromIPAddress(ip);
            return true;
        }

        return false;
    }

    /// <summary>Escreve os bytes do endereço em <paramref name="destination"/> e retorna a quantidade escrita.</summary>
    public int WriteBytes(Span<byte> destination)
    {
        var length = ByteLength;
        if (destination.Length < length)
        {
            throw new ArgumentException("Destino menor que o endereço.", nameof(destination));
        }

        Span<byte> full = stackalloc byte[16];
        BinaryPrimitives.WriteUInt64BigEndian(full, _high);
        BinaryPrimitives.WriteUInt64BigEndian(full[8..], _low);
        full[..length].CopyTo(destination);
        return length;
    }

    public byte[] GetBytes()
    {
        var bytes = new byte[ByteLength];
        WriteBytes(bytes);
        return bytes;
    }

    public IPAddress? ToIPAddress() =>
        Kind is AddressKind.IPv4 or AddressKind.IPv6 ? new IPAddress(GetBytes()) : null;

    /// <summary>
    /// Representação canônica: MAC em minúsculas separado por dois-pontos (como no Wireshark),
    /// IPv4 pontuado e IPv6 na forma compacta da RFC 5952.
    /// </summary>
    public override string ToString() => Kind switch
    {
        AddressKind.None => string.Empty,
        AddressKind.Mac => FormatMac(),
        _ => ToIPAddress()!.ToString(),
    };

    public bool Equals(EndpointAddress other) => Kind == other.Kind && _high == other._high && _low == other._low;

    public override bool Equals(object? obj) => obj is EndpointAddress other && Equals(other);

    public override int GetHashCode() => HashCode.Combine(Kind, _high, _low);

    public int CompareTo(EndpointAddress other)
    {
        var byKind = Kind.CompareTo(other.Kind);
        if (byKind != 0)
        {
            return byKind;
        }

        var byHigh = _high.CompareTo(other._high);
        return byHigh != 0 ? byHigh : _low.CompareTo(other._low);
    }

    public static bool operator ==(EndpointAddress left, EndpointAddress right) => left.Equals(right);
    public static bool operator !=(EndpointAddress left, EndpointAddress right) => !left.Equals(right);
    public static bool operator <(EndpointAddress left, EndpointAddress right) => left.CompareTo(right) < 0;
    public static bool operator >(EndpointAddress left, EndpointAddress right) => left.CompareTo(right) > 0;
    public static bool operator <=(EndpointAddress left, EndpointAddress right) => left.CompareTo(right) <= 0;
    public static bool operator >=(EndpointAddress left, EndpointAddress right) => left.CompareTo(right) >= 0;

    private static int GetByteLength(AddressKind kind) => kind switch
    {
        AddressKind.Mac => 6,
        AddressKind.IPv4 => 4,
        AddressKind.IPv6 => 16,
        _ => 0,
    };

    private string FormatMac()
    {
        Span<byte> bytes = stackalloc byte[6];
        WriteBytes(bytes);
        return string.Create(17, bytes.ToArray(), static (chars, b) =>
        {
            for (var i = 0; i < 6; i++)
            {
                b[i].TryFormat(chars[(i * 3)..], out _, "x2", CultureInfo.InvariantCulture);
                if (i < 5)
                {
                    chars[i * 3 + 2] = ':';
                }
            }
        });
    }

    private static bool TryParseMac(string text, out EndpointAddress address)
    {
        address = default;
        if (text.Length != 17)
        {
            return false;
        }

        var separator = text[2];
        if (separator is not (':' or '-' or '.'))
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[6];
        for (var i = 0; i < 6; i++)
        {
            if (i < 5 && text[i * 3 + 2] != separator)
            {
                return false;
            }

            if (!byte.TryParse(text.AsSpan(i * 3, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out bytes[i]))
            {
                return false;
            }
        }

        address = FromBytes(AddressKind.Mac, bytes);
        return true;
    }
}
