using System.Globalization;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Network;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Filtering.Syntax;

namespace NetworkAnalyzer.Filtering.Binding;

/// <summary>Converte o texto de um literal para o tipo do campo comparado, com mensagens que explicam o formato esperado.</summary>
internal static partial class LiteralParser
{
    /// <summary>Campos cujo valor é uma sequência de bytes do pacote (protocolos são comparados por seus bytes).</summary>
    public static bool IsBytesLike(FieldType type) => type is FieldType.Bytes or FieldType.Protocol;

    public static bool IsInteger(FieldType type) => type is FieldType.UInt8 or FieldType.UInt16 or FieldType.UInt24
        or FieldType.UInt32 or FieldType.UInt48 or FieldType.UInt64 or FieldType.Int8 or FieldType.Int16
        or FieldType.Int32 or FieldType.Int64 or FieldType.FrameNumber;

    public static Literal Parse(ValueNode node, FieldDefinition field, bool allowPrefix)
    {
        return field.Type switch
        {
            _ when IsInteger(field.Type) => ParseInteger(node, field),
            FieldType.Boolean => ParseBoolean(node, field),
            FieldType.IPv4Address or FieldType.IPv6Address => ParseIp(node, field, allowPrefix),
            FieldType.MacAddress => ParseMac(node, field),
            FieldType.String => ParseString(node, field),
            FieldType.Bytes or FieldType.Protocol => Literal.Of(FieldValue.FromBytes(ParseBytes(node))),
            FieldType.AbsoluteTime => ParseTime(node, field),
            FieldType.RelativeTime => ParseDuration(node, field),
            _ => throw new FilterSyntaxException(
                $"{field.Abbreviation} não tem valor para comparar; use apenas “{field.Abbreviation}” para testar se está presente.",
                node.Start, node.Length),
        };
    }

    /// <summary>Bytes de um literal: texto entre aspas (UTF-8) ou pares hexadecimais separados por “:”, “-” ou “.”.</summary>
    public static byte[] ParseBytes(ValueNode node)
    {
        if (node.IsQuoted)
        {
            return Encoding.UTF8.GetBytes(node.Text);
        }

        var text = node.Text;
        var separator = text.Length > 2 ? text[2] : '\0';
        var parts = separator is ':' or '-' or '.' ? text.Split(separator) : [text];
        var bytes = new byte[parts.Length];
        for (var i = 0; i < parts.Length; i++)
        {
            if (parts[i].Length is not (1 or 2)
                || !byte.TryParse(parts[i], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out bytes[i]))
            {
                throw new FilterSyntaxException(
                    $"“{text}” não é uma sequência de bytes válida. Use pares hexadecimais separados por dois-pontos (por exemplo 47:45:54) ou um texto entre aspas.",
                    node.Start, node.Length);
            }
        }

        return bytes;
    }

    private static Literal ParseInteger(ValueNode node, FieldDefinition field)
    {
        var (min, max) = Range(field.Type);
        if (!node.IsQuoted && TryParseInteger(node.Text, out var value))
        {
            if (value < min || value > max)
            {
                var negative = value < 0 && min == 0 ? " Este campo não aceita números negativos." : string.Empty;
                throw new FilterSyntaxException(
                    string.Create(CultureInfo.InvariantCulture, $"O valor {node.Text} está fora do intervalo de {field.Abbreviation} ({min} a {max}).{negative}"),
                    node.Start, node.Length);
            }

            return Literal.Of(min < 0 ? FieldValue.FromSigned((long)value) : FieldValue.FromUnsigned((ulong)value));
        }

        // Nomes de valores conhecidos, sem diferenciar maiúsculas: ip.proto == tcp.
        if (field.ValueNames is { Count: > 0 } names)
        {
            var matches = names.Where(n => string.Equals(n.Value, node.Text, StringComparison.OrdinalIgnoreCase)).Select(n => n.Key).ToList();
            if (matches.Count > 0)
            {
                return Literal.OfAny(matches.Select(k => min < 0 ? FieldValue.FromSigned((long)k) : FieldValue.FromUnsigned(k)));
            }
        }

        var examples = field.ValueNames is { Count: > 0 } known
            ? $" ou um nome conhecido (por exemplo {string.Join(", ", known.Values.Distinct().Take(3))})"
            : string.Empty;
        throw new FilterSyntaxException(
            $"{field.Abbreviation} espera um número inteiro (decimal ou hexadecimal, como 0x1f){examples}, mas recebeu “{node.Text}”.",
            node.Start, node.Length);
    }

    /// <summary>Inteiros como no Wireshark: decimal, hexadecimal (0x), binário (0b) e octal (zero à esquerda).</summary>
    internal static bool TryParseInteger(string text, out Int128 value)
    {
        value = 0;
        var negative = text.StartsWith('-');
        var digits = negative ? text[1..] : text;
        if (digits.Length == 0)
        {
            return false;
        }

        bool ok;
        if (digits.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            ok = UInt128.TryParse(digits.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var hex) && digits.Length > 2;
            value = (Int128)hex;
        }
        else if (digits.StartsWith("0b", StringComparison.OrdinalIgnoreCase))
        {
            ok = UInt128.TryParse(digits.AsSpan(2), NumberStyles.AllowBinarySpecifier, CultureInfo.InvariantCulture, out var bin) && digits.Length > 2;
            value = (Int128)bin;
        }
        else if (digits.Length > 1 && digits[0] == '0')
        {
            ok = digits.All(c => c is >= '0' and <= '7');
            value = 0;
            if (ok)
            {
                foreach (var c in digits)
                {
                    value = (value * 8) + (c - '0');
                }
            }
        }
        else
        {
            ok = digits.All(char.IsAsciiDigit) && UInt128.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out var dec)
                && (value = (Int128)dec) >= 0;
        }

        if (ok && value > (Int128)ulong.MaxValue)
        {
            ok = false;
        }

        if (negative)
        {
            value = -value;
        }

        return ok;
    }

    private static (Int128 Min, Int128 Max) Range(FieldType type) => type switch
    {
        FieldType.UInt8 => (0, byte.MaxValue),
        FieldType.UInt16 => (0, ushort.MaxValue),
        FieldType.UInt24 => (0, 0xFF_FFFF),
        FieldType.UInt32 => (0, uint.MaxValue),
        FieldType.UInt48 => (0, 0xFFFF_FFFF_FFFF),
        FieldType.UInt64 or FieldType.FrameNumber => (0, ulong.MaxValue),
        FieldType.Int8 => (sbyte.MinValue, sbyte.MaxValue),
        FieldType.Int16 => (short.MinValue, short.MaxValue),
        FieldType.Int32 => (int.MinValue, int.MaxValue),
        _ => (long.MinValue, long.MaxValue),
    };

    private static Literal ParseBoolean(ValueNode node, FieldDefinition field)
    {
        var text = node.Text.ToLowerInvariant();
        bool? value = text switch
        {
            "true" or "1" => true,
            "false" or "0" => false,
            _ => null,
        };
        return value is { } b
            ? Literal.Of(FieldValue.FromBoolean(b))
            : throw new FilterSyntaxException(
                $"{field.Abbreviation} é verdadeiro ou falso: use true, false, 1 ou 0 (recebeu “{node.Text}”). Para testar se está presente, use só “{field.Abbreviation}”.",
                node.Start, node.Length);
    }

    private static Literal ParseIp(ValueNode node, FieldDefinition field, bool allowPrefix)
    {
        var wantV4 = field.Type == FieldType.IPv4Address;
        var family = wantV4 ? "IPv4" : "IPv6";
        var text = node.Text;
        var slash = text.IndexOf('/', StringComparison.Ordinal);
        var addressText = slash >= 0 ? text[..slash] : text;
        if (node.IsQuoted || !IPAddress.TryParse(addressText, out var ip)
            || (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && addressText.Count(c => c == '.') != 3))
        {
            var hint = !node.IsQuoted && text.Any(char.IsAsciiLetter) && !text.Contains(':')
                ? " Nomes de host não são resolvidos: use o endereço numérico."
                : string.Empty;
            throw new FilterSyntaxException($"“{text}” não é um endereço {family} válido.{hint}", node.Start, node.Length);
        }

        var address = EndpointAddress.FromIPAddress(ip);
        var isV4 = address.Kind == AddressKind.IPv4;
        if (isV4 != wantV4)
        {
            var other = wantV4 ? field.Abbreviation.Replace("ip.", "ipv6.", StringComparison.Ordinal) : field.Abbreviation.Replace("ipv6.", "ip.", StringComparison.Ordinal);
            throw new FilterSyntaxException(
                $"{field.Abbreviation} é um endereço {family}, mas “{text}” é {(isV4 ? "IPv4" : "IPv6")}. Use {other}.", node.Start, node.Length);
        }

        if (slash < 0)
        {
            return Literal.Of(FieldValue.FromAddress(address));
        }

        var maxBits = isV4 ? 32 : 128;
        if (!int.TryParse(text.AsSpan(slash + 1), NumberStyles.None, CultureInfo.InvariantCulture, out var bits) || bits > maxBits)
        {
            throw new FilterSyntaxException(
                $"Prefixo de rede inválido em “{text}”: depois da barra use um número de 0 a {maxBits}.", node.Start + slash, node.Length - slash);
        }

        if (!allowPrefix)
        {
            throw new FilterSyntaxException(
                $"Prefixos de rede como “{text}” só podem ser usados com “==”, “!=” ou “in”.", node.Start, node.Length);
        }

        return Literal.OfPrefix(address, bits);
    }

    private static Literal ParseMac(ValueNode node, FieldDefinition field)
    {
        if (!node.IsQuoted && EndpointAddress.TryParse(node.Text, out var address) && address.Kind == AddressKind.Mac)
        {
            return Literal.Of(FieldValue.FromAddress(address));
        }

        throw new FilterSyntaxException(
            $"“{node.Text}” não é um endereço MAC válido para {field.Abbreviation}. Use seis pares hexadecimais, por exemplo 00:11:22:33:44:55.",
            node.Start, node.Length);
    }

    private static Literal ParseString(ValueNode node, FieldDefinition field)
    {
        if (node.IsQuoted)
        {
            return Literal.Of(FieldValue.FromString(node.Text));
        }

        throw new FilterSyntaxException(
            $"Coloque o texto entre aspas, por exemplo: {field.Abbreviation} == \"{node.Text}\".", node.Start, node.Length);
    }

    private static Literal ParseTime(ValueNode node, FieldDefinition field)
    {
        var match = node.IsQuoted ? DateTimePattern().Match(node.Text.Trim()) : Match.Empty;
        if (!match.Success)
        {
            throw new FilterSyntaxException(
                $"{field.Abbreviation} espera data e hora entre aspas no formato \"AAAA-MM-DD HH:MM:SS\" (hora local; acrescente Z para UTC), mas recebeu “{node.Text}”.",
                node.Start, node.Length);
        }

        int Group(string name) => match.Groups[name].Success ? int.Parse(match.Groups[name].Value, CultureInfo.InvariantCulture) : 0;
        DateTime local;
        try
        {
            local = new DateTime(Group("y"), Group("mo"), Group("d"), Group("h"), Group("mi"), Group("s"), DateTimeKind.Unspecified);
        }
        catch (ArgumentOutOfRangeException)
        {
            throw new FilterSyntaxException($"A data “{node.Text}” não existe.", node.Start, node.Length);
        }

        var offset = match.Groups["z"].Success ? TimeSpan.Zero : TimeZoneInfo.Local.GetUtcOffset(local);
        var timestamp = PacketTimestamp.FromDateTimeOffset(new DateTimeOffset(local, offset));
        var fraction = match.Groups["f"].Success ? match.Groups["f"].Value.PadRight(9, '0') : "0";
        var nanoseconds = long.Parse(fraction, CultureInfo.InvariantCulture);
        return Literal.Of(FieldValue.FromTimestamp(new PacketTimestamp(timestamp.UnixNanoseconds - timestamp.NanosecondOfSecond + nanoseconds)));
    }

    private static Literal ParseDuration(ValueNode node, FieldDefinition field)
    {
        if (!node.IsQuoted && decimal.TryParse(node.Text, NumberStyles.AllowDecimalPoint | NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var seconds)
            && Math.Abs(seconds) < 9_000_000_000m)
        {
            return Literal.Of(FieldValue.FromDuration((long)decimal.Round(seconds * 1_000_000_000m)));
        }

        throw new FilterSyntaxException(
            $"{field.Abbreviation} espera uma duração em segundos, com ponto decimal (por exemplo 0.5), mas recebeu “{node.Text}”.",
            node.Start, node.Length);
    }

    [GeneratedRegex(@"^(?<y>\d{4})-(?<mo>\d{2})-(?<d>\d{2})[ T](?<h>\d{2}):(?<mi>\d{2})(?::(?<s>\d{2})(?:\.(?<f>\d{1,9}))?)?(?<z>Z)?$", RegexOptions.CultureInvariant)]
    private static partial Regex DateTimePattern();
}
