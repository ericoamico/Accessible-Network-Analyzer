using System.Globalization;
using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.App.Presentation;

/// <summary>Formatação de textos lidos pelo leitor de tela: números por extenso de unidade, durações em palavras.</summary>
public static class TextFormatting
{
    /// <summary>"1 pacote", "1.234 pacotes".</summary>
    public static string Count(long value, string singular, string plural, CultureInfo culture) =>
        value == 1 ? $"1 {singular}" : $"{value.ToString("N0", culture)} {plural}";

    /// <summary>Duração em palavras: "5 segundos", "1 minuto e 5 segundos", "2 horas, 3 minutos e 1 segundo".</summary>
    public static string Duration(TimeSpan duration, CultureInfo culture)
    {
        if (duration < TimeSpan.FromSeconds(1))
        {
            return "menos de 1 segundo";
        }

        var parts = new List<string>(3);
        var hours = (long)duration.TotalHours;
        if (hours > 0)
        {
            parts.Add(Count(hours, "hora", "horas", culture));
        }

        if (duration.Minutes > 0)
        {
            parts.Add(Count(duration.Minutes, "minuto", "minutos", culture));
        }

        if (duration.Seconds > 0)
        {
            parts.Add(Count(duration.Seconds, "segundo", "segundos", culture));
        }

        return parts.Count == 1 ? parts[0] : $"{string.Join(", ", parts[..^1])} e {parts[^1]}";
    }

    /// <summary>Nome do tipo de enlace para exibição.</summary>
    public static string LinkLayer(LinkType linkType) => linkType switch
    {
        LinkType.Ethernet => "Ethernet",
        LinkType.Null or LinkType.Loop => "Loopback",
        LinkType.Raw or LinkType.Ipv4 or LinkType.Ipv6 => "IP bruto",
        LinkType.Ieee80211 => "Wi-Fi 802.11",
        LinkType.Ieee80211Radiotap => "Wi-Fi 802.11 com Radiotap",
        LinkType.LinuxSll or LinkType.LinuxSll2 => "Linux cooked",
        _ => $"Enlace {(ushort)linkType}",
    };
}
