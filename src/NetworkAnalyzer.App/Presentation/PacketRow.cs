using System.Globalization;
using System.Text;
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.App.Presentation;

/// <summary>
/// Linha da lista de pacotes. Criada sob demanda a partir do índice do armazenamento; a igualdade por valor permite
/// que a lista virtualizada reconheça a mesma linha recriada (seleção preservada).
/// </summary>
/// <param name="Index">Posição no armazenamento (0-based).</param>
/// <param name="Time">Segundos desde o primeiro pacote da captura.</param>
/// <param name="Length">Tamanho original do pacote no fio, em bytes.</param>
/// <param name="AutomationName">Resumo da linha lido pelo leitor de tela.</param>
public sealed record PacketRow(
    long Index,
    long Number,
    string Time,
    string Source,
    string Destination,
    string Protocol,
    int Length,
    string Info,
    PacketRecordFlags Flags,
    string AutomationName)
{
    public static PacketRow Create(long index, in PacketRecord record, in PacketDescription description, PacketTimestamp firstTimestamp, CultureInfo culture)
    {
        ArgumentNullException.ThrowIfNull(culture);
        var summary = description.Summary;
        var source = summary.DisplaySource.IsNone ? string.Empty : summary.DisplaySource.ToString();
        var destination = summary.DisplayDestination.IsNone ? string.Empty : summary.DisplayDestination.ToString();
        var flags = record.Flags | summary.Flags;
        var seconds = record.Timestamp.NanosecondsSince(firstTimestamp) / 1_000_000_000d;
        var time = seconds.ToString("F6", culture);
        return new PacketRow(index, record.FrameNumber, time, source, destination, description.Protocol, record.OriginalLength,
            description.Info, flags, Describe(record, time, source, destination, description.Protocol, description.Info, flags, culture));
    }

    /// <summary>Linha de um pacote cujos bytes não puderam ser lidos (p.ex. armazenamento já descartado).</summary>
    public static PacketRow Unavailable(long index, in PacketRecord record, PacketTimestamp firstTimestamp, string reason, CultureInfo culture)
    {
        var description = new PacketDescription(default, TextFormatting.LinkLayer(record.LinkType), reason);
        return Create(index, record, description, firstTimestamp, culture);
    }

    /// <summary>
    /// Ordem pensada para a leitura em voz: o que identifica o pacote (número, protocolo, endereços, Info) vem antes
    /// dos detalhes que costumam ser pulados (tamanho e tempo).
    /// </summary>
    private static string Describe(in PacketRecord record, string time, string source, string destination, string protocol,
        string info, PacketRecordFlags flags, CultureInfo culture)
    {
        var text = new StringBuilder(128);
        text.Append("Pacote ").Append(record.FrameNumber.ToString("N0", culture)).Append(", ").Append(protocol);
        if (source.Length > 0 || destination.Length > 0)
        {
            text.Append(", de ").Append(source.Length > 0 ? source : "origem desconhecida")
                .Append(" para ").Append(destination.Length > 0 ? destination : "destino desconhecido");
        }

        text.Append(", ").Append(info);
        if (flags.HasFlag(PacketRecordFlags.Malformed))
        {
            text.Append(", malformado");
        }
        else if (flags.HasFlag(PacketRecordFlags.HasWarnings))
        {
            text.Append(", com avisos");
        }

        text.Append(", ").Append(TextFormatting.Count(record.OriginalLength, "byte", "bytes", culture));
        if (record.CapturedLength < record.OriginalLength)
        {
            text.Append(" (").Append(record.CapturedLength.ToString("N0", culture)).Append(" capturados)");
        }

        text.Append(", ").Append(time).Append(" segundos");
        return text.ToString();
    }

    /// <summary>Colunas separadas por tabulação, para colar em planilhas e editores.</summary>
    public string ToClipboardText() =>
        string.Join('\t', Number.ToString(CultureInfo.InvariantCulture), Time, Source, Destination, Protocol,
            Length.ToString(CultureInfo.InvariantCulture), Info);
}
