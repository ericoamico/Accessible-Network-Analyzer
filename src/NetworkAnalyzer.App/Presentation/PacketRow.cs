using System.Globalization;
using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.App.Presentation;

/// <summary>
/// Linha da lista de pacotes. Criada sob demanda a partir do índice do armazenamento; a igualdade por valor permite
/// que a lista virtualizada reconheça a mesma linha recriada (seleção preservada).
/// </summary>
/// <param name="Time">Segundos desde o primeiro pacote da captura.</param>
/// <param name="Length">Tamanho original do pacote no fio, em bytes.</param>
/// <param name="AutomationName">Resumo da linha lido pelo leitor de tela.</param>
public sealed record PacketRow(long Number, string Time, int Length, string LinkLayer, string AutomationName)
{
    public static PacketRow Create(in PacketRecord record, PacketTimestamp firstTimestamp, CultureInfo culture)
    {
        var seconds = record.Timestamp.NanosecondsSince(firstTimestamp) / 1_000_000_000d;
        var time = seconds.ToString("F6", culture);
        var linkLayer = TextFormatting.LinkLayer(record.LinkType);
        var size = record.CapturedLength < record.OriginalLength
            ? $"{record.OriginalLength.ToString("N0", culture)} bytes, {record.CapturedLength.ToString("N0", culture)} capturados"
            : TextFormatting.Count(record.OriginalLength, "byte", "bytes", culture);
        var name = $"Pacote {record.FrameNumber.ToString("N0", culture)}, {time} segundos, {size}, {linkLayer}";
        return new PacketRow(record.FrameNumber, time, record.OriginalLength, linkLayer, name);
    }
}
