using System.Globalization;
using System.Text;
using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Workspace;

namespace NetworkAnalyzer.App.Presentation;

/// <summary>Textos de status da captura: a barra de status (resumo) e a leitura sob demanda (detalhada).</summary>
public static class CaptureStatusFormatter
{
    public const string EmptyMessage = "Nenhuma captura em andamento e nenhum arquivo aberto.";

    public static string Format(WorkspaceSnapshot snapshot, CultureInfo culture, bool detailed = false)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(culture);
        if (snapshot.Source == WorkspaceSource.Empty)
        {
            return EmptyMessage;
        }

        var stats = snapshot.CaptureStatistics;
        var subject = Subject(snapshot);
        var packets = TextFormatting.Count(snapshot.TotalPackets, "pacote", "pacotes", culture);
        var duration = TextFormatting.Duration(stats.Elapsed, culture);
        var text = new StringBuilder(snapshot.CaptureState switch
        {
            CaptureState.Idle or CaptureState.Starting => $"Iniciando {subject.ToLowerInvariantFirst()}.",
            CaptureState.Running => snapshot.Source == WorkspaceSource.Replay
                ? $"Reproduzindo {snapshot.SourceName}: {packets}, duração {duration}."
                : $"Capturando em {snapshot.SourceName}: {packets}, duração {duration}.",
            CaptureState.Paused =>
                $"{subject} pausada: {packets}, duração {duration}. " +
                $"{TextFormatting.Count(stats.IgnoredWhilePaused, "pacote ignorado", "pacotes ignorados", culture)} durante a pausa.",
            CaptureState.Stopping => $"Parando {subject.ToLowerInvariantFirst()}: {packets} armazenados até agora.",
            CaptureState.Stopped => $"{subject} parada: {packets} em {duration}.",
            CaptureState.Faulted =>
                $"{subject} interrompida por erro: {snapshot.Error?.Describe() ?? "erro desconhecido."} {packets} preservados.",
            _ => $"{subject}: {packets}.",
        });

        if (snapshot.TotalDropped > 0 || detailed)
        {
            text.Append(' ').Append(TextFormatting.Count(snapshot.TotalDropped, "pacote descartado", "pacotes descartados", culture)).Append('.');
        }

        if (detailed)
        {
            AppendDetails(text, snapshot, culture);
        }

        return text.ToString();
    }

    private static string Subject(WorkspaceSnapshot snapshot) =>
        snapshot.Source == WorkspaceSource.Replay ? $"Reprodução de {snapshot.SourceName}" : $"Captura em {snapshot.SourceName}";

    private static void AppendDetails(StringBuilder text, WorkspaceSnapshot snapshot, CultureInfo culture)
    {
        var stats = snapshot.CaptureStatistics;
        if (snapshot.TotalDropped > 0)
        {
            var causes = new List<string>(3);
            if (stats.DroppedByKernel is > 0)
            {
                causes.Add($"{stats.DroppedByKernel.Value.ToString("N0", culture)} pelo driver");
            }

            if (stats.DroppedByInterface is > 0)
            {
                causes.Add($"{stats.DroppedByInterface.Value.ToString("N0", culture)} pela interface");
            }

            if (stats.DroppedByApplication > 0)
            {
                causes.Add($"{stats.DroppedByApplication.ToString("N0", culture)} pela fila da aplicação");
            }

            text.Append(" Descartes: ").Append(string.Join(", ", causes)).Append('.');
        }

        if (stats.Elapsed >= TimeSpan.FromSeconds(1))
        {
            var rate = stats.PacketsReceived / stats.Elapsed.TotalSeconds;
            text.Append(" Taxa média: ").Append(TextFormatting.Count((long)Math.Round(rate), "pacote", "pacotes", culture)).Append(" por segundo.");
        }

        if (stats.BytesReceived > 0)
        {
            text.Append(" Volume: ").Append(FormatBytes(stats.BytesReceived, culture)).Append('.');
        }
    }

    private static string FormatBytes(long bytes, CultureInfo culture) => bytes switch
    {
        < 1024 => TextFormatting.Count(bytes, "byte", "bytes", culture),
        < 1024 * 1024 => $"{(bytes / 1024d).ToString("N1", culture)} KB",
        < 1024L * 1024 * 1024 => $"{(bytes / (1024d * 1024)).ToString("N1", culture)} MB",
        _ => $"{(bytes / (1024d * 1024 * 1024)).ToString("N2", culture)} GB",
    };

    private static string ToLowerInvariantFirst(this string value) =>
        value.Length == 0 ? value : char.ToLowerInvariant(value[0]) + value[1..];
}
