using Microsoft.Extensions.Logging;
using NetworkAnalyzer.Capture.Sessions;
using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Core.Storage;

namespace NetworkAnalyzer.Capture.Replay;

/// <summary>
/// Reproduz um arquivo PCAP/PCAPNG como origem de captura, com os intervalos originais ou a uma taxa fixa.
/// Os pacotes recebem o horário atual, como numa captura ao vivo.
/// </summary>
internal sealed class ReplayBackend(
    ReplayOptions options,
    ICaptureFileReader reader,
    TimeProvider timeProvider,
    ILogger logger) : ICaptureBackend
{
    /// <summary>Atrasos menores que isto são acumulados, porque o temporizador do sistema não tem essa resolução.</summary>
    private static readonly TimeSpan MinimumDelay = TimeSpan.FromMilliseconds(1);

    private CancellationTokenSource? _cts;
    private Task? _loop;

    public string SourceName { get; } = Path.GetFileName(options.FilePath);

    public void Open()
    {
        if (options.PacketsPerSecond is { } rate && (double.IsNaN(rate) || rate <= 0))
        {
            throw new CaptureException(new CaptureError(
                CaptureErrorKind.InvalidSourceFile,
                "A taxa de reprodução deve ser maior que zero.",
                "Informe a quantidade de pacotes por segundo, por exemplo 5000."));
        }

        try
        {
            using var stream = OpenStream();
            if (reader.DetectFormat(stream) == CaptureFileFormat.Unknown)
            {
                throw new CaptureException(new CaptureError(
                    CaptureErrorKind.InvalidSourceFile,
                    $"O arquivo \"{Path.GetFileName(options.FilePath)}\" não é uma captura PCAP ou PCAPNG.",
                    "Escolha um arquivo .pcap ou .pcapng."));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new CaptureException(
                new CaptureError(
                    CaptureErrorKind.InvalidSourceFile,
                    $"Não foi possível abrir o arquivo \"{options.FilePath}\": {ex.Message}",
                    "Verifique se o arquivo existe e se você tem permissão para lê-lo.",
                    ex.ToString()),
                ex);
        }
    }

    public void Start(FrameCallback onFrame, Action<CaptureError?> onStopped)
    {
        if (_loop is not null)
        {
            throw new InvalidOperationException("A reprodução já foi iniciada.");
        }

        _cts = new CancellationTokenSource();
        var token = _cts.Token;
        _loop = Task.Run(() => RunAsync(onFrame, onStopped, token), CancellationToken.None);
    }

    public void Stop()
    {
        var cts = _cts;
        if (cts is null)
        {
            return;
        }

        cts.Cancel();
        try
        {
            _loop?.Wait(TimeSpan.FromSeconds(10));
        }
        catch (AggregateException)
        {
            // Exceções já tratadas em RunAsync.
        }
    }

    public KernelStatistics? GetKernelStatistics() => null;

    public void Dispose()
    {
        Stop();
        _cts?.Dispose();
    }

    private async Task RunAsync(FrameCallback onFrame, Action<CaptureError?> onStopped, CancellationToken token)
    {
        CaptureError? error = null;
        try
        {
            do
            {
                var delivered = await ReplayPassAsync(onFrame, token).ConfigureAwait(false);
                if (delivered == 0)
                {
                    error = new CaptureError(
                        CaptureErrorKind.InvalidSourceFile,
                        $"O arquivo \"{Path.GetFileName(options.FilePath)}\" não contém pacotes.",
                        "Escolha outro arquivo de captura.");
                    break;
                }
            }
            while (options.Loop && !token.IsCancellationRequested);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            return; // Parada solicitada.
        }
        catch (CaptureFileFormatException ex)
        {
            error = new CaptureError(
                CaptureErrorKind.InvalidSourceFile,
                $"O arquivo de captura está corrompido: {ex.Message}.",
                "Os pacotes anteriores ao problema foram reproduzidos.",
                ex.ToString());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            error = new CaptureError(
                CaptureErrorKind.InvalidSourceFile,
                $"Falha ao ler o arquivo durante a reprodução: {ex.Message}",
                null,
                ex.ToString());
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Falha inesperada na reprodução de {File}.", options.FilePath);
            error = new CaptureError(CaptureErrorKind.Unexpected, $"Falha inesperada na reprodução: {ex.Message}", null, ex.ToString());
        }

        if (!token.IsCancellationRequested)
        {
            onStopped(error);
        }
    }

    private async Task<long> ReplayPassAsync(FrameCallback onFrame, CancellationToken token)
    {
        await using var stream = OpenStream();
        var passStart = timeProvider.GetTimestamp();
        PacketTimestamp? firstTimestamp = null;
        long delivered = 0;

        await foreach (var indexed in reader.ReadAsync(stream, token).ConfigureAwait(false))
        {
            var frame = indexed.Frame;
            firstTimestamp ??= frame.Timestamp;
            var due = options.PacketsPerSecond is { } rate
                ? TimeSpan.FromSeconds(delivered / rate)
                : TimeSpan.FromTicks(Math.Max(0, frame.Timestamp.NanosecondsSince(firstTimestamp.Value) / 100));
            var wait = due - timeProvider.GetElapsedTime(passStart);
            if (wait >= MinimumDelay)
            {
                await Task.Delay(wait, timeProvider, token).ConfigureAwait(false);
            }

            token.ThrowIfCancellationRequested();
            onFrame(
                frame.Data.Span,
                PacketTimestamp.FromDateTimeOffset(timeProvider.GetUtcNow()),
                frame.OriginalLength,
                frame.LinkType,
                frame.InterfaceId);
            delivered++;
        }

        return delivered;
    }

    private FileStream OpenStream() =>
        new(options.FilePath, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, FileOptions.Asynchronous | FileOptions.SequentialScan);
}
