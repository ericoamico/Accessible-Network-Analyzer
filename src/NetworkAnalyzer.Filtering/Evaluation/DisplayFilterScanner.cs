using NetworkAnalyzer.Core.Common;
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Filtering;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Core.Storage;

namespace NetworkAnalyzer.Filtering.Evaluation;

/// <summary>
/// Aplica um filtro a um trecho do armazenamento em paralelo, por blocos, preservando a ordem dos pacotes.
/// Deixa um núcleo livre para a interface e informa o progresso no máximo algumas vezes por segundo.
/// </summary>
public sealed class DisplayFilterScanner(IPacketDissector dissector, TimeProvider? timeProvider = null) : IDisplayFilterScanner
{
    public const string OperationName = "Aplicando filtro";

    /// <summary>Pacotes por bloco: pequeno o bastante para cancelar rápido, grande o bastante para diluir o custo.</summary>
    internal const int ChunkSize = 2048;

    private static readonly TimeSpan ProgressInterval = TimeSpan.FromMilliseconds(200);

    private readonly IPacketDissector _dissector = dissector ?? throw new ArgumentNullException(nameof(dissector));
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    public Task<FilterScanResult> ScanAsync(
        IPacketStore store,
        IDisplayFilter filter,
        long start,
        long end,
        IProgress<OperationProgress>? progress,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(filter);
        ArgumentOutOfRangeException.ThrowIfNegative(start);
        ArgumentOutOfRangeException.ThrowIfLessThan(end, start);
        return Task.Run(() => Scan(store, filter, start, end, progress, cancellationToken), cancellationToken);
    }

    private FilterScanResult Scan(IPacketStore store, IDisplayFilter filter, long start, long end, IProgress<OperationProgress>? progress, CancellationToken cancellationToken)
    {
        var total = end - start;
        var chunkCount = (int)((total + ChunkSize - 1) / ChunkSize);
        var results = new List<long>[chunkCount];
        long completed = 0;
        long unreadable = 0;
        var lastReport = _time.GetTimestamp();
        var reportLock = new object();
        progress?.Report(new OperationProgress(OperationName, 0, total));

        var options = new ParallelOptions
        {
            CancellationToken = cancellationToken,
            MaxDegreeOfParallelism = Math.Max(1, Environment.ProcessorCount - 1),
        };

        Parallel.For(
            0,
            chunkCount,
            options,
            () => new Worker(new PacketFilter(_dissector, filter)),
            (chunk, _, worker) =>
            {
                var from = start + ((long)chunk * ChunkSize);
                var to = Math.Min(end, from + ChunkSize);
                var matches = new List<long>();
                for (var index = from; index < to; index++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    switch (worker.Evaluate(store, index))
                    {
                        case Outcome.Match:
                            matches.Add(index);
                            break;
                        case Outcome.Unreadable:
                            Interlocked.Increment(ref unreadable);
                            break;
                    }
                }

                results[chunk] = matches;
                var done = Interlocked.Add(ref completed, to - from);
                if (progress is not null)
                {
                    lock (reportLock)
                    {
                        if (_time.GetElapsedTime(lastReport) >= ProgressInterval)
                        {
                            lastReport = _time.GetTimestamp();
                            progress.Report(new OperationProgress(OperationName, done, total));
                        }
                    }
                }

                return worker;
            },
            _ => { });

        var all = new List<long>(results.Sum(r => r.Count));
        foreach (var chunk in results)
        {
            all.AddRange(chunk);
        }

        progress?.Report(new OperationProgress(OperationName, total, total));
        return new FilterScanResult(all, start, end, unreadable);
    }

    private enum Outcome
    {
        NoMatch,
        Match,
        Unreadable,
    }

    private sealed class Worker(PacketFilter filter)
    {
        private byte[] _buffer = new byte[2048];

        public Outcome Evaluate(IPacketStore store, long index)
        {
            var record = store.GetRecord(index);
            if (_buffer.Length < record.CapturedLength)
            {
                _buffer = new byte[Math.Max(record.CapturedLength, _buffer.Length * 2)];
            }

            int read;
            try
            {
                read = store.ReadFrame(index, _buffer);
            }
            catch (IOException)
            {
                // Um pacote ilegível não pode interromper a filtragem dos demais; ele é contado e omitido.
                return Outcome.Unreadable;
            }

            var frame = new FrameView(record.FrameNumber, record.Timestamp, record.LinkType, record.InterfaceId, record.OriginalLength, _buffer.AsMemory(0, read));
            return filter.Matches(frame) ? Outcome.Match : Outcome.NoMatch;
        }
    }
}
