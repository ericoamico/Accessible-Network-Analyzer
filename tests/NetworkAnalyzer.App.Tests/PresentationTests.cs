using System.Collections.Specialized;
using System.Globalization;
using NetworkAnalyzer.App.Presentation;
using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Core.Workspace;

namespace NetworkAnalyzer.App.Tests;

public class PresentationTests
{
    private static readonly CultureInfo PtBr = CultureInfo.GetCultureInfo("pt-BR");

    [Theory]
    [InlineData(0.4, "menos de 1 segundo")]
    [InlineData(1, "1 segundo")]
    [InlineData(65, "1 minuto e 5 segundos")]
    [InlineData(120, "2 minutos")]
    [InlineData(3600 + 180 + 1, "1 hora, 3 minutos e 1 segundo")]
    [InlineData(90000, "25 horas")]
    public void Duration_IsReadableInWords(double seconds, string expected) =>
        Assert.Equal(expected, TextFormatting.Duration(TimeSpan.FromSeconds(seconds), PtBr));

    [Theory]
    [InlineData(0, "0 pacotes")]
    [InlineData(1, "1 pacote")]
    [InlineData(12345, "12.345 pacotes")]
    public void Count_UsesSingularAndThousandsSeparator(long value, string expected) =>
        Assert.Equal(expected, TextFormatting.Count(value, "pacote", "pacotes", PtBr));

    [Fact]
    public void PacketRow_DescribesTimeSizeAndTruncation()
    {
        var first = new PacketTimestamp(1_000_000_000);
        var record = new PacketRecord(42, 0, new PacketTimestamp(1_250_000_000), 96, 1514, 0, LinkType.Ethernet, 0, 0, 0, 0, PacketRecordFlags.Truncated);

        var row = PacketRow.Create(record, first, PtBr);

        Assert.Equal(42, row.Number);
        Assert.Equal("0,250000", row.Time);
        Assert.Equal(1514, row.Length);
        Assert.Equal("Ethernet", row.LinkLayer);
        Assert.Equal("Pacote 42, 0,250000 segundos, 1.514 bytes, 96 capturados, Ethernet", row.AutomationName);
    }

    [Fact]
    public void PacketList_GrowsItemByItem_WithLimitPerCall()
    {
        var list = new PacketListCollection(PtBr);
        var events = new List<NotifyCollectionChangedEventArgs>();
        list.CollectionChanged += (_, e) => events.Add(e);
        list.Reset(new FakePacketStore(5));
        events.Clear();

        var remaining = list.GrowTo(5, maxItems: 3);

        Assert.Equal(2, remaining);
        Assert.Equal(3, list.Count);
        Assert.All(events, e => Assert.Equal(NotifyCollectionChangedAction.Add, e.Action));
        Assert.Equal([0, 1, 2], events.Select(e => e.NewStartingIndex));
        Assert.Equal(list[2], events[2].NewItems![0]);

        Assert.Equal(0, list.GrowTo(5, maxItems: 3));
        Assert.Equal(5, list.Count);
    }

    [Fact]
    public void PacketList_NeverGrowsBeyondTheStore()
    {
        var list = new PacketListCollection(PtBr);
        var store = new FakePacketStore(2);
        list.Reset(store);

        Assert.Equal(0, list.GrowTo(10, 100));
        Assert.Equal(2, list.Count);
    }

    [Fact]
    public void PacketList_RowsAreEqualWhenRecreated_AndIndexOfUsesFrameNumber()
    {
        var list = new PacketListCollection(PtBr);
        list.Reset(new FakePacketStore(10));
        list.GrowTo(10, 100);

        var row = list[7];

        Assert.Equal(row, list[7]); // Recriada pela lista virtualizada: mesma linha.
        Assert.Equal(7, list.IndexOf(row));
        Assert.Equal(-1, list.IndexOf(row with { Length = 1 }));
        Assert.Equal(-1, list.IndexOf("outra coisa"));
        Assert.Equal("0,000000", list[0].Time);
        Assert.Equal("0,010500", list[7].Time);
    }

    [Fact]
    public void PacketList_ResetStartsOver()
    {
        var list = new PacketListCollection(PtBr);
        list.Reset(new FakePacketStore(3));
        list.GrowTo(3, 10);
        NotifyCollectionChangedAction? action = null;
        list.CollectionChanged += (_, e) => action = e.Action;

        list.Reset(new FakePacketStore(1));

        Assert.Equal(NotifyCollectionChangedAction.Reset, action);
        Assert.Empty(list);
        Assert.Throws<ArgumentOutOfRangeException>(() => list[0]);
    }

    [Fact]
    public void Status_Empty()
    {
        Assert.Equal(CaptureStatusFormatter.EmptyMessage, CaptureStatusFormatter.Format(WorkspaceSnapshot.Empty, PtBr));
    }

    [Fact]
    public void Status_Running_IncludesDropsOnlyWhenPresent()
    {
        var stats = CaptureStatistics.Empty with { PacketsReceived = 1500, Elapsed = TimeSpan.FromSeconds(65) };
        var snapshot = FakeWorkspace.Snapshot(CaptureState.Running, 1500, stats: stats);

        Assert.Equal("Capturando em Ethernet: 1.500 pacotes, duração 1 minuto e 5 segundos.", CaptureStatusFormatter.Format(snapshot, PtBr));

        var dropping = snapshot with { CaptureStatistics = stats with { DroppedByKernel = 4, DroppedByApplication = 1 } };
        Assert.EndsWith("5 pacotes descartados.", CaptureStatusFormatter.Format(dropping, PtBr), StringComparison.Ordinal);
    }

    [Fact]
    public void Status_Detailed_ExplainsDropCausesRateAndVolume()
    {
        var stats = new CaptureStatistics(1000, 2 * 1024 * 1024, 4, null, 1, 0, TimeSpan.FromSeconds(10));
        var snapshot = FakeWorkspace.Snapshot(CaptureState.Running, 1000, stats: stats);

        var text = CaptureStatusFormatter.Format(snapshot, PtBr, detailed: true);

        Assert.Contains("Descartes: 4 pelo driver, 1 pela fila da aplicação.", text, StringComparison.Ordinal);
        Assert.Contains("Taxa média: 100 pacotes por segundo.", text, StringComparison.Ordinal);
        Assert.Contains("Volume: 2,0 MB.", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Status_Paused_Stopped_Faulted_AndReplay()
    {
        var paused = FakeWorkspace.Snapshot(CaptureState.Paused, 10, stats: CaptureStatistics.Empty with { IgnoredWhilePaused = 3 });
        Assert.StartsWith("Captura em Ethernet pausada: 10 pacotes", CaptureStatusFormatter.Format(paused, PtBr), StringComparison.Ordinal);
        Assert.Contains("3 pacotes ignorados durante a pausa.", CaptureStatusFormatter.Format(paused, PtBr), StringComparison.Ordinal);

        var stopped = FakeWorkspace.Snapshot(CaptureState.Stopped, 1, source: WorkspaceSource.Replay, stats: CaptureStatistics.Empty with { Elapsed = TimeSpan.FromSeconds(2) });
        Assert.Equal("Reprodução de exemplo.pcapng parada: 1 pacote em 2 segundos.", CaptureStatusFormatter.Format(stopped, PtBr));

        var faulted = FakeWorkspace.Snapshot(
            CaptureState.Faulted, 7, error: new CaptureError(CaptureErrorKind.StorageFailure, "Disco cheio.", "Libere espaço."));
        Assert.Equal(
            "Captura em Ethernet interrompida por erro: Disco cheio. Libere espaço. 7 pacotes preservados.",
            CaptureStatusFormatter.Format(faulted, PtBr));

        var replaying = FakeWorkspace.Snapshot(CaptureState.Running, 2, source: WorkspaceSource.Replay);
        Assert.StartsWith("Reproduzindo exemplo.pcapng: 2 pacotes", CaptureStatusFormatter.Format(replaying, PtBr), StringComparison.Ordinal);
    }

    [Fact]
    public void StartupOptions_ParsesReplay()
    {
        var options = StartupOptions.Parse(["--replay", "captura.pcapng", "--replay-rate", "5000", "--replay-loop"]);

        Assert.NotNull(options.Replay);
        Assert.Equal(Path.GetFullPath("captura.pcapng"), options.Replay!.FilePath);
        Assert.Equal(5000, options.Replay.PacketsPerSecond);
        Assert.True(options.Replay.Loop);
    }

    [Fact]
    public void StartupOptions_NoArguments_IsNone()
    {
        Assert.Same(StartupOptions.None, StartupOptions.Parse([]));
    }

    [Theory]
    [InlineData("--replay")]
    [InlineData("--replay", "a.pcap", "--replay-rate", "zero")]
    [InlineData("--replay", "a.pcap", "--replay-rate", "-1")]
    [InlineData("--replay-loop")]
    [InlineData("--desconhecido")]
    [InlineData("--replay", "--replay-loop")]
    public void StartupOptions_RejectsInvalidArguments(params string[] args)
    {
        var ex = Assert.Throws<ArgumentException>(() => StartupOptions.Parse(args));
        Assert.Contains("Uso:", ex.Message, StringComparison.Ordinal);
    }
}
