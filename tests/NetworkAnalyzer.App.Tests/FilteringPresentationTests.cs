using System.Collections.Specialized;
using System.Globalization;
using Microsoft.Extensions.Logging.Abstractions;
using NetworkAnalyzer.App.Presentation;
using NetworkAnalyzer.App.ViewModels;

namespace NetworkAnalyzer.App.Tests;

/// <summary>Lista filtrada e barra de filtro (estado, histórico, filtros salvos), sem a janela.</summary>
public class FilteringPresentationTests
{
    private static readonly CultureInfo PtBr = CultureInfo.GetCultureInfo("pt-BR");

    private static PacketListCollection NewList(long count)
    {
        var list = new PacketListCollection(new PacketRowFactory(TestDecoding.Dissector, PtBr));
        list.Reset(new FakePacketStore(count));
        return list;
    }

    private static DisplayFilterViewModel NewBar(RecordingSettings? settings = null) =>
        new(TestFiltering.Compiler, settings ?? new RecordingSettings(), NullLogger.Instance);

    [Fact]
    public void FilteredList_ShowsOnlyTheMatches_WithTheirOriginalNumbers()
    {
        var list = NewList(10);
        list.GrowTo(10, 100);
        var resets = 0;
        list.CollectionChanged += (_, e) => resets += e.Action == NotifyCollectionChangedAction.Reset ? 1 : 0;

        list.SetFilter([4, 9]);

        Assert.True(list.IsFiltered);
        Assert.Equal(1, resets);
        Assert.Equal(2, list.Count);
        Assert.Equal([5, 10], list.Select(r => r.Number));
        Assert.Equal(9, list.StoreIndexAt(1));
        Assert.Equal(1, list.IndexOfStoreIndex(9));
        Assert.Equal(-1, list.IndexOfStoreIndex(5));
        Assert.Equal(1, list.IndexOf(list[1]));
        Assert.Equal(new long[] { 4, 9 }, list.SnapshotIndexMap()!);

        list.SetFilter(null);
        Assert.False(list.IsFiltered);
        Assert.Equal(10, list.Count);
        Assert.Null(list.SnapshotIndexMap());
    }

    [Fact]
    public void NearestIndex_PrefersTheNextShownPacket_ThenTheLast()
    {
        var list = NewList(10);
        list.SetFilter([2, 4, 9]);

        Assert.Equal(1, list.NearestIndex(4));
        Assert.Equal(1, list.NearestIndex(3));
        Assert.Equal(0, list.NearestIndex(0));
        Assert.Equal(2, list.NearestIndex(9));

        list.SetFilter([2]);
        Assert.Equal(0, list.NearestIndex(8));

        list.SetFilter([]);
        Assert.Equal(-1, list.NearestIndex(3));
    }

    [Fact]
    public void AppendMatches_GrowsInBatches_AndRejectsUnorderedIndices()
    {
        var list = NewList(30);
        list.Reset(list.Store, filtered: true);
        Assert.Empty(list);

        list.AppendMatches([1, 3, 5]);
        Assert.Empty(list); // Só aparecem na próxima atualização em lote.
        Assert.Equal(1, list.GrowTo(long.MaxValue, 2));
        Assert.Equal(0, list.GrowTo(long.MaxValue, 2));
        Assert.Equal([2, 4, 6], list.Select(r => r.Number));

        Assert.Throws<ArgumentException>(() => list.AppendMatches([5]));
        Assert.Throws<InvalidOperationException>(() => NewList(3).AppendMatches([0]));
    }

    [Fact]
    public void FilterBar_ValidatesWhileTyping_WithoutAnyAnnouncementState()
    {
        var bar = NewBar();
        Assert.Equal(FilterTextState.Empty, bar.State);
        Assert.Equal(DisplayFilterViewModel.EmptyStatus, bar.StatusText);

        bar.Text = "tcp.port == 443";
        Assert.Equal(FilterTextState.Valid, bar.State);
        Assert.Equal("Filtro válido. Enter aplica.", bar.StatusText);

        bar.Text = "tcp.port == ";
        Assert.Equal(FilterTextState.Invalid, bar.State);
        Assert.StartsWith("Filtro inválido. ", bar.StatusText, StringComparison.Ordinal);
        Assert.Contains("Coluna ", bar.StatusText, StringComparison.Ordinal);

        bar.Text = "tcp.flags.syn";
        Assert.Equal(FilterTextState.Warning, bar.State);
        Assert.StartsWith("Filtro válido, com aviso.", bar.StatusText, StringComparison.Ordinal);

        bar.Text = "dns";
        bar.MarkApplied("dns");
        Assert.Equal("Filtro válido e em vigor.", bar.StatusText);
        Assert.False(bar.HasUnappliedChanges);

        bar.Text = "";
        Assert.Equal("Texto vazio. Enter remove o filtro em vigor.", bar.StatusText);
        Assert.True(bar.HasUnappliedChanges);
    }

    [Fact]
    public void FilterBar_History_RecallsOlderAndNewer_AndKeepsTheDraft()
    {
        var bar = NewBar();
        bar.MarkApplied("udp");
        bar.MarkApplied("dns");
        bar.MarkApplied("udp"); // Repetido vai para o topo, sem duplicar.
        Assert.Equal(["udp", "dns"], bar.History);

        bar.Text = "ip.ttl";
        Assert.Equal((1, 2), bar.RecallOlder());
        Assert.Equal("udp", bar.Text);
        Assert.Equal((2, 2), bar.RecallOlder());
        Assert.Equal("dns", bar.Text);
        Assert.Null(bar.RecallOlder());

        Assert.Equal((1, 2), bar.RecallNewer());
        Assert.Equal((0, 2), bar.RecallNewer());
        Assert.Equal("ip.ttl", bar.Text);
        Assert.Null(bar.RecallNewer());
    }

    [Fact]
    public void FilterBar_History_IsCapped_AndPersisted()
    {
        var settings = new RecordingSettings();
        var bar = NewBar(settings);
        for (var i = 0; i < DisplayFilterViewModel.MaxHistory + 5; i++)
        {
            bar.MarkApplied($"ip.ttl == {i}");
        }

        Assert.Equal(DisplayFilterViewModel.MaxHistory, bar.History.Count);
        Assert.Equal($"ip.ttl == {DisplayFilterViewModel.MaxHistory + 4}", bar.History[0]);

        var reopened = NewBar(settings);
        Assert.Equal(bar.History, reopened.History);
    }

    [Fact]
    public void FilterBar_SavedFilters_ReplaceByName_Delete_AndPersist()
    {
        var settings = new RecordingSettings();
        var bar = NewBar(settings);

        Assert.False(bar.Save("Web", "tcp.port == 80"));
        Assert.False(bar.Save("DNS", "dns"));
        Assert.True(bar.Save(" web ", "tcp.port == 443"));
        Assert.Equal([new SavedDisplayFilter("web", "tcp.port == 443"), new SavedDisplayFilter("DNS", "dns")], bar.Saved);

        bar.Delete(bar.Saved[1]);
        var reopened = NewBar(settings);
        Assert.Equal([new SavedDisplayFilter("web", "tcp.port == 443")], reopened.Saved);
    }

    [Fact]
    public void FilterBar_SettingsFailure_DoesNotThrow()
    {
        var settings = new RecordingSettings { FailWrites = true };
        var bar = NewBar(settings);

        bar.MarkApplied("dns");
        bar.Save("DNS", "dns");

        Assert.Equal(["dns"], bar.History);
        Assert.Single(bar.Saved);
    }
}
