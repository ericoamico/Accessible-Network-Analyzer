using System.Windows.Input;
using CommunityToolkit.Mvvm.Input;
using NetworkAnalyzer.App.Commands;

namespace NetworkAnalyzer.App.Tests;

public class CommandTests
{
    [Theory]
    [InlineData("Ctrl+Shift+E", Key.E, ModifierKeys.Control | ModifierKeys.Shift)]
    [InlineData("F6", Key.F6, ModifierKeys.None)]
    [InlineData("Shift+F6", Key.F6, ModifierKeys.Shift)]
    [InlineData("Ctrl+1", Key.D1, ModifierKeys.Control)]
    [InlineData("Alt+F4", Key.F4, ModifierKeys.Alt)]
    public void GestureParser_ParsesValidGestures(string text, Key key, ModifierKeys modifiers)
    {
        var gesture = GestureParser.Parse(text);

        Assert.Equal(key, gesture.Key);
        Assert.Equal(modifiers, gesture.Modifiers);
        Assert.Equal(text, gesture.DisplayString);
    }

    [Theory]
    [InlineData("")]
    [InlineData("Ctrl+")]
    [InlineData("Hyper+E")]
    [InlineData("Ctrl+Ctrl+E")]
    [InlineData("E")]
    [InlineData("Ctrl+NãoExiste")]
    public void GestureParser_RejectsInvalidGestures(string text)
    {
        Assert.False(GestureParser.TryParse(text, out _, out var error));
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    [Fact]
    public void DefaultCommands_HaveUniqueIdsAndGestures()
    {
        Assert.Equal(AppCommands.All.Count, AppCommands.All.Select(c => c.Id).Distinct().Count());

        var gestures = AppCommands.All.Where(c => c.Gesture is not null).Select(c => GestureParser.Parse(c.Gesture!)).ToList();
        Assert.Equal(gestures.Count, gestures.Select(g => (g.Key, g.Modifiers)).Distinct().Count());
    }

    [Fact]
    public void DefaultCommands_AvoidCtrlAltBecauseOfAltGr()
    {
        foreach (var command in AppCommands.All.Where(c => c.Gesture is not null))
        {
            var modifiers = GestureParser.Parse(command.Gesture!).Modifiers;
            Assert.False(
                modifiers.HasFlag(ModifierKeys.Control) && modifiers.HasFlag(ModifierKeys.Alt),
                $"'{command.Id}' usa Ctrl+Alt, que colide com AltGr em teclados ABNT2.");
        }
    }

    [Fact]
    public void DefaultCommands_HaveAccessibleTextAndKnownCategory()
    {
        foreach (var command in AppCommands.All)
        {
            Assert.Contains('_', command.MenuText);
            Assert.False(string.IsNullOrWhiteSpace(command.DisplayName));
            Assert.False(string.IsNullOrWhiteSpace(command.Description));
            Assert.Contains(command.Category, AppCommands.Categories);
        }
    }

    [Fact]
    public void MenuMnemonics_AreUniqueWithinEachMenu()
    {
        foreach (var group in AppCommands.All.GroupBy(c => c.Category))
        {
            var mnemonics = group.Select(c => char.ToUpperInvariant(c.MenuText[c.MenuText.IndexOf('_') + 1])).ToList();
            Assert.Equal(mnemonics.Count, mnemonics.Distinct().Count());
        }

        var top = AppCommands.Categories.Select(c => char.ToUpperInvariant(c.MenuHeader[c.MenuHeader.IndexOf('_') + 1])).ToList();
        Assert.Equal(top.Count, top.Distinct().Count());
    }

    [Fact]
    public void ShortcutsDocument_ListsEveryImplementedGesture()
    {
        var document = File.ReadAllText(Path.Combine(RepositoryRoot.Find(), "docs", "ATALHOS.md"));

        foreach (var command in AppCommands.All.Where(c => c.Gesture is not null))
        {
            Assert.Contains($"| {command.Gesture} |", document, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void CommandCatalog_RejectsDuplicateIdsAndGestures()
    {
        var catalog = new CommandCatalog();
        var noop = new RelayCommand(() => { });
        catalog.Register(AppCommands.NextPane, noop);

        Assert.Throws<InvalidOperationException>(() => catalog.Register(AppCommands.NextPane, noop));
        Assert.Throws<InvalidOperationException>(() =>
            catalog.Register(AppCommands.ShowAbout with { Id = "other", Gesture = "F6" }, noop));
        Assert.Same(noop, catalog.Get(AppCommands.NextPane.Id).Command);
        Assert.Throws<KeyNotFoundException>(() => catalog.Get("missing"));
    }
}
