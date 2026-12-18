using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Extensions.DependencyInjection;
using NetworkAnalyzer.App;
using NetworkAnalyzer.App.Commands;
using NetworkAnalyzer.App.Views;
using NetworkAnalyzer.Infrastructure.Platform;

namespace NetworkAnalyzer.Accessibility.Tests.InProcess;

/// <summary>
/// Verificações estruturais de UI Automation executadas no próprio processo: nomes acessíveis, papéis,
/// rótulos, ordem de tabulação e metadados de menus. Usam a composição real da aplicação.
/// </summary>
[Trait("Category", "Accessibility")]
public class MainWindowAccessibilityTests
{
    private static void WithMainWindow(Action<MainWindow> assertions)
    {
        StaRunner.Run(() =>
        {
            var dataDirectory = TestEnvironment.CreateDataDirectory();
            try
            {
                using var services = Bootstrapper.BuildServices(new ApplicationPaths(dataDirectory));
                var window = services.GetRequiredService<MainWindow>();
                window.ShowActivated = false;
                window.Show();
                StaRunner.DoEvents();
                try
                {
                    assertions(window);
                }
                finally
                {
                    window.Close();
                }
            }
            finally
            {
                TestEnvironment.TryDelete(dataDirectory);
            }
        });
    }

    private static IEnumerable<DependencyObject> Descendants(DependencyObject root)
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            yield return child;
            foreach (var descendant in Descendants(child))
            {
                yield return descendant;
            }
        }
    }

    private static AutomationPeer Peer(UIElement element) =>
        UIElementAutomationPeer.CreatePeerForElement(element)
        ?? throw new InvalidOperationException($"{element.GetType().Name} não tem automation peer.");

    [Fact]
    public void Window_HasAccessibleTitle()
    {
        WithMainWindow(window =>
        {
            Assert.Equal("Accessible Network Analyzer", Peer(window).GetName());
            Assert.Equal(AutomationControlType.Window, Peer(window).GetAutomationControlType());
        });
    }

    [Fact]
    public void EveryKeyboardFocusableControl_HasAccessibleName()
    {
        WithMainWindow(window =>
        {
            // Partes internas de templates (TemplatedParent != null) são representadas pelo peer do controle dono.
            var focusable = Descendants(window)
                .OfType<Control>()
                .Where(c => c.Focusable && c.IsTabStop && c.IsVisible && c.IsEnabled && c.TemplatedParent is null)
                .ToList();

            Assert.NotEmpty(focusable);
            var unnamed = focusable
                .Where(c => string.IsNullOrWhiteSpace(Peer(c).GetName()))
                .Select(c => $"{c.GetType().Name} '{c.Name}'")
                .ToList();

            Assert.True(unnamed.Count == 0, "Controles focáveis sem nome acessível: " + string.Join(", ", unnamed));
        });
    }

    [Fact]
    public void Panes_ExposeExpectedRolesNamesAndLabels()
    {
        WithMainWindow(window =>
        {
            AssertPane(window.FilterBox, "Filtro de exibição", AutomationControlType.Edit, window.FilterHeader);
            Assert.Equal("Nenhum filtro. Digite uma expressão, por exemplo tcp.port == 443, e pressione Enter.", Peer(window.FilterBox).GetItemStatus());
            Assert.False(window.FilterBox.IsReadOnly);
            AssertPane(window.PacketList, "Lista de pacotes", AutomationControlType.DataGrid, window.PacketListHeader);
            AssertPane(window.PacketDetails, "Detalhes do pacote", AutomationControlType.Tree, window.PacketDetailsHeader);
            AssertPane(window.HexView, "Hexadecimal", AutomationControlType.Edit, window.HexViewHeader);
            Assert.Equal("Status", Peer(window.StatusText).GetName());
            Assert.True(window.HexView.IsReadOnly);
            Assert.True(window.StatusText.IsReadOnly);
        });

        static void AssertPane(Control control, string name, AutomationControlType type, UIElement label)
        {
            var peer = Peer(control);
            Assert.Equal(name, peer.GetName());
            Assert.Equal(type, peer.GetAutomationControlType());
            Assert.Same(label, AutomationProperties.GetLabeledBy(control));
            Assert.False(string.IsNullOrWhiteSpace(peer.GetHelpText()), $"{name} precisa de texto de ajuda descrevendo o estado vazio.");
        }
    }

    [Fact]
    public void PacketList_ExposesColumnHeadersAndIsVirtualized()
    {
        WithMainWindow(window =>
        {
            var headers = window.PacketList.Columns.Select(c => c.Header as string).ToList();
            Assert.Equal(["Nº", "Tempo", "Origem", "Destino", "Protocolo", "Tamanho", "Info"], headers);
            Assert.False(window.PacketList.CanUserSortColumns);
            Assert.NotNull(window.PacketList.ItemsSource);
            Assert.True(window.PacketList.IsReadOnly);
            Assert.True(VirtualizingPanel.GetIsVirtualizing(window.PacketList));
            Assert.Equal(VirtualizationMode.Recycling, VirtualizingPanel.GetVirtualizationMode(window.PacketList));
        });
    }

    [Fact]
    public void TabOrder_FollowsPaneOrder()
    {
        WithMainWindow(window =>
        {
            Control[] expected = [window.FilterBox, window.PacketList, window.PacketDetails, window.HexView, window.StatusText];

            Assert.Equal(expected.Select((_, i) => i + 1), expected.Select(c => c.TabIndex));
            Assert.Equal(
                expected.Select(c => Peer(c).GetName()),
                window.Panes.Panes.Select(p => p.Name));
        });
    }

    [Fact]
    public void Menus_ExposeNamesHelpTextAndAcceleratorKeys()
    {
        WithMainWindow(window =>
        {
            var topLevel = window.MainMenu.Items.OfType<MenuItem>().ToList();
            Assert.Equal(["Arquivo", "Editar", "Captura", "Filtros", "Navegar", "Ajuda"], topLevel.Select(m => Peer(m).GetName()));

            var items = topLevel.SelectMany(m => m.Items.OfType<MenuItem>()).ToList();
            Assert.Equal(AppCommands.All.Count, items.Count);
            foreach (var item in items)
            {
                var definition = AppCommands.All.Single(c => c.Id == (string)item.Tag);
                Assert.Equal(definition.DisplayName, AutomationProperties.GetName(item));
                Assert.Equal(definition.Description, AutomationProperties.GetHelpText(item));
                Assert.Equal(definition.Gesture ?? string.Empty, AutomationProperties.GetAcceleratorKey(item));
                Assert.NotNull(item.Command);
            }
        });
    }

    [Fact]
    public void KeyBindings_CoverEveryCommandWithGesture()
    {
        WithMainWindow(window =>
        {
            var bound = window.InputBindings.OfType<System.Windows.Input.KeyBinding>()
                .Select(b => ((System.Windows.Input.KeyGesture)b.Gesture).DisplayString)
                .ToHashSet(StringComparer.Ordinal);

            foreach (var command in AppCommands.All.Where(c => c.Gesture is not null))
            {
                if (command.PaneScoped)
                {
                    // Ctrl+C e Shift+setas são tratados por cada painel; um atalho global quebraria a cópia e a
                    // seleção de texto nativas das caixas de texto.
                    Assert.DoesNotContain(command.Gesture!, bound);
                }
                else
                {
                    Assert.Contains(command.Gesture!, bound);
                }
            }

            // Cada painel com conteúdo copiável trata Ctrl+C (ApplicationCommands.Copy) por conta própria.
            Control[] copyPanes = [window.PacketList, window.PacketDetails, window.HexView, window.StatusText];
            foreach (var pane in copyPanes)
            {
                Assert.Contains(
                    pane.CommandBindings.OfType<System.Windows.Input.CommandBinding>(),
                    b => b.Command == System.Windows.Input.ApplicationCommands.Copy);
            }
        });
    }

    [Fact]
    public void FilterBar_StatusFollowsTheText_WithoutRelyingOnColor()
    {
        WithMainWindow(window =>
        {
            window.FilterBox.Text = "tcp.port ==";
            StaRunner.DoEvents();
            var status = Peer(window.FilterBox).GetItemStatus();
            Assert.StartsWith("Filtro inválido. Coluna ", status, StringComparison.Ordinal);
            Assert.Equal(status, window.FilterStatus.Text);

            window.FilterBox.Text = "tcp.port == 443";
            StaRunner.DoEvents();
            Assert.Equal("Filtro válido. Enter aplica.", Peer(window.FilterBox).GetItemStatus());
            Assert.Equal("Filtro válido. Enter aplica.", window.FilterStatus.Text);
        });
    }

    [Fact]
    public void Splitters_AreNotTabStops()
    {
        WithMainWindow(window =>
        {
            Assert.All(Descendants(window).OfType<GridSplitter>(), s => Assert.False(s.IsTabStop || s.Focusable));
        });
    }
}
