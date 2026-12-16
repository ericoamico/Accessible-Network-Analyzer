using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;

namespace NetworkAnalyzer.App.Commands;

/// <summary>Gera menus e associações de teclado a partir de um <see cref="CommandCatalog"/>.</summary>
public static class CommandUiFactory
{
    /// <summary>Cria os menus de primeiro nível, um por categoria, na ordem definida.</summary>
    public static void PopulateMenu(Menu menu, CommandCatalog catalog)
    {
        ArgumentNullException.ThrowIfNull(menu);
        ArgumentNullException.ThrowIfNull(catalog);
        menu.Items.Clear();

        var groups = catalog.Commands
            .GroupBy(c => c.Definition.Category)
            .OrderBy(g => g.Key.Order);

        foreach (var group in groups)
        {
            var top = new MenuItem { Header = group.Key.MenuHeader };
            AutomationProperties.SetName(top, group.Key.DisplayName);
            foreach (var command in group)
            {
                top.Items.Add(CreateMenuItem(command));
            }

            menu.Items.Add(top);
        }
    }

    public static MenuItem CreateMenuItem(RegisteredCommand command)
    {
        ArgumentNullException.ThrowIfNull(command);
        var definition = command.Definition;
        var item = new MenuItem
        {
            Header = definition.MenuText,
            Command = command.Command,
            InputGestureText = definition.Gesture ?? string.Empty,
            Tag = definition.Id,
        };

        AutomationProperties.SetName(item, definition.DisplayName);
        AutomationProperties.SetHelpText(item, definition.Description);
        AutomationProperties.SetAutomationId(item, "Menu." + definition.Id);
        if (definition.Gesture is not null)
        {
            AutomationProperties.SetAcceleratorKey(item, definition.Gesture);
        }

        return item;
    }

    /// <summary>Registra na janela os atalhos dos comandos que não são tratados pelos painéis.</summary>
    public static void ApplyKeyBindings(UIElement target, CommandCatalog catalog)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(catalog);
        foreach (var command in catalog.Commands.Where(c => c.Gesture is not null && !c.Definition.PaneScoped))
        {
            target.InputBindings.Add(new KeyBinding(command.Command, command.Gesture!));
        }
    }
}
