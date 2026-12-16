using System.Windows.Input;

namespace NetworkAnalyzer.App.Commands;

/// <summary>Comando registrado: definição mais implementação.</summary>
public sealed record RegisteredCommand(CommandDefinition Definition, ICommand Command, KeyGesture? Gesture);

/// <summary>
/// Registro dos comandos disponíveis em uma janela. Menus, atalhos e o diálogo de atalhos são gerados a partir dele.
/// </summary>
public sealed class CommandCatalog
{
    private readonly List<RegisteredCommand> _commands = [];

    public IReadOnlyList<RegisteredCommand> Commands => _commands;

    public RegisteredCommand Register(CommandDefinition definition, ICommand command)
    {
        ArgumentNullException.ThrowIfNull(definition);
        ArgumentNullException.ThrowIfNull(command);
        if (_commands.Any(c => c.Definition.Id == definition.Id))
        {
            throw new InvalidOperationException($"O comando '{definition.Id}' já foi registrado.");
        }

        var gesture = definition.Gesture is null ? null : GestureParser.Parse(definition.Gesture);
        if (gesture is not null && _commands.FirstOrDefault(c => c.Gesture is not null && SameGesture(c.Gesture, gesture)) is { } clash)
        {
            throw new InvalidOperationException(
                $"O atalho '{definition.Gesture}' de '{definition.Id}' já é usado por '{clash.Definition.Id}'.");
        }

        var registered = new RegisteredCommand(definition, command, gesture);
        _commands.Add(registered);
        return registered;
    }

    public RegisteredCommand Get(string id) =>
        _commands.FirstOrDefault(c => c.Definition.Id == id)
        ?? throw new KeyNotFoundException($"Comando '{id}' não registrado.");

    private static bool SameGesture(KeyGesture a, KeyGesture b) => a.Key == b.Key && a.Modifiers == b.Modifiers;
}
