using System.Windows.Input;

namespace NetworkAnalyzer.App.Commands;

/// <summary>Converte atalhos textuais ("Ctrl+Shift+E", "F6", "Ctrl+1") em <see cref="KeyGesture"/>.</summary>
public static class GestureParser
{
    public static bool TryParse(string? text, out KeyGesture? gesture, out string? error)
    {
        gesture = null;
        error = null;
        if (string.IsNullOrWhiteSpace(text))
        {
            error = "Atalho vazio.";
            return false;
        }

        var parts = text.Split('+', StringSplitOptions.TrimEntries);
        var modifiers = ModifierKeys.None;
        foreach (var part in parts[..^1])
        {
            var modifier = part.ToUpperInvariant() switch
            {
                "CTRL" or "CONTROL" => ModifierKeys.Control,
                "SHIFT" => ModifierKeys.Shift,
                "ALT" => ModifierKeys.Alt,
                _ => (ModifierKeys?)null,
            };

            if (modifier is null)
            {
                error = $"Modificador desconhecido '{part}' em '{text}'.";
                return false;
            }

            if (modifiers.HasFlag(modifier.Value))
            {
                error = $"Modificador repetido '{part}' em '{text}'.";
                return false;
            }

            modifiers |= modifier.Value;
        }

        if (!TryParseKey(parts[^1], out var key))
        {
            error = $"Tecla desconhecida '{parts[^1]}' em '{text}'.";
            return false;
        }

        try
        {
            gesture = new KeyGesture(key, modifiers, text);
            return true;
        }
        catch (NotSupportedException)
        {
            error = $"Combinação não suportada como atalho: '{text}'. Teclas comuns exigem um modificador.";
            return false;
        }
    }

    public static KeyGesture Parse(string text) =>
        TryParse(text, out var gesture, out var error) ? gesture! : throw new FormatException(error);

    private static bool TryParseKey(string text, out Key key)
    {
        if (text.Length == 1 && char.IsAsciiDigit(text[0]))
        {
            key = Key.D0 + (text[0] - '0');
            return true;
        }

        return Enum.TryParse(text, ignoreCase: true, out key) && Enum.IsDefined(key) && key != Key.None;
    }
}
