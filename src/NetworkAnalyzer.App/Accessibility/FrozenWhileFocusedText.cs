using System.Windows.Controls;
using System.Windows.Input;

namespace NetworkAnalyzer.App.Accessibility;

/// <summary>
/// Mantém o texto de um <see cref="TextBox"/> somente leitura sincronizado com uma fonte, exceto enquanto ele tem
/// foco: nesse caso a atualização fica pendente até o foco sair ou o usuário pressionar F5. Evita que o leitor de tela
/// releia (ou interrompa a leitura de) um campo que muda várias vezes por segundo.
/// </summary>
public sealed class FrozenWhileFocusedText
{
    private readonly TextBox _textBox;
    private readonly Func<string> _source;
    private bool _pending;

    public FrozenWhileFocusedText(TextBox textBox, Func<string> source)
    {
        ArgumentNullException.ThrowIfNull(textBox);
        ArgumentNullException.ThrowIfNull(source);
        _textBox = textBox;
        _source = source;
        _textBox.Text = source();
        _textBox.LostKeyboardFocus += (_, _) => ApplyPending();
        _textBox.PreviewKeyDown += OnPreviewKeyDown;
    }

    /// <summary>Há uma atualização aguardando o foco sair do campo.</summary>
    public bool HasPendingUpdate => _pending;

    public void Update()
    {
        if (_textBox.IsKeyboardFocusWithin)
        {
            _pending = true;
            return;
        }

        _textBox.Text = _source();
        _pending = false;
    }

    private void ApplyPending()
    {
        if (_pending)
        {
            _textBox.Text = _source();
            _pending = false;
        }
    }

    private void OnPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.F5 && Keyboard.Modifiers == ModifierKeys.None)
        {
            _textBox.Text = _source();
            _textBox.CaretIndex = 0;
            _pending = false;
            e.Handled = true;
        }
    }
}
