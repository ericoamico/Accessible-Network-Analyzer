using System.Windows;
using System.Windows.Automation;

namespace NetworkAnalyzer.App.Views;

public partial class TextPromptWindow : Window
{
    public TextPromptWindow(string title, string label, string help, string initialValue)
    {
        InitializeComponent();
        Title = title;
        ValueLabel.Content = label;
        ValueBox.Text = initialValue;
        AutomationProperties.SetHelpText(ValueBox, help);

        // O texto anterior fica selecionado: digitar substitui, setas permitem editá-lo.
        ValueBox.SelectAll();
    }

    public string Value => ValueBox.Text;

    private void OnOk(object sender, RoutedEventArgs e) => DialogResult = true;
}
