using System.Runtime.InteropServices;
using System.Windows;

namespace NetworkAnalyzer.App.Services;

/// <summary>Área de transferência, abstraída para os testes.</summary>
public interface IClipboardService
{
    /// <summary>Copia o texto; retorna falso se a área de transferência estiver ocupada por outro programa.</summary>
    bool SetText(string text);
}

public sealed class ClipboardService : IClipboardService
{
    public bool SetText(string text)
    {
        ArgumentNullException.ThrowIfNull(text);

        // Outro programa pode estar com a área de transferência aberta; algumas tentativas curtas resolvem.
        for (var attempt = 0; attempt < 5; attempt++)
        {
            try
            {
                Clipboard.SetDataObject(text, copy: true);
                return true;
            }
            catch (COMException)
            {
                Thread.Sleep(20);
            }
            catch (ExternalException)
            {
                Thread.Sleep(20);
            }
        }

        return false;
    }
}
