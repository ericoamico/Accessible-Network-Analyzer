using System.Diagnostics;
using Microsoft.Extensions.Logging;

namespace NetworkAnalyzer.App.Services;

/// <summary>Abre endereços externos no navegador padrão.</summary>
public interface IExternalLinkService
{
    /// <returns>Falso se o endereço não pôde ser aberto.</returns>
    bool Open(Uri address);
}

public sealed class ExternalLinkService(ILogger<ExternalLinkService> logger) : IExternalLinkService
{
    public bool Open(Uri address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.Scheme != Uri.UriSchemeHttps)
        {
            throw new ArgumentException("Somente endereços HTTPS podem ser abertos.", nameof(address));
        }

        try
        {
            using var process = Process.Start(new ProcessStartInfo(address.AbsoluteUri) { UseShellExecute = true });
            return true;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            logger.LogWarning(ex, "Não foi possível abrir {Address}.", address);
            return false;
        }
    }
}
