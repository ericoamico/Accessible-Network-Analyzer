using System.Runtime.Versioning;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using NetworkAnalyzer.Capture.LibPcap;
using NetworkAnalyzer.Core.Capture;
using SharpPcap;
using SharpPcap.LibPcap;

namespace NetworkAnalyzer.Capture.Environment;

/// <summary>
/// Coleta os fatos sobre o ambiente (biblioteca de captura, configuração do Npcap, elevação) sem solicitar privilégios.
/// </summary>
internal sealed class CaptureEnvironmentProbe(ILogger<CaptureEnvironmentProbe> logger)
{
    private const string NpcapParametersKey = @"SYSTEM\CurrentControlSet\Services\npcap\Parameters";

    public CaptureEnvironmentStatus Probe()
    {
        var isWindows = OperatingSystem.IsWindows();
        var version = TryGetLibraryVersion();
        bool? adminOnly = isWindows && version is not null ? TryReadNpcapAdminOnly() : null;
        var status = CaptureEnvironmentEvaluator.Evaluate(isWindows, version, adminOnly, System.Environment.IsPrivilegedProcess);
        logger.LogInformation(
            "Ambiente de captura: {State}; versão {Version}; somente administradores {AdminOnly}; elevado {Elevated}.",
            status.State,
            version ?? "indisponível",
            adminOnly?.ToString() ?? "desconhecido",
            System.Environment.IsPrivilegedProcess);
        return status;
    }

    private string? TryGetLibraryVersion()
    {
        // Pcap.Version engole qualquer falha (inclusive a ausência da wpcap.dll) e devolve um texto explicativo,
        // por isso a presença da biblioteca é verificada por uma chamada nativa real que não exige privilégios.
        try
        {
            _ = PcapInterface.GetAllPcapInterfaces();
        }
        catch (Exception ex) when (SharpPcapBackend.IsNativeLibraryFailure(ex))
        {
            logger.LogWarning("Biblioteca de captura indisponível: {Message}", ex.Message);
            return null;
        }
        catch (PcapException ex)
        {
            // A biblioteca carregou; a enumeração falhou por outro motivo (tratado ao listar as interfaces).
            logger.LogDebug(ex, "A enumeração de interfaces falhou durante a verificação do ambiente.");
        }

        return Pcap.Version;
    }

    [SupportedOSPlatform("windows")]
    private bool? TryReadNpcapAdminOnly()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(NpcapParametersKey);
            return key?.GetValue("AdminOnly") switch
            {
                int value => value != 0,
                _ => null,
            };
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            logger.LogDebug(ex, "Não foi possível ler a configuração AdminOnly do Npcap.");
            return null;
        }
    }
}
