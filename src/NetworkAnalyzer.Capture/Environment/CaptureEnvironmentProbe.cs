using System.Runtime.Versioning;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using NetworkAnalyzer.Capture.LibPcap;
using NetworkAnalyzer.Core.Capture;
using SharpPcap;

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
        try
        {
            return Pcap.Version;
        }
        catch (Exception ex) when (SharpPcapBackend.IsNativeLibraryFailure(ex))
        {
            logger.LogWarning("Biblioteca de captura indisponível: {Message}", ex.Message);
            return null;
        }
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
