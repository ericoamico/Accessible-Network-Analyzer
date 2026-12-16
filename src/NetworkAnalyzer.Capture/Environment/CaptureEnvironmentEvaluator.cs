using NetworkAnalyzer.Core.Capture;

namespace NetworkAnalyzer.Capture.Environment;

/// <summary>
/// Decide o estado do ambiente de captura a partir de fatos já coletados. Função pura, testável sem Npcap.
/// </summary>
internal static class CaptureEnvironmentEvaluator
{
    public const string NpcapDownloadUrl = CaptureEnvironmentStatus.NpcapDownloadUrl;

    /// <param name="isWindows">Se o processo está no Windows.</param>
    /// <param name="libraryVersion">Versão informada pela biblioteca de captura; nulo se ela não pôde ser carregada.</param>
    /// <param name="adminOnly">Se o Npcap está restrito a administradores; nulo se desconhecido.</param>
    /// <param name="isElevated">Se o processo está executando com privilégios administrativos.</param>
    public static CaptureEnvironmentStatus Evaluate(bool isWindows, string? libraryVersion, bool? adminOnly, bool isElevated)
    {
        if (libraryVersion is null)
        {
            return isWindows
                ? new CaptureEnvironmentStatus(
                    CaptureDriverState.NotInstalled,
                    null,
                    "O Npcap não está instalado. Sem ele não é possível capturar pacotes ao vivo; abrir arquivos de captura continua disponível.",
                    $"Instale o Npcap a partir do site oficial ({NpcapDownloadUrl}) e reinicie o aplicativo.")
                : new CaptureEnvironmentStatus(
                    CaptureDriverState.NotInstalled,
                    null,
                    "A biblioteca libpcap não foi encontrada. Sem ela não é possível capturar pacotes ao vivo.",
                    "Instale o pacote libpcap do seu sistema.");
        }

        if (isWindows && adminOnly == true && !isElevated)
        {
            return new CaptureEnvironmentStatus(
                CaptureDriverState.RequiresElevation,
                libraryVersion,
                "O Npcap está configurado para permitir captura apenas a administradores, e o aplicativo não está executando como administrador.",
                "Feche o aplicativo e abra-o novamente com \"Executar como administrador\", ou reinstale o Npcap sem a opção " +
                "\"Restringir o acesso do driver Npcap apenas a administradores\".");
        }

        return new CaptureEnvironmentStatus(
            CaptureDriverState.Available,
            libraryVersion,
            $"Driver de captura disponível: {libraryVersion}.",
            null);
    }
}
