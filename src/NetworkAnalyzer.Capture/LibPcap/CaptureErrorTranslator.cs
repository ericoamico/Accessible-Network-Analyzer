using NetworkAnalyzer.Core.Capture;

namespace NetworkAnalyzer.Capture.LibPcap;

/// <summary>Converte erros do libpcap/Npcap em mensagens compreensíveis, com ação sugerida.</summary>
internal static class CaptureErrorTranslator
{
    /// <param name="pcapErrorName">Nome do código de erro do libpcap (<c>PcapError</c>), se conhecido.</param>
    /// <param name="message">Mensagem técnica original.</param>
    public static CaptureError Translate(string? pcapErrorName, string message, string interfaceName, bool isWindows)
    {
        var details = string.IsNullOrWhiteSpace(pcapErrorName) ? message : $"{pcapErrorName}: {message}";

        if (pcapErrorName is "PermissionDenied" or "PromiscuousPermissionDenied" || LooksLikePermissionProblem(message))
        {
            return InsufficientPrivileges(interfaceName, isWindows, promiscuous: pcapErrorName == "PromiscuousPermissionDenied", details);
        }

        return pcapErrorName switch
        {
            "NoSuchDevice" => new CaptureError(
                CaptureErrorKind.InterfaceNotFound,
                $"A interface \"{interfaceName}\" não foi encontrada. Ela pode ter sido desconectada ou desativada.",
                "Atualize a lista de interfaces e escolha outra.",
                details),
            "InterfaceNotUp" => new CaptureError(
                CaptureErrorKind.InterfaceUnavailable,
                $"A interface \"{interfaceName}\" está desativada.",
                "Ative a interface nas configurações de rede do sistema e tente novamente.",
                details),
            _ => new CaptureError(
                CaptureErrorKind.InterfaceUnavailable,
                $"Não foi possível abrir a interface \"{interfaceName}\" para captura: {message}",
                "Verifique se a interface está ativa e se outro programa não a está bloqueando.",
                details),
        };
    }

    public static CaptureError InsufficientPrivileges(string interfaceName, bool isWindows, bool promiscuous, string? details) =>
        new(
            CaptureErrorKind.InsufficientPrivileges,
            promiscuous
                ? $"Sem permissão para ativar o modo promíscuo na interface \"{interfaceName}\"."
                : $"Sem permissão para capturar na interface \"{interfaceName}\".",
            isWindows
                ? "O Npcap pode estar configurado para permitir captura apenas a administradores. Execute o aplicativo como administrador " +
                  "ou reinstale o Npcap sem a opção de restringir o acesso a administradores."
                : "Execute como root ou conceda ao executável a capacidade CAP_NET_RAW.",
            details);

    public static CaptureError InvalidFilter(string filter, string libpcapMessage) =>
        new(
            CaptureErrorKind.InvalidCaptureFilter,
            $"Filtro de captura inválido: {libpcapMessage}.",
            "Use a sintaxe de filtros de captura (BPF), por exemplo: tcp port 443 and host 192.168.1.10.",
            $"Filtro: {filter}");

    public static CaptureError DriverMissing(bool isWindows, string? details) =>
        new(
            CaptureErrorKind.CaptureDriverMissing,
            isWindows ? "O Npcap não está instalado, por isso a captura ao vivo não está disponível." : "A biblioteca libpcap não foi encontrada.",
            isWindows ? "Instale o Npcap a partir do site oficial, npcap.com, e reinicie o aplicativo." : "Instale o pacote libpcap do seu sistema.",
            details);

    private static bool LooksLikePermissionProblem(string message) =>
        message.Contains("permission", StringComparison.OrdinalIgnoreCase)
        || message.Contains("access is denied", StringComparison.OrdinalIgnoreCase)
        || message.Contains("operation not permitted", StringComparison.OrdinalIgnoreCase)
        || message.Contains("acesso negado", StringComparison.OrdinalIgnoreCase);
}
