namespace NetworkAnalyzer.App.Commands;

/// <summary>
/// Catálogo padrão de comandos. Somente comandos efetivamente implementados entram aqui; os atalhos
/// planejados para etapas futuras estão documentados em docs/ATALHOS.md.
/// </summary>
public static class AppCommands
{
    public static readonly CommandCategory File = new("file", "_Arquivo", 0);
    public static readonly CommandCategory Capture = new("capture", "_Captura", 1);
    public static readonly CommandCategory Navigate = new("navigate", "_Navegar", 2);
    public static readonly CommandCategory Help = new("help", "Aj_uda", 3);

    public static readonly CommandDefinition Exit = new(
        "file.exit", File, "Sai_r", "Fecha a aplicação.", "Alt+F4");

    public static readonly CommandDefinition ChooseInterface = new(
        "capture.choose-interface", Capture, "_Escolher interface e iniciar…",
        "Abre a lista de interfaces de rede para escolher onde capturar e iniciar a captura.", "Ctrl+K");

    public static readonly CommandDefinition StartCapture = new(
        "capture.start", Capture, "_Iniciar captura",
        "Inicia a captura na última interface usada; se nenhuma foi usada, abre a escolha de interface.", "Ctrl+E");

    public static readonly CommandDefinition TogglePause = new(
        "capture.toggle-pause", Capture, "_Pausar ou retomar captura",
        "Pausa a captura em andamento (os pacotes recebidos durante a pausa são descartados) ou a retoma.", "Ctrl+Shift+P");

    public static readonly CommandDefinition StopCapture = new(
        "capture.stop", Capture, "Pa_rar captura",
        "Para a captura em andamento. Os pacotes já capturados continuam disponíveis.", "Ctrl+Shift+E");

    public static readonly CommandDefinition ReadCaptureStatus = new(
        "capture.read-status", Capture, "_Ler estado da captura",
        "Lê o estado da captura: pacotes, descartes, taxa média e duração.", "Ctrl+Shift+I");

    public static readonly CommandDefinition NextPane = new(
        "navigate.next-pane", Navigate, "_Próximo painel", "Move o foco para o próximo painel da janela principal.", "F6");

    public static readonly CommandDefinition PreviousPane = new(
        "navigate.previous-pane", Navigate, "Painel _anterior", "Move o foco para o painel anterior da janela principal.", "Shift+F6");

    public static readonly CommandDefinition FocusPacketList = new(
        "navigate.packet-list", Navigate, "_Lista de pacotes", "Move o foco para a lista de pacotes.", "Ctrl+1");

    public static readonly CommandDefinition FocusPacketDetails = new(
        "navigate.packet-details", Navigate, "_Detalhes do pacote", "Move o foco para a árvore de detalhes do pacote.", "Ctrl+2");

    public static readonly CommandDefinition FocusHexView = new(
        "navigate.hex-view", Navigate, "_Hexadecimal", "Move o foco para a visualização hexadecimal.", "Ctrl+3");

    public static readonly CommandDefinition FocusStatusBar = new(
        "navigate.status-bar", Navigate, "_Barra de status", "Move o foco para a barra de status.", "Ctrl+4");

    public static readonly CommandDefinition ShowShortcuts = new(
        "help.shortcuts", Help, "_Atalhos de teclado", "Mostra a lista de atalhos de teclado disponíveis.", "F1");

    public static readonly CommandDefinition ShowAbout = new(
        "help.about", Help, "_Sobre o Accessible Network Analyzer", "Mostra a versão e informações da aplicação.", null);

    public static IReadOnlyList<CommandCategory> Categories { get; } = [File, Capture, Navigate, Help];

    public static IReadOnlyList<CommandDefinition> All { get; } =
    [
        Exit,
        ChooseInterface, StartCapture, TogglePause, StopCapture, ReadCaptureStatus,
        NextPane, PreviousPane, FocusPacketList, FocusPacketDetails, FocusHexView, FocusStatusBar,
        ShowShortcuts, ShowAbout,
    ];
}
