namespace NetworkAnalyzer.App.Commands;

/// <summary>
/// Catálogo padrão de comandos. Somente comandos efetivamente implementados entram aqui; os atalhos
/// planejados para etapas futuras estão documentados em docs/ATALHOS.md.
/// </summary>
public static class AppCommands
{
    public static readonly CommandCategory File = new("file", "_Arquivo", 0);
    public static readonly CommandCategory Edit = new("edit", "_Editar", 1);
    public static readonly CommandCategory Capture = new("capture", "_Captura", 2);
    public static readonly CommandCategory Filter = new("filter", "_Filtros", 3);
    public static readonly CommandCategory Navigate = new("navigate", "_Navegar", 4);
    public static readonly CommandCategory Help = new("help", "Aj_uda", 5);

    public static readonly CommandDefinition Exit = new(
        "file.exit", File, "Sai_r", "Fecha a aplicação.", "Alt+F4");

    public static readonly CommandDefinition Copy = new(
        "edit.copy", Edit, "_Copiar",
        "Copia o item do painel atual: as colunas da linha na lista, o campo e o valor na árvore ou os bytes selecionados em hexadecimal.",
        "Ctrl+C", PaneScoped: true);

    public static readonly CommandDefinition CopyPacket = new(
        "edit.copy-packet", Edit, "Copiar _pacote como texto",
        "Copia o resumo do pacote selecionado e todos os seus campos, um por linha, com indentação por nível.", "Ctrl+Shift+C");

    public static readonly CommandDefinition Find = new(
        "edit.find", Edit, "Pe_squisar pacotes…",
        "Procura um texto nas colunas Origem, Destino, Protocolo e Info, a partir do pacote selecionado.", "Ctrl+F");

    public static readonly CommandDefinition FindNext = new(
        "edit.find-next", Edit, "Próximo _resultado", "Procura o próximo pacote com o texto pesquisado.", "F3");

    public static readonly CommandDefinition FindPrevious = new(
        "edit.find-previous", Edit, "Resultado _anterior", "Procura o pacote anterior com o texto pesquisado.", "Shift+F3");

    public static readonly CommandDefinition GoToPacket = new(
        "edit.go-to", Edit, "_Ir para o pacote…", "Seleciona o pacote pelo número.", "Ctrl+G");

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

    public static readonly CommandDefinition FocusFilter = new(
        "filter.focus", Filter, "_Ir para a barra de filtro",
        "Move o foco para a barra de filtro de exibição. Lá, Enter aplica o filtro e as setas para cima e para baixo percorrem o histórico.", "Ctrl+L");

    public static readonly CommandDefinition ApplyFilter = new(
        "filter.apply", Filter, "_Aplicar filtro",
        "Aplica o texto da barra de filtro (o mesmo que Enter na barra). Com o texto vazio, remove o filtro.", null);

    public static readonly CommandDefinition ClearFilter = new(
        "filter.clear", Filter, "_Limpar filtro",
        "Remove o filtro de exibição e volta a mostrar todos os pacotes, mantendo o pacote selecionado.", "Ctrl+Shift+L");

    public static readonly CommandDefinition ApplyFieldAsFilter = new(
        "filter.apply-field", Filter, "Aplicar _campo selecionado como filtro",
        "Cria e aplica um filtro com o campo e o valor selecionados na árvore de detalhes, por exemplo ip.src == 10.0.0.1.", "Ctrl+Shift+F");

    public static readonly CommandDefinition SaveFilter = new(
        "filter.save", Filter, "_Salvar filtro atual…", "Guarda o filtro da barra com um nome, para usá-lo depois.", null);

    public static readonly CommandDefinition ShowSavedFilters = new(
        "filter.saved", Filter, "Filtros sal_vos…", "Mostra os filtros salvos para aplicar ou excluir.", null);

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

    public static readonly CommandDefinition ExpandSubtree = new(
        "navigate.expand-subtree", Navigate, "E_xpandir todos os subnós",
        "Na árvore de detalhes, expande o nó selecionado e todos os nós abaixo dele.", "Shift+Right", PaneScoped: true);

    public static readonly CommandDefinition CollapseSubtree = new(
        "navigate.collapse-subtree", Navigate, "Re_colher todos os subnós",
        "Na árvore de detalhes, recolhe o nó selecionado e todos os nós abaixo dele.", "Shift+Left", PaneScoped: true);

    public static readonly CommandDefinition ReadPacketSummary = new(
        "navigate.read-packet", Navigate, "Ler _resumo do pacote",
        "Lê o resumo completo do pacote selecionado: número, protocolo, endereços, informações, tamanho e tempo.", "Ctrl+Shift+R");

    public static readonly CommandDefinition ReadCurrentByte = new(
        "navigate.read-byte", Navigate, "Ler b_yte atual",
        "Lê a posição e o valor do byte atual do hexadecimal e o campo a que ele pertence.", "Ctrl+Shift+B");

    public static readonly CommandDefinition ShowShortcuts = new(
        "help.shortcuts", Help, "_Atalhos de teclado", "Mostra a lista de atalhos de teclado disponíveis.", "F1");

    public static readonly CommandDefinition CheckForUpdates = new(
        "help.updates", Help, "_Verificar atualizações…",
        "Procura uma versão nova do Accessible Network Analyzer e, se houver, oferece baixá-la e instalá-la.", null);

    public static readonly CommandDefinition ShowAbout = new(
        "help.about", Help, "_Sobre o Accessible Network Analyzer", "Mostra a versão e informações da aplicação.", null);

    public static IReadOnlyList<CommandCategory> Categories { get; } = [File, Edit, Capture, Filter, Navigate, Help];

    public static IReadOnlyList<CommandDefinition> All { get; } =
    [
        Exit,
        Copy, CopyPacket, Find, FindNext, FindPrevious, GoToPacket,
        ChooseInterface, StartCapture, TogglePause, StopCapture, ReadCaptureStatus,
        FocusFilter, ApplyFilter, ClearFilter, ApplyFieldAsFilter, SaveFilter, ShowSavedFilters,
        NextPane, PreviousPane, FocusPacketList, FocusPacketDetails, FocusHexView, FocusStatusBar,
        ExpandSubtree, CollapseSubtree, ReadPacketSummary, ReadCurrentByte,
        ShowShortcuts, CheckForUpdates, ShowAbout,
    ];
}
