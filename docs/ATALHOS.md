# Atalhos de teclado

> Os comandos são definidos em um catálogo central (`src/NetworkAnalyzer.App/Commands/AppCommands.cs`). Menus, atalhos e o diálogo **Ajuda > Atalhos de teclado** (F1) saem dessa mesma fonte. Um teste automatizado garante que todo atalho implementado esteja listado neste documento. A personalização de atalhos (persistida em SQLite) está prevista para a Etapa 7.
>
> A coluna **Estado** indica se o atalho já funciona ou em que etapa será implementado.

## Critérios de escolha

- **Não usar `Insert` nem `CapsLock` como modificadores**: são as teclas de comando do NVDA e do Narrador.
- **Evitar `Ctrl+Alt+…`**: no teclado ABNT2, `AltGr` equivale a `Ctrl+Alt`, e esses atalhos colidiriam com a digitação de caracteres (`/`, `?`, `°`, `ª`). Há um teste automatizado para isso.
- Seguir convenções do Windows (F6, Ctrl+O, Ctrl+S, Ctrl+F, F3) e do Wireshark quando não houver conflito.
- Todo comando também fica acessível pelo menu (Alt), com nome acessível, texto de ajuda e atalho anunciado. Os menus são Arquivo, Editar, Captura, Navegar e Ajuda.
- Comandos que dependem do painel (Ctrl+C, Shift+Right, Shift+Left) não são atalhos globais da janela: cada painel os trata, para não interferir no comportamento nativo das caixas de texto e dos diálogos. Toda cópia é confirmada por voz ("Campo copiado.").

## Gerais

| Ação | Atalho | Estado |
|---|---|---|
| Sair | Alt+F4 | Disponível |
| Mostrar atalhos de teclado | F1 | Disponível |

## Navegação

| Ação | Atalho | Estado |
|---|---|---|
| Próximo painel | F6 | Disponível |
| Painel anterior | Shift+F6 | Disponível |
| Lista de pacotes | Ctrl+1 | Disponível |
| Detalhes do pacote (árvore) | Ctrl+2 | Disponível |
| Hexadecimal | Ctrl+3 | Disponível |
| Barra de status | Ctrl+4 | Disponível |
| Primeiro e último pacote (na lista) | Ctrl+Home / Ctrl+End | Nativo do controle de tabela |
| Expandir e recolher nó (na árvore) | Seta direita / seta esquerda | Nativo do controle de árvore |
| Expandir o nó e todos os subnós (na árvore) | Shift+Right | Disponível |
| Recolher o nó e todos os subnós (na árvore) | Shift+Left | Disponível |
| Ler o byte e o campo atuais (no hex; em outros painéis, o byte do campo selecionado) | Ctrl+Shift+B | Disponível |
| Ler o resumo completo do pacote selecionado | Ctrl+Shift+R | Disponível |

Shift+Right e Shift+Left (Shift+seta direita e Shift+seta esquerda) só agem na árvore de detalhes; nos outros painéis as teclas mantêm o comportamento padrão (por exemplo, estender a seleção de texto no hexadecimal). Expansão e seleção da árvore são preservadas ao trocar de pacote: os mesmos protocolos e campos continuam abertos.

Árvore e hexadecimal ficam sincronizados nos dois sentidos, sem roubar o foco: selecionar um campo na árvore destaca seus bytes no hexadecimal; mover o cursor no hexadecimal seleciona, em silêncio, o campo mais específico que contém o byte (use Ctrl+Shift+B para ouvi-lo).

## Captura

| Ação | Atalho | Estado |
|---|---|---|
| Escolher interface de captura | Ctrl+K | Disponível |
| Iniciar captura | Ctrl+E | Disponível |
| Pausar ou retomar captura | Ctrl+Shift+P | Disponível |
| Parar captura | Ctrl+Shift+E | Disponível |
| Ler status da captura (pacotes, descartes, taxa, duração) | Ctrl+Shift+I | Disponível |
| Atualizar o texto do status (com o foco no status) | F5 | Disponível |

Os comandos de captura nunca ficam desabilitados: quando não podem agir, dizem por quê (por exemplo, "Nenhuma captura em andamento"). Enquanto o campo de status tem foco, o texto não muda sozinho, para não interromper a leitura; F5 o atualiza.

### Diálogo "Escolher interface de captura"

| Ação | Atalho | Estado |
|---|---|---|
| Ir para a lista de interfaces | Alt+I | Disponível |
| Iniciar a captura na interface selecionada (na lista) | Enter | Disponível |
| Botão Iniciar captura (de qualquer campo) | Alt+C | Disponível |
| Ir para o filtro de captura | Alt+F | Disponível |
| Ir para o tamanho do buffer | Alt+B | Disponível |
| Ligar ou desligar o modo promíscuo | Alt+P | Disponível |
| Ir para o estado do driver | Alt+D | Disponível |
| Atualizar a lista de interfaces | F5 | Disponível |
| Abrir o site do Npcap (quando ausente) | Alt+N | Disponível |
| Cancelar | Esc | Disponível |

## Arquivos

| Ação | Atalho | Estado |
|---|---|---|
| Abrir arquivo | Ctrl+O | Planejado (Etapa 5) |
| Salvar captura | Ctrl+S | Planejado (Etapa 5) |
| Salvar como / salvar filtrados | Ctrl+Shift+S | Planejado (Etapa 5) |
| Exportar pacotes selecionados ou resultados | Ctrl+Shift+X | Planejado (Etapa 5) |

## Filtros e pesquisa (menu Editar)

| Ação | Atalho | Estado |
|---|---|---|
| Ir para a barra de filtro de exibição | Ctrl+L | Planejado (Etapa 4) |
| Aplicar filtro (na barra de filtro) | Enter | Planejado (Etapa 4) |
| Limpar filtro | Ctrl+Shift+L | Planejado (Etapa 4) |
| Pesquisar pacotes (Origem, Destino, Protocolo e Info) | Ctrl+F | Disponível |
| Próximo resultado | F3 | Disponível |
| Resultado anterior | Shift+F3 | Disponível |
| Ir para o pacote número… | Ctrl+G | Disponível |

A pesquisa começa no pacote selecionado e dá a volta na lista, avisando "A pesquisa recomeçou do início da lista". Sem resultado, a seleção não muda e o leitor de tela anuncia "Nenhum pacote contém …". F3 sem pesquisa anterior abre o diálogo de pesquisa. A pesquisa no conteúdo dos campos (filtros) chega na Etapa 4.

## Cópia (menu Editar)

| Ação | Atalho | Estado |
|---|---|---|
| Copiar a linha, o campo ou a seleção hex atual (conforme o painel com foco) | Ctrl+C | Disponível |
| Copiar o pacote completo como texto (resumo e árvore completa) | Ctrl+Shift+C | Disponível |
| Aplicar o campo selecionado como filtro (na árvore) | Ctrl+Shift+F | Planejado (Etapa 4) |

## Análise

| Ação | Atalho | Estado |
|---|---|---|
| Conversações | Ctrl+Shift+V | Planejado (Etapa 6) |
| Endpoints | Ctrl+Shift+N | Planejado (Etapa 6) |
| Hierarquia de protocolos | Ctrl+Shift+H | Planejado (Etapa 6) |
| Seguir fluxo TCP do pacote selecionado | Ctrl+Shift+T | Planejado (Etapa 6) |
