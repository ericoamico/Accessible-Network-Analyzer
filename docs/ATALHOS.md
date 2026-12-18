# Atalhos de teclado

> Os comandos são definidos em um catálogo central (`src/NetworkAnalyzer.App/Commands/AppCommands.cs`). Menus, atalhos e o diálogo **Ajuda > Atalhos de teclado** (F1) saem dessa mesma fonte. Um teste automatizado garante que todo atalho implementado esteja listado neste documento. A personalização de atalhos (persistida em SQLite) está prevista para a Etapa 7.
>
> A coluna **Estado** indica se o atalho já funciona ou em que etapa será implementado.

## Critérios de escolha

- **Não usar `Insert` nem `CapsLock` como modificadores**: são as teclas de comando do NVDA e do Narrador.
- **Evitar `Ctrl+Alt+…`**: no teclado ABNT2, `AltGr` equivale a `Ctrl+Alt`, e esses atalhos colidiriam com a digitação de caracteres (`/`, `?`, `°`, `ª`). Há um teste automatizado para isso.
- Seguir convenções do Windows (F6, Ctrl+O, Ctrl+S, Ctrl+F, F3) e do Wireshark quando não houver conflito.
- Todo comando também fica acessível pelo menu (Alt), com nome acessível, texto de ajuda e atalho anunciado. Os menus são Arquivo, Editar, Captura, Filtros, Navegar e Ajuda.
- Comandos que dependem do painel (Ctrl+C, Shift+Right, Shift+Left) não são atalhos globais da janela: cada painel os trata, para não interferir no comportamento nativo das caixas de texto e dos diálogos. Toda cópia é confirmada por voz ("Campo copiado.").

## Gerais

| Ação | Atalho | Estado |
|---|---|---|
| Sair | Alt+F4 | Disponível |
| Mostrar atalhos de teclado | F1 | Disponível |
| Verificar atualizações | Sem atalho (menu Ajuda) | Disponível |

## Navegação

| Ação | Atalho | Estado |
|---|---|---|
| Próximo painel (ordem: filtro, lista, detalhes, hexadecimal, status) | F6 | Disponível |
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

## Filtros de exibição (menu Filtros)

| Ação | Atalho | Estado |
|---|---|---|
| Ir para a barra de filtro de exibição | Ctrl+L | Disponível |
| Aplicar o filtro digitado; com a barra vazia, remover o filtro (na barra) | Enter | Disponível |
| Cancelar a aplicação em andamento ou desfazer a edição (na barra) | Esc | Disponível |
| Filtro anterior e seguinte do histórico (na barra) | Seta para cima / seta para baixo | Disponível |
| Limpar filtro | Ctrl+Shift+L | Disponível |
| Aplicar o campo selecionado na árvore como filtro | Ctrl+Shift+F | Disponível |
| Salvar o filtro atual com um nome | Sem atalho (menu Filtros) | Disponível |
| Filtros salvos: aplicar ou excluir (Delete exclui na lista) | Sem atalho (menu Filtros) | Disponível |

A barra mostra, em texto e no status do controle (`ItemStatus`, lido pelo NVDA com NVDA+Tab), se o filtro é válido, tem aviso ou tem erro, com a coluna do erro. Nada é anunciado enquanto se digita. Ao pressionar Enter, um filtro inválido é anunciado com a explicação, e o cursor vai para o trecho com problema. Um filtro válido é aplicado em segundo plano: se demorar, o início é anunciado ("Aplicando filtro a N pacotes"), e o fim sempre ("Filtro aplicado: X de N pacotes."). O foco continua na barra e o pacote selecionado continua selecionado. Se ele não passar no filtro, o mais próximo é selecionado e o anúncio diz isso. Durante a captura, os pacotes novos são filtrados à medida que chegam.

## Pesquisa (menu Editar)

| Ação | Atalho | Estado |
|---|---|---|
| Pesquisar pacotes (Origem, Destino, Protocolo e Info) | Ctrl+F | Disponível |
| Próximo resultado | F3 | Disponível |
| Resultado anterior | Shift+F3 | Disponível |
| Ir para o pacote número… | Ctrl+G | Disponível |

A pesquisa começa no pacote selecionado e dá a volta na lista, avisando "A pesquisa recomeçou do início da lista". Sem resultado, a seleção não muda e o leitor de tela anuncia "Nenhum pacote contém …". F3 sem pesquisa anterior abre o diálogo de pesquisa. Com um filtro em vigor, a pesquisa e o "ir para" consideram só os pacotes exibidos; o número pedido no "ir para" é o da captura, e um pacote escondido pelo filtro é explicado em vez de ignorado. Para procurar pelo conteúdo de qualquer campo, use um filtro (por exemplo `dns.qry.name contains "exemplo"`).

## Cópia (menu Editar)

| Ação | Atalho | Estado |
|---|---|---|
| Copiar a linha, o campo ou a seleção hex atual (conforme o painel com foco) | Ctrl+C | Disponível |
| Copiar o pacote completo como texto (resumo e árvore completa) | Ctrl+Shift+C | Disponível |

## Análise

| Ação | Atalho | Estado |
|---|---|---|
| Conversações | Ctrl+Shift+V | Planejado (Etapa 6) |
| Endpoints | Ctrl+Shift+N | Planejado (Etapa 6) |
| Hierarquia de protocolos | Ctrl+Shift+H | Planejado (Etapa 6) |
| Seguir fluxo TCP do pacote selecionado | Ctrl+Shift+T | Planejado (Etapa 6) |
