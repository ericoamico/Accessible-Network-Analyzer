# Atalhos de teclado

> Os comandos são definidos em um catálogo central (`src/NetworkAnalyzer.App/Commands/AppCommands.cs`). Menus, atalhos e o diálogo **Ajuda > Atalhos de teclado** (F1) saem dessa mesma fonte. Um teste automatizado garante que todo atalho implementado esteja listado neste documento. A personalização de atalhos (persistida em SQLite) está prevista para a Etapa 7.
>
> A coluna **Estado** indica se o atalho já funciona ou em que etapa será implementado.

## Critérios de escolha

- **Não usar `Insert` nem `CapsLock` como modificadores**: são as teclas de comando do NVDA e do Narrador.
- **Evitar `Ctrl+Alt+…`**: no teclado ABNT2, `AltGr` equivale a `Ctrl+Alt`, e esses atalhos colidiriam com a digitação de caracteres (`/`, `?`, `°`, `ª`). Há um teste automatizado para isso.
- Seguir convenções do Windows (F6, Ctrl+O, Ctrl+S, Ctrl+F, F3) e do Wireshark quando não houver conflito.
- Todo comando também fica acessível pelo menu (Alt), com nome acessível, texto de ajuda e atalho anunciado.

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
| Expandir e recolher todos os subnós | Shift+seta direita / Shift+seta esquerda | Planejado (Etapa 3) |
| Ler o byte e o campo atuais (no hex) | Ctrl+Shift+B | Planejado (Etapa 3) |
| Ler o resumo completo do pacote selecionado | Ctrl+Shift+R | Planejado (Etapa 3) |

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

## Filtros e pesquisa

| Ação | Atalho | Estado |
|---|---|---|
| Ir para a barra de filtro de exibição | Ctrl+L | Planejado (Etapa 4) |
| Aplicar filtro (na barra de filtro) | Enter | Planejado (Etapa 4) |
| Limpar filtro | Ctrl+Shift+L | Planejado (Etapa 4) |
| Pesquisar pacotes | Ctrl+F | Planejado (Etapa 3) |
| Próximo resultado | F3 | Planejado (Etapa 3) |
| Resultado anterior | Shift+F3 | Planejado (Etapa 3) |
| Ir para o pacote número… | Ctrl+G | Planejado (Etapa 3) |

## Cópia

| Ação | Atalho | Estado |
|---|---|---|
| Copiar a linha, o campo ou a seleção hex atual | Ctrl+C | Planejado (Etapa 3) |
| Copiar o pacote completo como texto (colunas e árvore expandida) | Ctrl+Shift+C | Planejado (Etapa 3) |
| Aplicar o campo selecionado como filtro (na árvore) | Ctrl+Shift+F | Planejado (Etapa 4) |

## Análise

| Ação | Atalho | Estado |
|---|---|---|
| Conversações | Ctrl+Shift+V | Planejado (Etapa 6) |
| Endpoints | Ctrl+Shift+N | Planejado (Etapa 6) |
| Hierarquia de protocolos | Ctrl+Shift+H | Planejado (Etapa 6) |
| Seguir fluxo TCP do pacote selecionado | Ctrl+Shift+T | Planejado (Etapa 6) |
