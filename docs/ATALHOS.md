# Atalhos de teclado (proposta)

> Os atalhos serão definidos num catálogo central de comandos (`CommandCatalog`). Menus, barra de ferramentas, `KeyBinding` e este documento sairão da mesma fonte, para que possam ser reconfigurados no futuro (persistidos em SQLite).

## Critérios de escolha

- **Não usar `Insert` nem `CapsLock` como modificadores**: são as teclas de comando do NVDA e do Narrador.
- **Evitar `Ctrl+Alt+…`**: no teclado ABNT2, `AltGr` equivale a `Ctrl+Alt`, e esses atalhos colidiriam com a digitação de caracteres (`/`, `?`, `°`, `ª`).
- Seguir convenções do Windows (F6, Ctrl+O, Ctrl+S, Ctrl+F, F3) e do Wireshark quando não houver conflito.
- Todo comando também fica acessível pelo menu (Alt), com nome acessível e atalho anunciado.

## Captura

| Ação | Atalho |
|---|---|
| Escolher interface de captura | Ctrl+K |
| Iniciar captura | Ctrl+E |
| Pausar ou retomar captura | Ctrl+Shift+P |
| Parar captura | Ctrl+Shift+E |
| Ler status da captura (pacotes, descartes, taxa, duração) | Ctrl+Shift+I |

## Arquivos

| Ação | Atalho |
|---|---|
| Abrir arquivo | Ctrl+O |
| Salvar captura | Ctrl+S |
| Salvar como / salvar filtrados | Ctrl+Shift+S |
| Exportar pacotes selecionados ou resultados | Ctrl+Shift+X |

## Filtros e pesquisa

| Ação | Atalho |
|---|---|
| Ir para a barra de filtro de exibição | Ctrl+L |
| Aplicar filtro (na barra de filtro) | Enter |
| Limpar filtro | Ctrl+Shift+L |
| Pesquisar pacotes | Ctrl+F |
| Próximo e anterior resultado | F3 e Shift+F3 |
| Ir para o pacote número… | Ctrl+G |

## Navegação

| Ação | Atalho |
|---|---|
| Próximo e anterior painel | F6 e Shift+F6 |
| Lista de pacotes | Ctrl+1 |
| Detalhes do pacote (árvore) | Ctrl+2 |
| Hexadecimal | Ctrl+3 |
| Barra de status | Ctrl+4 |
| Primeiro e último pacote (na lista) | Ctrl+Home e Ctrl+End |
| Expandir e recolher nó (na árvore) | Seta direita e seta esquerda |
| Expandir e recolher todos os subnós | Shift+seta direita e Shift+seta esquerda |
| Ler o byte e o campo atuais (no hex) | Ctrl+Shift+B |
| Ler o resumo completo do pacote selecionado | Ctrl+Shift+R |

## Cópia

| Ação | Atalho |
|---|---|
| Copiar a linha, o campo ou a seleção hex atual | Ctrl+C |
| Copiar o pacote completo como texto (todas as colunas e a árvore expandida) | Ctrl+Shift+C |
| Aplicar o campo selecionado como filtro (na árvore) | Ctrl+Shift+F |

## Análise

| Ação | Atalho |
|---|---|
| Conversações | Ctrl+Shift+V |
| Endpoints | Ctrl+Shift+N |
| Hierarquia de protocolos | Ctrl+Shift+H |
| Seguir fluxo TCP do pacote selecionado | Ctrl+Shift+T |
