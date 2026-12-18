# Roteiro de teste manual: Etapa 1

Execute com **NVDA** (versão recente) e depois com o **Narrador** (Win+Ctrl+Enter). Anote o que foi anunciado em cada passo.

## Preparação

```bash
dotnet build AccessibleNetworkAnalyzer.slnx -c Release
```

```bash
src/NetworkAnalyzer.App/bin/Release/net10.0-windows/NetworkAnalyzer.App.exe
```

## Passos

| # | Ação | Resultado esperado |
|---|---|---|
| 1 | Abrir a aplicação | O título "Accessible Network Analyzer" é anunciado. O foco fica na **Lista de pacotes** (tabela), com o texto de ajuda "Nenhum pacote carregado." disponível (NVDA+Tab). |
| 2 | F6 | Foco em "Detalhes do pacote" (árvore). |
| 3 | F6 | Foco em "Hexadecimal" (edição somente leitura). |
| 4 | F6 | Foco em "Status", que lê "Nenhuma captura em andamento e nenhum arquivo aberto.". |
| 5 | F6 | Foco em "Filtro de exibição" (caixa de edição; desde a Etapa 4). |
| 6 | F6 | Volta para "Lista de pacotes". |
| 6a | Shift+F6 | Volta para "Filtro de exibição". |
| 7 | Ctrl+L, Ctrl+1, Ctrl+2, Ctrl+3, Ctrl+4 | Foco direto em cada painel, com o nome anunciado. |
| 8 | Tab e Shift+Tab | A mesma ordem dos painéis. Divisores não recebem foco. |
| 9 | Alt | O menu "Arquivo" é anunciado. Setas percorrem "Arquivo", "Editar", "Captura", "Filtros", "Navegar" e "Ajuda". Cada item anuncia o nome e o atalho (por exemplo, "Próximo painel, F6"). |
| 10 | F1 | Abre "Atalhos de teclado". O foco fica na primeira célula da tabela e as setas anunciam célula e cabeçalho de coluna. |
| 11 | Esc | Fecha o diálogo e o foco volta ao painel onde estava. |
| 12 | Ajuda > Sobre | Diálogo com a versão, legível com setas ou NVDA+B. Enter fecha. |
| 13 | Redimensionar e mover a janela, fechar com Alt+F4 e reabrir | A janela reabre na mesma posição e tamanho. |

## Como reportar

Para cada passo com problema, informe: leitor de tela e versão, o que foi anunciado e o que era esperado.
