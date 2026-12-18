# Roteiro de teste manual: Etapa 4 (filtros)

Execute com o **NVDA** (versão recente) e depois com o **Narrador** (Win+Ctrl+Enter). Anote o que foi anunciado em cada passo. As decisões avaliadas estão na [ADR-0010](../adr/0010-filtros-de-exibicao.md).

## Preparação

```bash
dotnet build AccessibleNetworkAnalyzer.slnx -c Release
```

Use uma captura com tráfego variado (DNS, HTTP, TLS), de uma rede que você tem autorização para monitorar, e reproduza-a:

```bash
src/NetworkAnalyzer.App/bin/Release/net10.0-windows/NetworkAnalyzer.App.exe --replay caminho\para\captura.pcapng --replay-rate 1000
```

## Parte A: barra de filtro

| # | Ação | Resultado esperado |
|---|---|---|
| A1 | Ctrl+L | Anuncia "Filtro de exibição, edição". NVDA+Tab lê também o estado: "Nenhum filtro. Digite uma expressão…". |
| A2 | F6 a partir da barra; depois Shift+F6 | F6 vai para a lista de pacotes; Shift+F6 volta para a barra. A ordem completa é filtro, lista, detalhes, hexadecimal, status. |
| A3 | Digitar `tcp.port ==` devagar | Só o eco normal das teclas. Nenhum anúncio de erro durante a digitação. NVDA+Tab lê "Filtro inválido. Coluna …". O texto abaixo da barra diz o mesmo. |
| A4 | Enter | Anuncia "Filtro inválido. Coluna …: …". O cursor seleciona o trecho com problema (Shift+setas confirmam). A lista não muda. |
| A5 | Digitar `ip.scr == 10.0.0.1` e Enter | O erro sugere "Você quis dizer “ip.src”?". |
| A6 | Corrigir para um filtro válido (por exemplo `dns`) e Enter | Anuncia uma vez "Filtro aplicado: X de N pacotes." O foco continua na barra. NVDA+Tab lê "Filtro válido e em vigor.". |
| A7 | Ctrl+4 (status) | O status inclui "Filtro dns: X de N exibidos.". |

## Parte B: seleção, histórico e cancelamento

| # | Ação | Resultado esperado |
|---|---|---|
| B1 | Na lista, selecionar um pacote que não é DNS; Ctrl+L; digitar `dns` e Enter | O anúncio termina com "O pacote N não passa no filtro; selecionado o pacote M.". Ctrl+1 cai no pacote M. |
| B2 | Selecionar um pacote DNS; Ctrl+Shift+L | Anuncia "Filtro removido. N pacotes exibidos." O mesmo pacote continua selecionado. |
| B3 | Ctrl+L; seta para cima, várias vezes; seta para baixo | Lê "Histórico 1 de n: dns." e assim por diante; no fim, "Início do histórico de filtros."; voltando, "Texto digitado: …". |
| B4 | Em uma captura grande (centenas de milhares de pacotes), aplicar `frame contains "GET"` | Se demorar, anuncia "Aplicando filtro a N pacotes. Esc na barra de filtro cancela." O status mostra a porcentagem. |
| B5 | Esc durante a aplicação | Anuncia "Aplicação do filtro cancelada…". A lista fica como estava. |
| B6 | Editar o texto sem aplicar e pressionar Esc | Anuncia "Texto do filtro restaurado: …". |

## Parte C: campo como filtro e filtros salvos

| # | Ação | Resultado esperado |
|---|---|---|
| C1 | Na árvore (Ctrl+2), selecionar "Origem" do IPv4 e pressionar Ctrl+Shift+F | A barra passa a conter `ip.src == <endereço>` e o resultado é anunciado. O foco continua na árvore. |
| C2 | Ctrl+Shift+F no nó de um protocolo (por exemplo "Domain Name System") | A barra passa a conter só o nome do protocolo (`dns`) e o resultado é anunciado. Sem nó selecionado, o comando explica que é preciso selecionar um campo. |
| C3 | Alt, menu Filtros, "Salvar filtro atual…"; digitar um nome e Enter | Anuncia "Filtro “nome” salvo.". |
| C4 | Menu Filtros, "Filtros salvos…" | A lista anuncia "nome, expressão". Enter aplica; Delete exclui e o foco vai para o item seguinte; Esc fecha. |
| C5 | Fechar e reabrir a aplicação | O histórico (setas na barra) e os filtros salvos continuam lá. |

## Parte D: captura em andamento

| # | Ação | Resultado esperado |
|---|---|---|
| D1 | Iniciar uma captura ao vivo (Ctrl+E), aplicar `dns` e gerar consultas DNS (por exemplo, `nslookup exemplo.com` em um terminal) | Os pacotes DNS aparecem na lista à medida que chegam, sem anúncio por pacote e sem mover o foco. |
| D2 | Parar e iniciar outra captura | O filtro continua em vigor e a barra mantém o texto. |

## Parte E: atualizações (só com o pacote de uma release)

| # | Ação | Resultado esperado |
|---|---|---|
| E1 | Abrir uma versão antiga quando houver uma mais nova publicada | Depois de alguns segundos, um único anúncio: "Nova versão X disponível. Para instalar, use o menu Ajuda, Verificar atualizações." Nenhuma janela abre e o foco não muda. |
| E2 | Ajuda > Verificar atualizações | Anuncia "Procurando atualizações…". Abre a confirmação com a versão e as novidades, legível com setas ou NVDA+B. |
| E3 | Confirmar | Anuncia "Baixando a versão X…". Ctrl+4 mostra a porcentagem no status. A aplicação fecha e abre de novo e anuncia "Atualização concluída. Você está usando a versão X.". |
| E4 | Verificar de novo | Anuncia "Você já usa a versão mais recente, X.". |
| E5 | Sem internet, Ajuda > Verificar atualizações | Uma mensagem de erro explica o problema; a aplicação continua normalmente. |
