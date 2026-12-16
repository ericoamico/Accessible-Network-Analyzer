# Roteiro de teste manual: Etapa 3 (inspeção)

Execute com o **NVDA** (versão recente) e depois com o **Narrador** (Win+Ctrl+Enter). Anote o que foi anunciado em cada passo. As decisões avaliadas estão na [ADR-0009](../adr/0009-acessibilidade-da-inspecao.md).

## Preparação

```bash
dotnet build AccessibleNetworkAnalyzer.slnx -c Release
```

Use uma captura com tráfego variado (DNS, HTTP, TLS, ICMP), por exemplo uma feita com o Wireshark em uma rede que você tem autorização para monitorar. Reproduza-a sem repetição:

```bash
src/NetworkAnalyzer.App/bin/Release/net10.0-windows/NetworkAnalyzer.App.exe --replay caminho\para\captura.pcapng --replay-rate 1000
```

## Parte A: lista de pacotes

| # | Ação | Resultado esperado |
|---|---|---|
| A1 | Ctrl+Home | Lê "Pacote 1, <protocolo>, de <origem> para <destino>, <Info>, N bytes, T segundos". Os cabeçalhos são Nº, Tempo, Origem, Destino, Protocolo, Tamanho e Info. |
| A2 | Setas para baixo e para cima por 20 pacotes | Cada linha é lida por completo, sem atraso perceptível. Pacotes com problema dizem "malformado" ou "com avisos". |
| A3 | Ctrl+Shift+R | Repete o resumo do pacote selecionado de qualquer painel. |
| A4 | Ctrl+C na lista | Anuncia "Linha do pacote N copiada." Colado no Bloco de Notas, as colunas aparecem separadas por tabulação. |

## Parte B: árvore de detalhes

| # | Ação | Resultado esperado |
|---|---|---|
| B1 | Ctrl+2 | O foco vai para "Detalhes do pacote". Setas leem os protocolos ("Ethernet II, …", "Internet Protocol versão 4, …"). |
| B2 | Seta direita em IPv4, setas para baixo | O nó abre e cada campo lê "Nome: valor", por exemplo "Tempo de vida (TTL): 64". |
| B3 | Selecionar "Tempo de vida (TTL)", Ctrl+1, seta para baixo, Ctrl+2 | No pacote seguinte, IPv4 continua aberto e "Tempo de vida (TTL)" continua selecionado. |
| B4 | Em um protocolo, Shift+seta direita e depois Shift+seta esquerda | Abre e depois fecha o nó com todos os subnós. O foco continua no nó. |
| B5 | Ctrl+C em um campo | Anuncia "Campo copiado." O texto colado é "Nome: valor". |
| B6 | Ctrl+Shift+C | Anuncia "Pacote N copiado como texto." O texto colado tem o resumo e a árvore completa, indentada. |
| B7 | Pacote truncado pelo limite de captura (snaplen) | O quadro tem uma nota explicando que o pacote foi capturado parcialmente; a linha não diz "malformado". |

## Parte C: hexadecimal

| # | Ação | Resultado esperado |
|---|---|---|
| C1 | Na árvore, selecionar "Origem" do IPv4 e pressionar Ctrl+Shift+B | Lê "Byte N de M, deslocamento 0x…: valor 0x…, … decimal, caractere …. Campo: Origem: …". O foco continua na árvore. |
| C2 | Ctrl+3 | O foco vai para "Hexadecimal". Os bytes do campo selecionado estão destacados e o leitor lê as linhas "deslocamento, bytes, texto". |
| C3 | Mover o cursor com as setas e pressionar Ctrl+Shift+B | Lê o byte sob o cursor e o campo mais específico que o contém. Mover o cursor não gera anúncios extras. |
| C4 | Ctrl+2 | A árvore mostra selecionado o campo do byte onde o cursor estava. |
| C5 | Selecionar alguns bytes com Shift+setas e Ctrl+C | Anuncia "N bytes copiados em hexadecimal." O texto colado é "45 00 …". |

## Parte D: pesquisa e "ir para"

| # | Ação | Resultado esperado |
|---|---|---|
| D1 | Ctrl+F, digitar `dns`, Enter | O diálogo fecha e o foco vai para o primeiro pacote DNS depois da seleção, que é lido. |
| D2 | F3 várias vezes até passar do fim | Avança entre os resultados. Ao dar a volta, anuncia "A pesquisa recomeçou do início da lista." |
| D3 | Shift+F3 | Volta ao resultado anterior. |
| D4 | Ctrl+F, digitar `inexistente`, Enter | Anuncia "Nenhum pacote contém “inexistente”." A seleção não muda. |
| D5 | Ctrl+G, digitar `0`, Enter | Anuncia "Número inválido: 0. A lista tem N pacotes." |
| D6 | Ctrl+G, digitar um número válido, Enter | O foco vai para a célula desse pacote, que é lido. |
| D7 | Esc em qualquer um dos diálogos | O diálogo fecha sem efeito e o foco volta ao painel anterior. |

## Parte E: menus

| # | Ação | Resultado esperado |
|---|---|---|
| E1 | Alt, setas | Os menus são Arquivo, Editar, Captura, Navegar e Ajuda. Editar lista Copiar, Copiar pacote como texto, Pesquisar pacotes, Próximo resultado, Resultado anterior e Ir para o pacote, cada um com seu atalho. |
| E2 | F1 | O diálogo de atalhos lista os novos comandos nas categorias Editar e Navegar. |

## Registro do resultado

Anote, para o NVDA e para o Narrador, se cada passo teve o comportamento esperado. Leituras repetidas ou excessivas no hexadecimal (C3) indicam que a sincronização silenciosa precisa de ajuste. Perda de foco em B3, C1 ou D6 é um defeito bloqueante.
