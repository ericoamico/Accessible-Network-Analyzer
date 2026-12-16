# Roteiro de teste manual: Etapa 2 (captura)

Execute com **NVDA** (versão recente) e depois com o **Narrador** (Win+Ctrl+Enter). Anote o que foi anunciado em cada passo e qualquer atraso perceptível. Este roteiro fecha os *spikes* R1 (lista em alta taxa) e R10 (notificações UIA) do planejamento.

## Preparação

```bash
dotnet build AccessibleNetworkAnalyzer.slnx -c Release
```

Para os testes de carga, use qualquer arquivo `.pcap` ou `.pcapng` com algumas dezenas de milhares de pacotes (por exemplo, uma captura própria feita com o Wireshark em uma rede que você tem autorização para monitorar).

## Parte A: sem Npcap ou sem permissão

| # | Ação | Resultado esperado |
|---|---|---|
| A1 | Em uma máquina sem Npcap, abrir a aplicação e pressionar Ctrl+K | Abre "Escolher interface de captura". O foco fica em "Estado do driver de captura", que lê que o Npcap não está instalado, que abrir arquivos continua disponível e onde instalá-lo. |
| A2 | Tab até "Abrir site do Npcap" e Enter | O navegador abre a página de download do Npcap. |
| A3 | Alt+C (Iniciar captura) | A mensagem de problema é anunciada e o foco volta ao estado do driver. O diálogo continua aberto. |
| A4 | Com o Npcap instalado no modo "somente administradores" e a aplicação sem elevação, Ctrl+K | O estado explica que é preciso executar como administrador ou reinstalar o Npcap sem a restrição. A aplicação não pede elevação por conta própria. |

## Parte B: captura ao vivo

| # | Ação | Resultado esperado |
|---|---|---|
| B1 | Ctrl+K | O foco fica na interface sugerida (conectada, não loopback). As setas leem "nome, estado, endereços". O estado do driver inclui o aviso de autorização. |
| B2 | Alt+F, digitar `tcp port abc` e Enter | "Filtro de captura inválido…" é anunciado, o foco fica no filtro e o diálogo continua aberto. |
| B3 | Apagar o filtro, Alt+I, Enter | O diálogo fecha e "Captura iniciada em <interface>." é anunciado uma única vez. O foco volta à lista de pacotes. |
| B4 | Navegar com as setas enquanto a lista cresce | Cada linha lê "Pacote N, tempo, tamanho, enlace". O foco e a linha atual não mudam sozinhos. Nenhum anúncio de contagem. |
| B5 | Ctrl+Shift+I | Lê o estado detalhado: pacotes, descartes, taxa média, volume e duração. |
| B6 | Ctrl+4 e aguardar alguns segundos | O texto do status não muda nem é relido enquanto tem foco. F5 atualiza e o NVDA lê o novo texto. |
| B7 | Ctrl+Shift+P, aguardar, Ctrl+Shift+P | "Captura pausada. Os pacotes recebidos durante a pausa serão descartados." e depois "Captura retomada.". Ctrl+Shift+I informa quantos pacotes foram ignorados. |
| B8 | Ctrl+Shift+E | "Captura parada. N pacotes." Ctrl+Shift+E de novo: "Nenhuma captura em andamento." |
| B9 | Ctrl+E | Pergunta se deve descartar os N pacotes da captura atual. A resposta padrão (Enter) é **Não**. |
| B10 | Desconectar o cabo ou desativar o Wi-Fi durante uma captura | Anúncio importante explicando a interrupção. Os pacotes já capturados continuam na lista. |

## Parte C: carga (critério de aceite da etapa)

Inicie a aplicação reproduzindo um arquivo a 5 000 pacotes/s, em laço:

```bash
src/NetworkAnalyzer.App/bin/Release/net10.0-windows/NetworkAnalyzer.App.exe --replay caminho\para\captura.pcapng --replay-rate 5000 --replay-loop
```

| # | Ação | Resultado esperado |
|---|---|---|
| C1 | Aguardar o anúncio | "Reprodução de <arquivo> iniciada." |
| C2 | Por 10 minutos: navegar na lista com setas, Page Down e Ctrl+Home; alternar painéis com F6; abrir os menus | Teclado e leitura sem travamentos perceptíveis. O foco nunca é roubado e a linha atual não muda sozinha. |
| C3 | Ctrl+End | Vai à última linha carregada. A lista continua crescendo sem mover o foco dessa linha. |
| C4 | Acompanhar a memória no Gerenciador de Tarefas | O uso estabiliza. Cresce apenas o índice, cerca de 64 bytes por pacote. |
| C5 | Ctrl+Shift+I a cada poucos minutos | A taxa média fica perto de 5 000 pacotes/s e os descartes, se houver, aparecem por causa. |
| C6 | Fechar a aplicação durante a reprodução | Fecha em poucos segundos. O arquivo temporário de captura é apagado (pasta `temp` do diretório de dados). |

## Registro do resultado

Anote para NVDA e Narrador, em cada parte, se o comportamento foi o esperado. Problemas com R1 (foco ou leitura da lista sob carga) acionam o plano B do planejamento: lista congelada durante a captura, atualizada sob demanda. Problemas com R10 (anúncios não lidos) acionam o *fallback* por `LiveSetting`.
