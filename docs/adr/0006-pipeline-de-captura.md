# ADR-0006: Pipeline de captura, armazenamento em spill e reprodução

- **Estado:** Aceita (2026-12-16, Etapa 2)

## Contexto

Uma captura ao vivo pode chegar a milhares de pacotes por segundo por horas. A thread do driver não pode bloquear, a memória não pode crescer com a captura, e a interface não pode ser atualizada por pacote. A Etapa 2 também precisa de uma forma reproduzível de gerar carga (testes de carga e de acessibilidade) sem depender de uma rede real.

## Decisão

1. **Sessão + origem plugável.** `CaptureSession` (Capture) concentra a máquina de estados, os contadores e o canal. A origem dos frames é um `ICaptureBackend` interno: `SharpPcapBackend` (Npcap/libpcap) ou `ReplayBackend` (arquivo). A lógica da sessão é testada com uma origem falsa.
2. **Canal limitado sem bloqueio.** A thread da origem copia cada frame para um buffer do `ArrayPool` e chama `TryWrite` em um `Channel` limitado (32 768 frames, cerca de 6,5 s a 5 000 pacotes/s). Com o canal cheio, o frame é descartado e contado em `DroppedByApplication`. A pausa (ADR-0004) descarta antes do canal.
3. **Ingestão em lotes.** `CaptureWorkspace` (Infrastructure) drena o canal em lotes de até 4 096 frames, grava no armazenamento e chama `Flush` no fim de cada lote. Só então os registros ficam visíveis em `IPacketStore.Count`, o que garante que a interface nunca lê um registro cujos bytes ainda não estão no disco.
4. **Spill PCAPNG + índice em memória.** `SpillPacketStore` (Storage) grava os bytes em um PCAPNG temporário, por um `FileStream` com buffer de 1 MB, e lê por `RandomAccess` com outro handle. Na memória fica apenas o índice de `PacketRecord`, em blocos fixos. O arquivo é apagado na liberação, e arquivos órfãos de sessões anteriores são limpos na inicialização.
5. **Snapshots coalescidos.** A área de trabalho publica um `WorkspaceSnapshot` a cada 250 ms durante a captura e a cada mudança de estado, nunca por pacote. "Parado" só é publicado depois que todos os frames recebidos foram gravados (até lá o estado é "Parando").
6. **Falha de armazenamento.** Um erro de gravação (por exemplo, disco cheio) para a sessão, libera os frames restantes, preserva o que já foi gravado e publica o estado "Falhou" com um erro `StorageFailure` compreensível.
7. **Troca de captura.** Uma nova captura só substitui a anterior depois que a nova origem abre com sucesso: se ela falhar (permissão, interface ausente), a captura anterior continua visível. O armazenamento substituído é mantido até a captura seguinte, porque a interface pode ainda estar lendo dele.
8. **Reprodução.** `ReplayBackend` lê o arquivo pelo `ICaptureFileReader` do Core (Capture não referencia Storage). Ele respeita os intervalos originais ou uma taxa fixa (`--replay-rate`), pode repetir em laço (`--replay-loop`) e carimba os frames com o horário atual. Um arquivo sem pacotes encerra a reprodução com erro, em vez de entrar em laço infinito. O tempo vem de `TimeProvider`, e os testes usam `FakeTimeProvider`.
9. **Ambiente e erros.** A detecção do driver separa a coleta de fatos (`CaptureEnvironmentProbe`: `Pcap.Version`, chave `AdminOnly` do Npcap, `Environment.IsPrivilegedProcess`) da decisão (`CaptureEnvironmentEvaluator`, função pura). Os erros do libpcap são traduzidos por `CaptureErrorTranslator` em mensagens com ação sugerida. A aplicação nunca pede elevação: só explica quando ela é necessária.

## Alternativas consideradas

- **Bloquear a thread do driver quando o canal enche:** transfere a perda para o buffer do kernel, onde ela é menos visível. Rejeitada.
- **Manter os pacotes em memória:** simples, mas a memória cresce sem limite. Rejeitada.
- **Atualizar a interface por evento de pacote:** inviável acima de algumas centenas de pacotes por segundo, e inutilizável com leitor de tela. Rejeitada.
- **Reprodução fora da aplicação (tcpreplay em uma interface virtual):** exige privilégios e ferramentas externas. Rejeitada para a v1.

## Consequências

- Os descartes são sempre contados e informados por causa: driver, interface ou fila da aplicação.
- A memória por pacote fica limitada ao índice, cerca de 64 bytes por registro.
- O teste de carga (200 mil frames pela ingestão real com spill) roda em CI.
- O critério de 10 minutos a 5 000 pacotes/s com NVDA continua sendo um teste manual (roteiro da Etapa 2).
