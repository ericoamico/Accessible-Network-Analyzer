# NetworkAnalyzer.Capture

Integração com Npcap via SharpPcap: detecção do driver, enumeração de interfaces, sessões de captura e validação de filtros BPF. Implementa os contratos de `NetworkAnalyzer.Core.Capture`.

**Estado:** implementado na Etapa 2 ([ADR-0006](../../docs/adr/0006-pipeline-de-captura.md)).

- `Sessions/`: `CaptureSession` (estados, contadores e canal limitado sem bloqueio), `ICaptureBackend` e `CaptureSessionFactory`.
- `LibPcap/`: `SharpPcapBackend` (captura ao vivo), `SharpPcapDeviceProvider` (enumeração sem privilégios), `BpfFilterValidator` (compilação de filtros pelo libpcap) e `CaptureErrorTranslator` (mensagens com ação sugerida).
- `Environment/`: `CaptureEnvironmentProbe` (fatos: versão da biblioteca, `AdminOnly` do Npcap, elevação) e `CaptureEnvironmentEvaluator` (decisão pura e testável).
- `Replay/`: `ReplayBackend`, que reproduz PCAP/PCAPNG como captura ao vivo, com os intervalos originais ou a uma taxa fixa.

O SharpPcap entra com `PrivateAssets="compile"`: seus tipos (e os do PacketDotNet) não ficam visíveis às camadas superiores. Todos os tipos do projeto são internos; a única API pública é `AddCapture()`.
