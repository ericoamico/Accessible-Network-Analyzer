# ADR-0002: Leitura e gravação PCAP/PCAPNG gerenciadas

- **Estado:** Aceita (2026-12-16, decisão D2)

## Contexto

Capturas grandes exigem acesso aleatório aos pacotes por offset, porque só um índice compacto fica em memória. O libpcap lê arquivos apenas sequencialmente, tem suporte parcial a PCAPNG e exige o Npcap instalado mesmo para quem só quer analisar arquivos.

## Decisão

Leitor e gravador próprios em `NetworkAnalyzer.Storage`, seguindo `draft-ietf-opsawg-pcap` e `draft-ietf-opsawg-pcapng`. O arquivo de *spill* das capturas ao vivo usa PCAPNG.

## Consequências

- Arquivos abrem sem Npcap, e os testes de formato rodam em Linux e no CI.
- O próprio arquivo aberto serve de armazenamento: nada é copiado, apenas indexado.
- Um gravador PCAPNG mínimo precisa ser antecipado para a Etapa 2 (*spill* da captura).
