# ADR-0001: Motor de dissecação gerenciado próprio

- **Estado:** Aceita (2026-12-16, decisão D1 do planejamento)

## Contexto

A interface precisa associar cada campo decodificado aos seus bytes (visualização hexadecimal acessível), anunciar nome e valor de cada campo e filtrar milhões de pacotes sem travar. O PacketDotNet não cobre DNS, HTTP nem TLS, não expõe offsets por campo e aloca um grafo de objetos por pacote. O TShark tem cobertura excelente, mas é lento como motor de tempo real via processo externo, seu formato de saída varia entre versões e redistribuí-lo exige cumprir a GPL.

## Decisão

- O motor principal é **próprio, gerenciado e baseado em `ReadOnlySpan<byte>`**, no projeto `NetworkAnalyzer.Decoding`.
- O **PacketDotNet** é usado **somente nos testes**, como oráculo independente para valores de L2–L4.
- O **TShark** fica fora da v1. Ele pode entrar depois como implementação opcional de `IPacketDissector`, usando um Wireshark já instalado pelo usuário e sem redistribuição.

## Consequências

- O Core define apenas o contrato do motor (`IPacketDissector`, `IFieldRegistry`, `ProtocolTree`, `FieldDefinition`, `FieldValue`, `PacketSummary`).
- O contrato de *plug-in* por protocolo (`IProtocolDissector`) e o `DissectionContext` ficam em `NetworkAnalyzer.Decoding`, porque são detalhes do motor gerenciado. Isso refina o esboço do planejamento, que os listava no Core. O contexto acabou sendo uma classe reutilizável, não um `ref struct` (ver [ADR-0008](0008-motor-de-dissecacao-implementacao.md)).
- O `PacketSummary` é um `struct` sem textos, e a coluna Info é gerada sob demanda (`DescribeInfo`), para o caminho quente não alocar *strings*.
- A cobertura de protocolos cresce por implementação própria, e cada protocolo exige testes com valores conhecidos.
