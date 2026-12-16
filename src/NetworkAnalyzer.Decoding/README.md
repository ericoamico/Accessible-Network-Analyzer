# NetworkAnalyzer.Decoding

Motor de dissecação gerenciado, baseado em `ReadOnlySpan<byte>`. Implementa `IPacketDissector` e `IFieldRegistry` de `NetworkAnalyzer.Core.Decoding`. As decisões estão na [ADR-0001](../../docs/adr/0001-motor-de-dissecacao.md) e na [ADR-0008](../../docs/adr/0008-motor-de-dissecacao-implementacao.md).

## Estrutura

- `Engine/ProtocolDissector.cs`: classe base de cada protocolo. Declara nome, campos, entradas nas tabelas de despacho, a heurística `Accepts` e o método `Dissect`.
- `Engine/DissectionContext.cs`: estado de um pacote (bytes, modo, resumo, Info e árvore), com despacho para o próximo protocolo e tratamento de truncamento. É reutilizado por thread.
- `Engine/DispatchTables.cs`: tabelas por *link type*, EtherType, protocolo IP, portas TCP e UDP, mais as heurísticas.
- `Engine/DissectorRegistry.cs`: registro de protocolos e campos. `CreateDefault()` lista os protocolos da aplicação.
- `Engine/PacketDissector.cs`: ponto de entrada (`Summarize`, `DescribeInfo`, `Describe`, `ExtractFields`, `Dissect`). Contém a rede de segurança para exceções.
- `Protocols/`: Frame, Ethernet, VLAN, Null, Raw IP, Linux SLL/SLL2, ARP, IPv4, IPv6, ICMP, ICMPv6, UDP, TCP, DNS, DHCP, HTTP e TLS.

## Adicionar um protocolo

1. Criar uma subclasse de `ProtocolDissector` com seus `FieldDefinition` (use as abreviações do Wireshark quando existirem).
2. Registrar as entradas de despacho em `Register` (por exemplo, `tables.Add(DispatchTables.UdpPort, 53, this)`).
3. Incluí-la em `DissectorRegistry.CreateDefault()`.
4. Escrever testes com valores conhecidos e casos truncados em `tests/NetworkAnalyzer.Decoding.Tests`.

Use `context.Require` antes de ler: ele anota o truncamento com a causa certa (limite de captura ou pacote malformado). Nunca invente valores para bytes ausentes.
