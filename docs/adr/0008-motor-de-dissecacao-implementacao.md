# ADR-0008: Implementação do motor de dissecação

- **Estado:** Aceita (2026-12-16, Etapa 3). Detalha a [ADR-0001](0001-motor-de-dissecacao.md) e corrige um ponto dela: o `DissectionContext` é uma classe reutilizável, não um `ref struct`.

## Contexto

A Etapa 3 precisava de um motor que atendesse quatro consumidores com custos muito diferentes:

- a lista de pacotes, que pede origem, destino e protocolo de milhares de linhas;
- a coluna Info;
- os filtros da Etapa 4, que pedem campos;
- a árvore de detalhes, que precisa de todos os campos com offsets em bytes.

Duplicar a lógica de cada protocolo para cada consumidor faria as versões divergirem. Pacotes truncados e malformados são comuns e não podem derrubar a aplicação.

## Decisão

1. **Um único caminho de código, quatro modos.**
   - Cada `ProtocolDissector` escreve uma vez em um `DissectionContext`, que decide o que guardar conforme o modo:
     - **Summary:** só endereços, portas e protocolo, sem *strings*.
     - **Info:** o mesmo, mais o texto da coluna Info.
     - **Fields:** valores para filtros.
     - **Tree:** a árvore completa com offsets.
   - Os métodos de árvore (`BeginProtocol`, `AddUInt`, `AddExpert`…) não fazem nada fora do modo Tree.
2. **Contexto como classe reutilizável por thread.**
   - Um `ref struct` não pode ser guardado nem passado a métodos virtuais genéricos sem restrições, e obrigaria os dissectors a receber dezenas de parâmetros.
   - O contexto é uma classe `[ThreadStatic]`, reiniciada a cada pacote. Ela é trocada quando o registro de protocolos muda.
   - Os bytes são acessados por `ReadOnlySpan<byte>` a partir de `ReadOnlyMemory<byte>`, sem cópia.
3. **Despacho por tabelas.**
   - As tabelas são: *link type*, EtherType, protocolo IP, porta TCP, porta UDP e heurísticas (HTTP e TLS em portas não padrão).
   - Na escolha por porta, a menor porta é tentada primeiro e o dissector pode recusar o *payload* (`Accepts`). Sem candidato, o restante vira `data`.
   - Todo comprimento despachado é limitado aos bytes capturados (`ClampToCaptured`).
   - A profundidade máxima é 24, contra laços de encapsulamento.
4. **Truncamento com causa.**
   - Quando faltam bytes porque o pacote foi capturado parcialmente (*snaplen*), o campo sai com aviso e a mensagem explica o limite de captura.
   - No quadro (Frame), o mesmo fato vira apenas uma nota, para a linha não ser marcada "com avisos" em toda captura com *snaplen*.
   - Faltar bytes em um pacote completo é erro, e o pacote é marcado como malformado.
5. **Rede de segurança.**
   - Uma exceção em qualquer dissector é capturada no `PacketDissector`, e o protocolo que falhou é registrado por um filtro de exceção.
   - O motor registra um aviso no log, sem *payload*, e adiciona à árvore "Pacote malformado: o dissector X não conseguiu interpretar os dados".
   - A aplicação nunca cai por causa de um pacote.
6. **Fidelidade aos dados.**
   - Nenhum campo é inventado. *Checksums* são exibidos, mas não verificados.
   - Números de sequência TCP são absolutos e não há remontagem de fluxos; os dois ficam para a Etapa 6.
   - As abreviações de campo seguem as do Wireshark (`ip.src`, `tcp.flags.syn`), para que os filtros da Etapa 4 sejam familiares.

## Consequências

- **Protocolos:**
  - Enlace: Ethernet II, VLAN 802.1Q, Null/Loopback, Raw IP, Linux SLL e SLL2.
  - Rede e transporte: ARP, IPv4 (opções e fragmentos), IPv6 (cabeçalhos de extensão), ICMP, ICMPv6/NDP, UDP e TCP (opções).
  - Aplicação: DNS (UDP e TCP, compressão com proteção contra laços), DHCP, HTTP/1.x e TLS (*record layer* e *handshake*: versões, SNI, ALPN, *cipher suites*).
- **Testes** (`NetworkAnalyzer.Decoding.Tests`):
  - Oráculo PacketDotNet para valores de L2–L4.
  - Casos truncados e malformados.
  - Bytes aleatórios sem nenhuma exceção registrada.
  - Uso concorrente.
- Um novo protocolo é um `ProtocolDissector` registrado em `DissectorRegistry.CreateDefault()`, sem mudanças no motor.
