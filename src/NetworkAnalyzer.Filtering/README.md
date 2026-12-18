# NetworkAnalyzer.Filtering

Compilador de filtros de exibição, compatível com um subconjunto da sintaxe do Wireshark. Implementa `IDisplayFilterCompiler`. Depende apenas do Core: os campos vêm de um `IFieldRegistry` e os valores de um `IPacketDissector`.

## Estrutura

- `Syntax/Lexer.cs`: tokens com posição. Nomes de campos, números, endereços IPv4, IPv6 e MAC, prefixos CIDR e sequências de bytes formam uma única palavra.
- `Syntax/Parser.cs`: descida recursiva com precedência `||` < `^^` < `&&` < `!` < relações. Reporta o primeiro erro com a posição exata.
- `Binding/Binder.cs`: resolve nomes no registro, converte literais (`Binding/LiteralParser.cs`), valida operadores e gera predicados.
- `DisplayFilterCompiler.cs`: junta as etapas e devolve `FilterDiagnostic` com posição e sugestões.
- `Evaluation/PacketFilter.cs`: aplica um filtro a frames, extraindo só os campos que ele consulta (`FieldValueCollector`).

## Sintaxe suportada

| Recurso | Exemplos |
|---|---|
| Presença de protocolo ou campo | `dns`, `tcp.options` |
| Comparações | `==` `!=` `~=` `>` `<` `>=` `<=` e `eq` `ne` `any_ne` `gt` `lt` `ge` `le` |
| Lógica | `&&` `\|\|` `^^` `!` e `and` `or` `xor` `not`, com parênteses |
| Texto e bytes | `http.host contains "exemplo"`, `udp contains 81:60:03`, `frame contains "GET"` |
| Conjuntos e intervalos | `tcp.port in {80 443 8000..8010}`, `ip.addr in {10.0.0.0/8 192.168.0.0/16}` |
| Inteiros | decimal, `0x1f`, `0b101` e octal com zero à esquerda (como no Wireshark) |
| Nomes de valores | `ip.proto == tcp` (sem diferenciar maiúsculas) |
| Endereços | `ip.src == 10.0.0.1`, `ip.addr == 10.0.0.0/8`, `ipv6.addr == fe80::/10`, `eth.src == 00:11:22:33:44:55` |
| Booleanos | `tcp.flags.syn == 1`, `dns.flags.response == true` |
| Data e hora | `frame.time >= "2026-12-16 10:00:00"` (hora local; com `Z`, UTC) |
| Campo com campo | `ip.src == ip.dst`, `udp.srcport > udp.dstport` |

Semântica de campos repetidos, como no Wireshark 4.x:
- Uma relação vale se alguma ocorrência a satisfaz (`ip.addr == x` vale para a origem ou o destino).
- `a != b` equivale a `!(a == b)`; para "alguma ocorrência diferente", use `~=`.
- Um protocolo é comparado pelos seus bytes, do cabeçalho ao fim da carga.

Ainda não suportados, com mensagem explicativa: `matches`/`~`, fatias (`eth.src[0:3]`), funções (`len()`), operadores bit a bit e aritméticos, `===` e `!==`.
