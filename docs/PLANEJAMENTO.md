# Accessible Network Analyzer — Planejamento Arquitetural

> Status: **aprovado em 2026-12-16** (decisões D1–D7). Etapas 1 (fundação) e 2 (captura) implementadas.
> Refinamentos feitos durante a implementação estão registrados nas [ADRs](adr/README.md).
> Data: 2026-12-16
> Escopo: este documento cobre os oito itens pedidos na seção 11 dos requisitos: análise, riscos, arquitetura, dependências, motor de captura e decodificação, diretórios, contratos e roadmap.

---

## Sumário

1. [Análise dos requisitos](#1-análise-dos-requisitos)
2. [Riscos técnicos](#2-riscos-técnicos)
3. [Arquitetura proposta](#3-arquitetura-proposta)
4. [Dependências e justificativas](#4-dependências-e-justificativas)
5. [Motor de captura e decodificação](#5-motor-de-captura-e-decodificação)
6. [Estrutura de diretórios](#6-estrutura-de-diretórios)
7. [Contratos e modelos de domínio](#7-contratos-e-modelos-de-domínio)
8. [Roadmap de implementação](#8-roadmap-de-implementação)
9. [Decisões que precisam da sua validação](#9-decisões-que-precisam-da-sua-validação)

---

## 1. Análise dos requisitos

### 1.1 O que o produto precisa ser

Um analisador de tráfego desktop para Windows que, como o Wireshark, captura, armazena, decodifica, filtra e analisa pacotes. O requisito que manda em todos os outros é: **uma pessoa cega, usando NVDA ou Narrador, precisa conseguir fazer uma análise completa sozinha.**

Isso tem consequências concretas na arquitetura, e não só na camada visual:

| Requisito de acessibilidade | Consequência arquitetural |
|---|---|
| Nada de anúncios excessivos e nada de roubo de foco durante a captura | O pipeline de ingestão precisa ser **totalmente desacoplado da UI**. A UI só recebe *snapshots* agregados em ritmo controlado (por exemplo, a cada 250–500 ms) e nunca um evento por pacote. |
| Informação dinâmica consultável sob demanda | Os agregadores de estatísticas precisam expor *snapshots* baratos de consultar a qualquer momento, por exemplo quando o usuário pressiona um atalho que lê o status da captura. |
| Seleção e posição de leitura preservadas | A coleção da lista de pacotes **não pode usar `Reset`** a cada lote, porque isso derruba o foco do leitor de tela. Ela precisa de notificações incrementais e índices estáveis. |
| Nomes e valores de campo anunciados corretamente | Cada campo decodificado precisa carregar **nome legível + valor formatado + valor bruto**, definidos pelo dissector, e não montados pela View. |
| Associar bytes a campos no hex | O dissector precisa registrar **offset e tamanho de cada campo**. Isso pesa na escolha do motor (seção 5). |
| Mensagens de erro de filtro compreensíveis, com posição | O compilador de filtros precisa ser próprio, com lexer e parser que guardam a posição de cada token. |

### 1.2 Requisitos funcionais agrupados

- **Captura**: listar interfaces, iniciar, pausar, retomar, parar, aplicar filtro BPF, configurar buffer e snaplen, estatísticas em tempo real, contar descartes (kernel, interface e aplicação), loopback via Npcap.
- **Inspeção**: lista virtualizada, árvore de protocolos, hex/ASCII com associação a campos, cópia.
- **Filtros**: captura (BPF, executado pelo libpcap/Npcap) e exibição (sintaxe compatível com um subconjunto do Wireshark), como funcionalidades separadas.
- **Arquivos**: PCAP e PCAPNG (ler e gravar), salvar com filtro aplicado, exportar seleção, CSV e JSON.
- **Análise**: conversações TCP/UDP, endpoints Ethernet/IPv4/IPv6, hierarquia de protocolos, taxas, follow TCP stream.
- **Não funcionais**: milhares de pacotes por segundo, milhões de pacotes armazenados, memória controlada, cancelamento, UI nunca bloqueada.

### 1.3 Fora do escopo da v1 (deliberadamente)

- Injeção ou modificação de tráfego (exigência da seção 8).
- Descriptografia de TLS. Pode ser estudada depois, via `SSLKEYLOGFILE`, mas nunca simulada.
- Captura remota (rpcap) e captura 802.11 em modo monitor.
- Plugins de terceiros carregados em tempo de execução. A extensibilidade da v1 é por código (novos dissectors registrados por DI), e a arquitetura não impede plugins no futuro.

---

## 2. Riscos técnicos

Classificação: **A** = alto, **M** = médio, **B** = baixo.

| # | Risco | Prob. | Impacto | Mitigação |
|---|---|---|---|---|
| R1 | **Atualizações da lista em alta taxa quebrarem o foco ou a leitura do NVDA.** O `DataGrid` do WPF com `INotifyCollectionChanged` não aceita `Add` com vários itens (`CollectionView` lança exceção), e `Reset` perde a posição. | A | A | *Spike* na Etapa 2: coleção virtual própria que emite `Add` individuais só para o lote do *tick*, com coalescência e limite por *tick*. Testar com NVDA a 5 000 pacotes/s. Plano B: modo "lista congelada" durante a captura, com contador anunciado e atualização sob demanda (F5), que é o comportamento mais previsível para leitor de tela. |
| R2 | **O ambiente de desenvolvimento deste agente é Linux.** WPF compila com `EnableWindowsTargeting`, mas não executa; Npcap, UI Automation e NVDA não podem ser testados aqui. | Certa | A | Bibliotecas (Core, Decoding, Filtering, Analysis, Storage) são `net10.0` puro e testadas aqui. App e testes de UIA são `net10.0-windows`, compilados aqui e **executados por você** ou pelo CI `windows-latest`. Cada etapa terá um roteiro de teste manual com NVDA. |
| R3 | **Licença do Npcap**: a edição gratuita **não pode ser redistribuída** no instalador. Só o Npcap OEM, pago, permite isso. | Certa | M | O instalador não embute o Npcap. O app detecta a ausência, explica de forma acessível e oferece o link oficial. A leitura de arquivos funciona sem Npcap, porque o leitor PCAP/PCAPNG é gerenciado (seção 5.4). |
| R4 | **Npcap instalado em modo "somente administradores"**: a captura falha sem elevação. | M | M | Detectar a configuração (`AdminOnly` no registro do serviço `npcap`) e o erro de abertura. Mensagem específica que explica a opção de reiniciar elevado. Nunca elevar automaticamente. |
| R5 | **Mapeamento byte↔campo** depende de o dissector conhecer os offsets. O PacketDotNet expõe só o segmento de cada cabeçalho, não o offset de cada campo. | Certa | M | Motivo central da decisão da seção 5: dissectors próprios com *spans* e offsets explícitos. |
| R6 | **Memória com milhões de pacotes.** Guardar bytes e árvores decodificadas para todos estoura a RAM. | A | A | Bytes ficam em **arquivo de *spill* PCAPNG temporário**. Em memória fica só um índice compacto (cerca de 48 bytes por pacote). Árvores de detalhe são criadas sob demanda para o pacote selecionado. O texto da coluna Info é gerado para as linhas visíveis, com cache LRU. |
| R7 | **Filtro de exibição sobre milhões de pacotes** é lento se decodificar a árvore completa. | M | M | O compilador calcula o **conjunto de campos exigidos** e o dissector roda em "modo filtro", extraindo só esses campos. Execução em *background*, com progresso anunciado sob demanda e cancelamento. |
| R8 | **Compatibilidade de sintaxe com o Wireshark** é grande (funções, *slices*, `matches` com PCRE2, *display macros*). | Certa | B | Subconjunto documentado e crescente. Um operador não suportado gera erro explícito com posição ("operador `matches` ainda não suportado"), em vez de comportamento silenciosamente diferente. |
| R9 | **Fila de captura cheia** sob tráfego extremo. | M | M | `Channel` limitado com `DropWrite` (a *thread* de captura nunca bloqueia). Descartes da aplicação contados **separadamente** dos descartes do kernel e mostrados ao usuário. |
| R10 | **Eventos de notificação UIA** (`RaiseNotificationEvent`) e *live regions* variam entre NVDA e Narrador. | M | M | Um `IAnnouncementService` único, com níveis de verbosidade, *throttling* e *fallback* para `LiveSetting`. Validado no *spike* da Etapa 2. |
| R11 | **Hex view personalizado** é tipicamente inacessível. | M | A | Não criar controle desenhado à mão: usar `TextBox` somente leitura com formato fixo (`TextPattern` nativo), mais um anúncio do byte e campo atuais sob demanda (seção 3.6). |
| R12 | **Reconstrução TCP** com retransmissões, sobreposições, lacunas e captura iniciada no meio do fluxo. | M | M | O *reassembler* marca lacunas explicitamente ("[1460 bytes ausentes]") e nunca preenche dados. Testes com casos patológicos gerados. |

---

## 3. Arquitetura proposta

### 3.1 Visão em camadas e dependências

```
                        ┌──────────────────────────┐
                        │   NetworkAnalyzer.App    │  WPF, MVVM, acessibilidade
                        │  (composition root / DI) │
                        └────────────┬─────────────┘
            referencia só para registrar DI │  ViewModels usam SOMENTE interfaces do Core
   ┌────────────┬─────────────┬───────────┼────────────┬─────────────┬────────────────┐
   ▼            ▼             ▼           ▼            ▼             ▼                ▼
Capture     Decoding      Filtering   Analysis     Storage     Infrastructure        │
(SharpPcap)  (dissectors)  (compilador) (agregadores)(pcap/pcapng, (pipeline, logging, │
   │            │             │           │         SQLite)     temp files, SO)     │
   └────────────┴─────────────┴───────────┴────────────┴─────────────┴────────────────┘
                                          ▼
                              ┌──────────────────────┐
                              │  NetworkAnalyzer.Core │  entidades, contratos, eventos
                              │   (zero dependências)  │
                              └──────────────────────┘
```

Regras:

1. **Core não depende de nada** (nem de pacotes NuGet além do BCL).
2. Cada projeto de implementação depende **somente do Core**. Não há referências laterais: Filtering não conhece Decoding, e Analysis não conhece Capture. A integração acontece por contratos do Core.
3. **App** referencia todos apenas para a composição de DI (`services.AddCapture()`, `services.AddDecoding()` e assim por diante). ViewModels e Views só consomem interfaces do Core.
4. SharpPcap é referenciado em Capture com `PrivateAssets="compile"`: o assembly vai para o diretório de saída em tempo de execução, mas **seus tipos não ficam visíveis em tempo de compilação para o App**. Um teste de arquitetura (reflexão sobre `GetReferencedAssemblies()`) quebra o build se App, Core, Filtering ou Analysis referenciarem `SharpPcap` ou `PacketDotNet`.
5. Sem dependências circulares, garantidas pelo próprio grafo de `ProjectReference` e pelo teste de arquitetura.

**Observação sobre Clean Architecture pragmática:** não haverá um projeto `Application` separado. Os orquestradores de casos de uso (pipeline de ingestão, *workspace* de captura) ficam em **Infrastructure**, que pela definição dos requisitos é o lugar da "integração entre componentes", e dependem somente de abstrações do Core. Se essa camada crescer, extraí-la para `NetworkAnalyzer.Application` é uma refatoração mecânica.

### 3.2 Fluxo de dados durante a captura

```
 Npcap/driver
     │  (thread de captura do SharpPcap — NUNCA bloqueia)
     ▼
 SharpPcapCaptureSession ──copia bytes p/ buffer do ArrayPool──► Channel<RawFrame> (limitado, DropWrite)
                                                                       │
                                     ┌─────────────────────────────────┘
                                     ▼  IngestionWorker (1 tarefa em background)
                       ┌─────────────┼───────────────┬────────────────────┐
                       ▼             ▼               ▼                    ▼
              IPacketStore    IPacketDissector  ICaptureAggregators   (filtro ativo?)
              (spill PCAPNG   .Summarize()      conversas, endpoints, IDisplayFilter
               + índice)      → PacketSummary   hierarquia, taxas     → FilteredView
                       │             │               │
                       └─────────────┴───────┬───────┘
                                             ▼
                        CaptureWorkspace publica snapshot imutável
                        (contagens, novos índices) a cada 250–500 ms
                                             │  Dispatcher (prioridade Background)
                                             ▼
                        ViewModels: aplicam lote, preservam seleção e foco
```

Pontos-chave:

- **Uma cópia dos bytes**: o buffer vem de `ArrayPool<byte>`, é gravado no *spill* e devolvido ao *pool*. O índice em memória guarda só o offset no arquivo.
- **Sem `Dispatcher.Invoke` por pacote.** A UI puxa por `DispatcherTimer` ou recebe um *snapshot* coalescido.
- **Contrapressão**: se o `IngestionWorker` não acompanhar, a fila enche e os descartes da aplicação são contados. A *thread* do driver nunca espera.

### 3.3 Armazenamento de pacotes (o que fica em memória)

| Dado | Onde | Custo aproximado |
|---|---|---|
| Bytes brutos | Arquivo de *spill* PCAPNG temporário (`%TEMP%\AccessibleNetworkAnalyzer\*.pcapng`), lido com `RandomAccess` / memória mapeada | Disco |
| `PacketRecord` (número, offset no arquivo, timestamp em ns, tamanhos, id da interface, *link type*, protocolo de topo, *hash* de conversa, *flags*) | `PacketIndex`: *array* segmentado de *structs* (blocos de 64 Ki), sem objetos por pacote | ~48 B por pacote, ou seja, ~48 MB para 1 milhão |
| Endereços de origem e destino | Tabela de *interning* (IPv4, IPv6 e MAC viram ids `int`) | Proporcional ao número de endpoints, não de pacotes |
| Coluna Info e textos de exibição | Gerados sob demanda para linhas visíveis, com cache LRU (~10 mil linhas) | Limitado |
| Árvore de detalhe | Só a do pacote selecionado | Desprezível |

Quando o usuário abre um arquivo PCAP/PCAPNG, **o próprio arquivo serve de *spill***: indexamos os offsets e não copiamos nada.

### 3.4 MVVM e organização da UI

- `MainWindowViewModel` compõe: `CaptureToolbarViewModel`, `PacketListViewModel`, `PacketDetailsViewModel`, `HexViewModel`, `DisplayFilterViewModel`, `StatusViewModel`, além de janelas de análise (`ConversationsViewModel`, `EndpointsViewModel`, `ProtocolHierarchyViewModel`, `TcpStreamViewModel`).
- Comandos vêm de um **registro central de comandos** (`ICommandCatalog`): id estável, nome acessível, atalho padrão e *handler*. Menus, barra de ferramentas, `KeyBinding` e a documentação de atalhos são gerados a partir desse catálogo, o que torna os atalhos configuráveis no futuro sem mexer nas Views.
- Diálogos (abrir e salvar arquivos, erro, confirmação) passam por `IDialogService` para manter os ViewModels testáveis.

### 3.5 Estratégia de acessibilidade (requisito arquitetural)

**Princípio:** usar controles nativos do WPF, que já têm `AutomationPeer` completo, e só escrever *peers* próprios quando realmente necessário.

| Painel | Controle | Padrões UIA obtidos | Cuidados |
|---|---|---|---|
| Lista de pacotes | `DataGrid` somente leitura, `SelectionMode=Single`, `SelectionUnit=FullRow`, virtualização (`VirtualizingPanel.IsVirtualizing=True`, `VirtualizationMode=Recycling`) | `Grid`, `Table` (cabeçalhos de coluna), `Selection`, `ItemContainer`, `VirtualizedItem`, `Scroll` | Setas para cima e para baixo trocam de linha, esquerda e direita trocam a célula atual, e o NVDA lê "coluna X, valor". `AutomationProperties.Name` da linha recebe um resumo completo ("Pacote 152, 10:41:02,123, de 192.168.1.10 para 8.8.8.8, DNS, 74 bytes, Consulta padrão A exemplo.com"). Ordenação por cabeçalho via teclado com estado anunciado (`ItemStatus`). |
| Detalhes | `TreeView` com `HierarchicalDataTemplate` | `ExpandCollapse`, `SelectionItem`, hierarquia nativa | `Name` = "Campo: valor". Estado de expansão preservado entre pacotes, com chave pelo caminho do campo (`ip.ttl`), como faz o Wireshark. A seleção de pacote **não move o foco** para a árvore. |
| Hexadecimal | `TextBox` somente leitura, fonte monoespaçada, formato fixo `OOOOOOOO  hh hh … hh  ascii…` | `Text`, `Value`, seleção nativa com Shift+setas | O cursor mapeia deterministicamente para o byte. Selecionar um campo na árvore seleciona o intervalo no hex sem tirar o foco da árvore (`IsInactiveSelectionHighlightEnabled`). Atalho para anunciar "Offset 0x0022, byte 0x45, decimal 69, ASCII E, campo IPv4 Versão". |
| Filtro | `TextBox` com `AutomationProperties.LabeledBy` e `HelpText` | `Value` | Validação ao vivo com estado (`ItemStatus` = "Filtro válido" ou "Erro na coluna 12: …"). Erro anunciado **só ao aplicar** (Enter), não a cada tecla. |
| Status | `StatusBar` com itens focáveis por F6 | `Text` | Valores atualizados sem anunciar. Leitura sob demanda por atalho. |

**Serviço de anúncios** (`IAnnouncementService`):

- Encapsula `AutomationPeer.RaiseNotificationEvent` (com `AutomationNotificationProcessing.ImportantMostRecent` / `MostRecent`) e *fallback* de *live region*.
- Níveis de verbosidade configuráveis: Silencioso, Essencial (padrão) e Detalhado.
- *Throttling*: no máximo um anúncio informativo a cada N segundos, e mensagens do mesmo tipo são coalescidas.
- **Nunca** anuncia pacotes individuais. Durante a captura anuncia só transições de estado (iniciada, pausada, parada, erro) e, opcionalmente, marcos ("10 mil pacotes"), conforme a verbosidade.

**Foco:**

- `Focus()` só é chamado programaticamente em resposta a um comando explícito do usuário (F6, Ctrl+1…4, abrir diálogo e fechar diálogo devolvendo o foco à origem).
- O ViewModel da lista guarda o "pacote selecionado" por **número de frame**, não por índice visual. Ao aplicar ou limpar um filtro, a seleção é restaurada para o mesmo frame, ou para o mais próximo se ele saiu do filtro, e isso é anunciado.

**Atalhos:** documentados em [`ATALHOS.md`](ATALHOS.md). Regras de escolha:

- Não usar `Insert` nem `CapsLock` como modificadores, porque são as teclas NVDA e Narrador.
- **Evitar `Ctrl+Alt+…`**: no teclado ABNT2, `AltGr` equivale a `Ctrl+Alt`, e esses atalhos colidiriam com a digitação de `/`, `?`, `°` e outros caracteres.
- Preferir convenções do Windows (F6 entre painéis, Ctrl+O, Ctrl+S, Ctrl+F, F3) e do Wireshark quando não houver conflito.

### 3.6 Concorrência e cancelamento

- Toda operação longa (abrir arquivo, aplicar filtro, salvar, calcular estatísticas, montar stream) é `async`, recebe `CancellationToken` e reporta `IProgress<OperationProgress>`.
- Há um `IBackgroundOperationService` na App que mostra operações ativas num painel acessível (nome, percentual e botão Cancelar) e anuncia só início, fim e erro.
- Exceções em *workers* são capturadas, registradas em log e convertidas em estado de erro do *workspace*. Elas nunca derrubam o processo. Há um *handler* global em `DispatcherUnhandledException` e `TaskScheduler.UnobservedTaskException`.

---

## 4. Dependências e justificativas

Versões verificadas no nuget.org em 2026-12-16. O *target* é **.NET 10 (LTS, suporte até nov/2028)**, então os pacotes `Microsoft.*` seguem a linha **10.0.x** para alinhar com o *runtime*. Versões centralizadas em `Directory.Packages.props` (Central Package Management).

| Pacote | Versão | Licença | Projeto | Justificativa |
|---|---|---|---|---|
| **SharpPcap** | 6.3.1 | MIT | Capture | Wrapper .NET maduro do libpcap/Npcap: enumeração de dispositivos, captura assíncrona, BPF, estatísticas (`PcapStatistics`), `PcapDevice.CheckFilter` e acesso ao *buffer* do kernel. Traz o PacketDotNet como dependência transitiva. |
| **PacketDotNet** | 1.4.8 | MPL-2.0 | **somente testes** (proposta, seção 5) | Oráculo independente para validar os dissectors próprios de L2–L4 nos testes. Também chega transitivamente via SharpPcap, mas não será usado no código de produção. |
| **Microsoft.Extensions.DependencyInjection** | 10.0.x | MIT | App (+ `.Abstractions` nos demais) | Exigido. Cada projeto expõe `AddXxx(this IServiceCollection)` usando só a versão `Abstractions`. |
| **Microsoft.Extensions.Logging** | 10.0.x | MIT | App (+ `.Abstractions` nos demais) | Exigido. Bibliotecas usam só `ILogger<T>` (`Abstractions`). |
| **Microsoft.Extensions.Options** | 10.0.x | MIT | App, Infrastructure | Configuração tipada (tamanho de fila, intervalo de atualização, limites de cache). Já vem com o DI, sem custo real. |
| **Serilog.Extensions.Logging** + **Serilog.Sinks.File** | 10.x / 8.0.0 | Apache-2.0 | Infrastructure | O MEL não tem *provider* de arquivo. Serilog é o padrão de fato, com arquivo rotativo e escrita assíncrona. Alternativa: escrever um *provider* próprio (~200 linhas), com menos dependências e mais código para manter. **Recomendo Serilog.** Logs nunca incluem *payload* de pacotes (privacidade). |
| **Microsoft.Data.Sqlite** | 10.0.x | MIT | Storage | Exigido para configurações e metadados. ADO.NET direto, **sem EF Core**: o modelo é pequeno (configurações, arquivos recentes, atalhos, layouts de coluna, perfis de filtro), e o EF Core traria dezenas de assemblies sem ganho. Migrações por `PRAGMA user_version`. |
| **CommunityToolkit.Mvvm** | 8.4.2 | MIT | App | *Source generators* para `ObservableProperty` e `RelayCommand`, e `AsyncRelayCommand` com cancelamento e estado `IsRunning`. Reduz muito código repetitivo e erros de `PropertyChanged`. Mantido pela .NET Foundation. **A validar** (alternativa: ~250 linhas próprias). |
| **xunit.v3** | 4.0.4 | Apache-2.0 | testes | Exigido. Executado pela Microsoft.Testing.Platform (ver ADR-0003); `Microsoft.NET.Test.Sdk` e `xunit.runner.visualstudio` deixaram de ser necessários. |
| **FlaUI.UIA3** | 5.0.0 | MIT | Accessibility.Tests | Dirige a aplicação real via UI Automation (o mesmo canal do NVDA e do Narrador) para testar nomes, papéis, estados, ordem de foco e navegação por teclado. Só nos testes. |

**Descartados de propósito:** EF Core (excesso para o modelo de configurações), Microsoft.Extensions.Hosting (o ciclo de vida do WPF basta, e não há *hosted services*), bibliotecas de CSV (RFC 4180 é trivial de escrever corretamente), Newtonsoft.Json (`System.Text.Json` é nativo), bibliotecas de controles de terceiros (risco de acessibilidade ruim).

---

## 5. Motor de captura e decodificação

### 5.1 Captura: Npcap + SharpPcap (decidido pelos requisitos)

- `ICaptureDeviceProvider` enumera via `CaptureDeviceList` / `LibPcapLiveDeviceList`. Informações expostas: nome amigável, descrição, GUID, endereços IP e MAC, *flags* (loopback, *up*, *running*, *wireless*) e *link type*.
- **Loopback**: o Npcap oferece o adaptador `\Device\NPF_Loopback` (*link type* `DLT_NULL`), que o dissector de *link layer* trata.
- **Detecção do Npcap**: verificar o serviço `npcap` e a chave `HKLM\SOFTWARE\Npcap` (versão, `AdminOnly`, `WinPcapCompatible`) e capturar `DllNotFoundException` / `PcapException` na inicialização do SharpPcap. O resultado é um `CaptureEnvironmentStatus` com mensagem acessível e ação sugerida.
- **Pausar**: o libpcap não tem pausa nativa. Duas opções:
  - (a) parar a leitura e manter o *handle* aberto: o *buffer* do kernel enche e, ao retomar, entrega pacotes antigos e descartes;
  - (b) manter a leitura e **descartar na fronteira de ingestão**, contando "ignorados durante a pausa".
  - **Recomendo (b)**: é previsível, retoma instantaneamente e o usuário recebe uma contagem honesta.
- **Buffer e snaplen**: `DeviceConfiguration` (`BufferSize`, `Snaplen`, `Mode = Promiscuous`, `Immediate`, `ReadTimeout`). Valores não suportados pelo adaptador viram aviso, não falha silenciosa.
- **Estatísticas**: `PcapStatistics` (`ReceivedPackets`, `DroppedPackets`, `InterfaceDroppedPackets`), somadas aos contadores próprios (fila cheia, pausa, bytes).

### 5.2 Decodificação: comparação de alternativas

| Critério | **PacketDotNet** | **TShark (processo externo)** | **Dissectors próprios** (*span-based*) |
|---|---|---|---|
| **Cobertura** | Ethernet, Linux SLL, Null/Loopback, ARP, IPv4, IPv6, TCP, UDP, ICMPv4, ICMPv6/NDP, IGMP, DHCPv4, PPPoE, GRE, L2TP, OSPF, LLDP, 802.11. **Sem DNS, HTTP, TLS nem HTTP/2.** | Milhares de protocolos, incluindo HTTP/2, QUIC e TLS (com descriptografia se houver chaves), e reconstrução de fluxos. Incomparável. | O que implementarmos: L2–L4 é simples e bem especificado. DNS, DHCP, HTTP/1.x e cabeçalhos TLS (*record*, *handshake*, SNI, versões, *cipher suites*) são viáveis. HTTP/2 em claro (h2c) é viável, mas HTTP/2 sobre TLS é ilegível sem chaves em qualquer motor. |
| **Desempenho** | Bom, mas aloca um grafo de objetos por pacote e faz *parse* preguiçoso. Adequado para detalhe, caro para filtrar milhões. | **Ruim para alto volume em tempo real**: a saída JSON/PDML é verbosa, o custo de serialização e processo é alto, e a latência para dissecar um pacote isolado num arquivo grande exige reprocessar o arquivo. | O melhor possível: `ReadOnlySpan<byte>`, zero alocação no modo resumo e no modo filtro, árvore alocada só no modo detalhe. |
| **Integração C#** | Nativa (NuGet). | Por processo: argumentos, *pipes* e *parsing* de JSON/PDML. Frágil entre versões do Wireshark (nomes de campos mudam). | Nativa e testável. |
| **Offsets por campo (hex↔campo)** | Só por cabeçalho (`Header.Offset`). Offsets de campo teriam de ser deduzidos por nós, duplicando o conhecimento do protocolo. | Sim (PDML tem `pos`/`size`). | Sim, por construção. |
| **Filtros** | Nenhum. | Sintaxe completa do Wireshark via `-Y`, com mensagens de erro do próprio Wireshark. | Compilador próprio (subconjunto compatível). |
| **Manutenção** | Biblioteca externa; correções dependem do mantenedor. | Depende da versão instalada do Wireshark e da estabilidade do formato de saída. | Nossa responsabilidade, com escopo controlado e testes com oráculo. |
| **Licença** | MPL-2.0 (*copyleft* por arquivo; uso como biblioteca sem modificação é tranquilo). | GPLv2. Invocar o executável como processo separado geralmente não contamina o app, mas **redistribuir o Wireshark/TShark** exige cumprir a GPL (oferecer código-fonte etc.). | A licença do projeto. |
| **Distribuição** | DLL pequena. | ~100+ MB, ou exigir que o usuário instale o Wireshark. | Nada extra. |

### 5.3 Recomendação

**Motor principal: dissectors próprios, *span-based*, no projeto `NetworkAnalyzer.Decoding`.**

Justificativas técnicas:

1. **Acessibilidade e hex↔campo**: precisamos de offset e tamanho de *todo* campo, e de nomes e valores formatados definidos num só lugar. Com PacketDotNet teríamos de reescrever esse conhecimento de qualquer forma.
2. **Desempenho**: os três usos quentes (resumo na ingestão, filtro sobre milhões e agregação) exigem *parse* sem alocação. O PacketDotNet não oferece isso.
3. **Cobertura**: os protocolos que mais importam para o usuário final (DNS, HTTP, TLS) **não existem no PacketDotNet**, então já teríamos de escrevê-los.
4. **Uma única fonte de verdade**: o mesmo registro de campos (`tcp.port`, `ip.addr` etc.) alimenta o dissector, o compilador de filtros, o autocompletar, as colunas e os nomes acessíveis.

**Papel do PacketDotNet:** **oráculo de testes**. Para cada PCAP de teste, os valores L2–L4 do nosso dissector são comparados com os do PacketDotNet, o que dá validação independente sem acoplar a produção a ele. Se você preferir usá-lo em produção para L2–L4, a arquitetura permite (seria só mais uma implementação de `IProtocolDissector`), mas perderíamos os pontos 1 e 2.

**TShark: não implementar na v1.** O contrato `IPacketDissector` permite adicionar depois um `TSharkDeepDissector` **opcional**, usado só sob demanda para "dissecar este pacote com Wireshark" quando o Wireshark estiver instalado na máquina, nunca redistribuído. Isso cobriria protocolos fora do nosso escopo (HTTP/2 descriptografado, QUIC etc.) sem pagar o custo no caminho quente. Justificativa para não fazer agora: dobraria a superfície de testes e de manutenção antes de termos validado a experiência principal.

**"Não inventar campos":** cada dissector só emite campos lidos dos bytes. Pacotes truncados geram um nó de *expert info* ("Cabeçalho TCP truncado: esperados 20 bytes, disponíveis 12"), e os campos ausentes não aparecem. Valores calculados (por exemplo, *checksum* verificado) são marcados como gerados, como no Wireshark (`[Calculado]`).

### 5.4 Arquivos PCAP/PCAPNG: leitor e gravador próprios

O SharpPcap lê arquivos via libpcap e grava só PCAP. Proponho **leitor e gravador gerenciados próprios** em `Storage`, porque:

- funcionam **sem Npcap instalado** (quem só quer analisar arquivos não precisa do driver);
- dão **acesso aleatório por offset**, essencial para o índice da seção 3.3 (o libpcap só lê sequencialmente);
- suportam PCAPNG completo (vários IDBs, *link types* diferentes, `EPB`/`SPB`, `if_tsresol`, comentários), enquanto o suporte do libpcap a PCAPNG é parcial;
- os formatos são simples e documentados (PCAP: `draft-ietf-opsawg-pcap`; PCAPNG: `draft-ietf-opsawg-pcapng`);
- podem ser testados no Linux e no CI.

### 5.5 Filtros

| | Filtro de captura | Filtro de exibição |
|---|---|---|
| Sintaxe | BPF / pcap-filter (`tcp port 443 and host 10.0.0.1`) | Wireshark (`tcp.port == 443 && ip.addr == 10.0.0.1`) |
| Execução | No driver (libpcap compila para BPF) | No app, sobre pacotes armazenados |
| Validação | `PcapDevice.CheckFilter` antes de iniciar. O libpcap **não informa posição do erro**, então a mensagem dele é exibida com contexto e exemplos. | Compilador próprio: lexer, parser Pratt, AST, *binding* ao registro de campos, verificação de tipos e *delegate* compilado. Erros com **posição, trecho e sugestão** ("Campo `tcp.prot` desconhecido na coluna 1. Você quis dizer `tcp.port`?"). |

Subconjunto inicial do filtro de exibição:

- presença de protocolo ou campo (`dns`, `tcp.flags.syn`);
- comparações `== != > < >= <=` e as formas `eq ne gt lt ge le`;
- `&& || !` e as formas `and or not`, com parênteses;
- `contains`;
- `in { … }`;
- tipos: inteiro (decimal e hex), booleano, IPv4 e IPv6 com CIDR, MAC, string.

Semântica de campos com várias ocorrências (`ip.addr` = origem *ou* destino) igual à do Wireshark 4.x, em que `a != b` equivale a `!(a == b)`. Depois: `matches`, *slices* (`eth.src[0:3]`), funções (`len()`, `lower()`) e operadores bit a bit.

---

## 6. Estrutura de diretórios

```
Accessible-Network-Analyzer/
├─ AccessibleNetworkAnalyzer.slnx        # formato de solução XML (.NET 9+)
├─ global.json                           # fixa o SDK .NET 10
├─ Directory.Build.props                 # Nullable, ImplicitUsings, TreatWarningsAsErrors, analisadores, LangVersion
├─ Directory.Packages.props              # versões centralizadas
├─ .editorconfig
├─ .github/workflows/ci.yml              # build + testes (windows-latest; job Linux p/ bibliotecas)
├─ README.md
├─ LICENSE                               # a definir por você
├─ docs/
│  ├─ PLANEJAMENTO.md                    # este documento
│  ├─ ATALHOS.md
│  ├─ adr/                               # Architecture Decision Records
│  └─ acessibilidade/roteiros-nvda.md    # roteiros de teste manual por etapa
├─ src/
│  ├─ NetworkAnalyzer.Core/
│  │  ├─ Packets/        RawFrame, PacketRecord, PacketTimestamp, LinkType, FrameNumber
│  │  ├─ Capture/        ICaptureDeviceProvider, ICaptureSession, CaptureOptions, CaptureStatistics, CaptureState
│  │  ├─ Decoding/       IPacketDissector, IProtocolDissector, ProtocolTree, FieldDefinition, IFieldRegistry
│  │  ├─ Filtering/      IDisplayFilterCompiler, IDisplayFilter, ICaptureFilterValidator, FilterDiagnostic
│  │  ├─ Analysis/       ConversationKey, ConversationStats, EndpointStats, ProtocolHierarchyNode, ITcpStreamReassembler
│  │  ├─ Storage/        IPacketStore, ICaptureFileReader/Writer, IExporter, ISettingsStore
│  │  ├─ Workspace/      ICaptureWorkspace, WorkspaceSnapshot
│  │  └─ Common/         Result<T>, OperationProgress, IAnnouncement contracts (sem WPF)
│  ├─ NetworkAnalyzer.Capture/
│  │  ├─ Npcap/          NpcapEnvironmentProbe
│  │  ├─ SharpPcapDeviceProvider.cs, SharpPcapCaptureSession.cs, BpfFilterValidator.cs
│  │  └─ Replay/         ReplayCaptureSession (reproduz PCAP em taxa configurável; testes de carga e demos sem driver)
│  ├─ NetworkAnalyzer.Decoding/
│  │  ├─ Engine/         ManagedPacketDissector, DissectionContext, DispatchTables, FieldRegistry
│  │  ├─ Protocols/      Ethernet/, Arp/, IPv4/, IPv6/, Tcp/, Udp/, Icmp/, Icmpv6/, Dns/, Dhcp/, Http/, Tls/
│  │  └─ Formatting/     formatação de endereços, flags, enums (nomes legíveis)
│  ├─ NetworkAnalyzer.Filtering/
│  │  ├─ Display/        Lexer, Parser, Ast, Binder, TypeChecker, Compiler, Diagnostics
│  │  └─ Capture/        (validação BPF delegada ao Capture via contrato)
│  ├─ NetworkAnalyzer.Analysis/
│  │  ├─ Conversations/, Endpoints/, ProtocolHierarchy/, Rates/, TcpStreams/
│  ├─ NetworkAnalyzer.Storage/
│  │  ├─ Pcap/, PcapNg/, PacketStore/ (spill + índice), Export/ (Csv, Json), Settings/ (SQLite)
│  ├─ NetworkAnalyzer.Infrastructure/
│  │  ├─ Workspace/      CaptureWorkspace, IngestionPipeline
│  │  ├─ Logging/        configuração Serilog
│  │  └─ System/         TempFileManager, ElevationService
│  └─ NetworkAnalyzer.App/
│     ├─ App.xaml(.cs), Bootstrapper.cs   # composição de DI
│     ├─ Views/, ViewModels/, Controls/ (HexTextBox etc.), Converters/
│     ├─ Accessibility/   AnnouncementService, FocusManagerService, AutomationHelpers
│     ├─ Commands/        CommandCatalog, KeyBindingFactory
│     └─ Resources/       Strings.resx (pt-BR padrão, preparado p/ en-US)
└─ tests/
   ├─ NetworkAnalyzer.Core.Tests/
   ├─ NetworkAnalyzer.Decoding.Tests/        # + PacketDotNet como oráculo
   ├─ NetworkAnalyzer.Filtering.Tests/
   ├─ NetworkAnalyzer.Analysis.Tests/
   ├─ NetworkAnalyzer.Storage.Tests/
   ├─ NetworkAnalyzer.App.Tests/             # ViewModels (sem UI), comportamento de seleção e lotes
   ├─ NetworkAnalyzer.Accessibility.Tests/   # Windows: peers in-process (STA) + FlaUI na app real
   ├─ NetworkAnalyzer.Architecture.Tests/    # regras de dependência
   └─ TestData/                              # PCAP/PCAPNG + valores esperados (.json)
```

**Dados de teste:** capturas pequenas e determinísticas, geradas por um `TestCaptureBuilder` (bytes montados a partir de exemplos das RFCs) e gravadas pelo nosso escritor, mais algumas capturas reais feitas por nós. Os valores esperados ficam em JSON versionado e são conferidos uma única vez com o TShark e o PacketDotNet. Não usaremos capturas da internet com licença incerta.

---

## 7. Contratos e modelos de domínio

Esboço em C# dos contratos centrais (`NetworkAnalyzer.Core`). Nomes e assinaturas podem ser refinados na Etapa 1.

### 7.1 Pacotes

```csharp
/// Timestamp com precisão de nanossegundos (PCAPNG suporta; DateTime só 100 ns).
public readonly record struct PacketTimestamp(long UnixNanoseconds) : IComparable<PacketTimestamp>
{
    public DateTimeOffset ToDateTimeOffset() => DateTimeOffset.UnixEpoch.AddTicks(UnixNanoseconds / 100);
}

/// Valores do registro oficial de link types (tcpdump.org/linktypes.html).
public enum LinkType : ushort { Null = 0, Ethernet = 1, Raw = 101, LinuxSll = 113, Ieee80211 = 105, Loop = 108 }

/// Frame bruto em trânsito no pipeline. Dono do buffer alugado; deve ser liberado.
public sealed class RawFrame : IDisposable
{
    public PacketTimestamp Timestamp { get; }
    public LinkType LinkType { get; }
    public int InterfaceId { get; }
    public int OriginalLength { get; }          // tamanho no fio
    public ReadOnlyMemory<byte> Data { get; }    // capturado (≤ snaplen)
    public void Dispose();                       // devolve ao ArrayPool
}

/// Entrada compacta do índice (struct, sem referências) — ~48 bytes.
public readonly record struct PacketRecord(
    long FrameNumber, long FileOffset, PacketTimestamp Timestamp,
    int CapturedLength, int OriginalLength, ushort InterfaceId, LinkType LinkType,
    int SourceAddressId, int DestinationAddressId, ushort TopProtocolId,
    int ConversationId, PacketRecordFlags Flags);
```

### 7.2 Captura

```csharp
public interface ICaptureDeviceProvider
{
    CaptureEnvironmentStatus GetEnvironmentStatus();   // Npcap presente? versão? AdminOnly? mensagem acessível
    Task<IReadOnlyList<NetworkInterfaceInfo>> GetInterfacesAsync(CancellationToken ct);
}

public sealed record NetworkInterfaceInfo(
    string Id, string FriendlyName, string Description, LinkType LinkType,
    IReadOnlyList<IPAddress> Addresses, PhysicalAddress? MacAddress,
    InterfaceCapabilities Capabilities);            // Loopback, Up, Running, Wireless

public sealed record CaptureOptions(
    string InterfaceId, string? CaptureFilter, bool Promiscuous = true,
    int SnapLength = 262_144, int? KernelBufferBytes = null, bool ImmediateMode = true);

public enum CaptureState { Idle, Starting, Running, Paused, Stopping, Stopped, Faulted }

public interface ICaptureSession : IAsyncDisposable
{
    CaptureState State { get; }
    CaptureOptions Options { get; }
    ChannelReader<RawFrame> Frames { get; }          // limitado; o consumidor libera cada frame
    Task StartAsync(CancellationToken ct);
    void Pause();  void Resume();
    Task StopAsync(CancellationToken ct);
    CaptureStatistics GetStatistics();               // snapshot barato, consultável sob demanda
    event EventHandler<CaptureStateChangedEventArgs>? StateChanged;
}

public interface ICaptureSessionFactory { ICaptureSession Create(CaptureOptions options); }

public sealed record CaptureStatistics(
    long PacketsReceived, long BytesReceived,
    long? DroppedByKernel, long? DroppedByInterface,  // null = infraestrutura não informa
    long DroppedByApplication, long IgnoredWhilePaused, TimeSpan Elapsed);

public interface ICaptureFilterValidator
{
    FilterValidationResult Validate(string expression, LinkType linkType);
}
```

### 7.3 Decodificação

```csharp
/// Motor de dissecação (substituível: gerenciado hoje; TShark opcional no futuro).
public interface IPacketDissector
{
    PacketSummary Summarize(in FrameView frame);                          // caminho quente, sem alocar árvore
    void ExtractFields(in FrameView frame, FieldInterest interest, IFieldSink sink); // modo filtro
    ProtocolTree Dissect(in FrameView frame);                             // detalhe sob demanda
}

/// Um protocolo. Registrado via DI; ligado por tabelas de despacho (ethertype, ip.proto, porta...).
/// Refinamento (ADR-0001): este contrato fica em NetworkAnalyzer.Decoding, não no Core.
public interface IProtocolDissector
{
    ProtocolDescriptor Protocol { get; }                 // id "tcp", nome "Transmission Control Protocol"
    IReadOnlyList<FieldDefinition> Fields { get; }       // declarados antecipadamente
    void Register(IDispatchTableRegistry tables);        // ex.: ethertype 0x0800 → ipv4
    DissectResult Dissect(ref DissectionContext ctx);    // lê ctx.Payload (ReadOnlySpan<byte>), emite campos
}

public sealed record FieldDefinition(
    string Abbreviation,      // "tcp.srcport" — usado em filtros
    string DisplayName,       // "Porta de origem" — usado na árvore e pelo leitor de tela
    FieldType Type,           // UInt8..UInt64, Int, Bool, IPv4, IPv6, Mac, Bytes, String, Time, Enum, Flags
    string ProtocolId, string? Description = null,
    IReadOnlyDictionary<ulong, string>? ValueNames = null, ulong? Bitmask = null);

public sealed class ProtocolTreeNode
{
    public FieldDefinition? Field { get; }    // null para nós de texto/expert
    public string Label { get; }              // "Porta de origem"
    public string DisplayValue { get; }       // "443 (https)"
    public FieldValue Value { get; }          // valor bruto tipado (para filtros/cópia)
    public int Offset { get; }  public int Length { get; }   // posição no frame → hex view
    public NodeKind Kind { get; }             // Protocol, Field, Text, Generated, ExpertInfo
    public IReadOnlyList<ProtocolTreeNode> Children { get; }
    public string AccessibleName => $"{Label}: {DisplayValue}";
}

// Refinamento (ADR-0001): PacketSummary é um struct sem textos; a coluna Info vem de
// IPacketDissector.DescribeInfo, gerada sob demanda para as linhas visíveis.
public readonly record struct PacketSummary(
    ProtocolPath Protocols,
    EndpointAddress LinkSource, EndpointAddress LinkDestination,
    EndpointAddress NetworkSource, EndpointAddress NetworkDestination,
    TransportProtocol Transport, ushort SourcePort, ushort DestinationPort,
    PacketRecordFlags Flags);

public interface IFieldRegistry
{
    bool TryGetField(string abbreviation, out FieldDefinition field);
    bool TryGetProtocol(string id, out ProtocolDescriptor protocol);
    IEnumerable<string> Suggest(string prefix, int max);   // autocompletar e "você quis dizer"
}
```

### 7.4 Filtros

```csharp
public interface IDisplayFilterCompiler
{
    DisplayFilterCompilation Compile(string expression);
}

public sealed record DisplayFilterCompilation(
    IDisplayFilter? Filter, IReadOnlyList<FilterDiagnostic> Diagnostics)
{
    public bool Success => Filter is not null;
}

public sealed record FilterDiagnostic(
    FilterDiagnosticSeverity Severity, string Message,
    int Start, int Length,                         // posição (0-based) no texto
    IReadOnlyList<string> Suggestions);

public interface IDisplayFilter
{
    string Expression { get; }
    FieldInterest RequiredFields { get; }          // permite ao dissector extrair só o necessário
    bool Matches(IFieldValueSource packetFields);
}
```

### 7.5 Armazenamento e arquivos

```csharp
public interface IPacketStore : IAsyncDisposable
{
    long Count { get; }
    ref readonly PacketRecord GetRecord(long index);
    int ReadFrame(long index, Span<byte> destination);   // lê bytes do spill/arquivo
    FrameView GetFrame(long index);                        // conveniência (aluga buffer)
}

public interface ICaptureFileReader
{
    CaptureFileFormat DetectFormat(Stream stream);         // PCAP (µs/ns, LE/BE) ou PCAPNG
    IAsyncEnumerable<IndexedFrame> ReadAsync(Stream stream, CancellationToken ct);
}

public interface ICaptureFileWriter
{
    Task WriteAsync(Stream output, CaptureFileFormat format,
                    IAsyncEnumerable<FrameView> frames, IProgress<OperationProgress>? progress,
                    CancellationToken ct);
}

public interface ITabularExporter   // CSV/JSON de listas, conversas, endpoints
{
    Task ExportAsync<T>(Stream output, ExportFormat format, IReadOnlyList<ExportColumn<T>> columns,
                        IAsyncEnumerable<T> rows, CancellationToken ct);
}

public interface ISettingsStore
{
    T Get<T>(SettingKey<T> key);
    Task SetAsync<T>(SettingKey<T> key, T value, CancellationToken ct = default);
}
```

### 7.6 Análise

```csharp
/// Chave normalizada (A↔B igual a B↔A), com o lado "A" definido pelo primeiro pacote visto.
public readonly record struct ConversationKey(
    TransportProtocol Protocol, EndpointAddress A, ushort PortA, EndpointAddress B, ushort PortB);

public sealed record ConversationStats(
    ConversationKey Key, long PacketsAtoB, long BytesAtoB, long PacketsBtoA, long BytesBtoA,
    PacketTimestamp FirstSeen, PacketTimestamp LastSeen)
{
    public TimeSpan Duration =>
        TimeSpan.FromTicks((LastSeen.UnixNanoseconds - FirstSeen.UnixNanoseconds) / 100);
}

public interface ICaptureAggregator              // conversas, endpoints, hierarquia, taxas
{
    void OnPacket(in PacketRecord record, in PacketSummary summary);   // chamado pelo worker
    object CreateSnapshot();                     // imutável, consultável pela UI a qualquer momento
    void Reset();
}

public interface ITcpStreamReassembler
{
    Task<TcpStream> ReassembleAsync(IPacketStore store, ConversationKey key, CancellationToken ct);
}

public sealed record TcpStreamChunk(
    StreamDirection Direction, long StreamOffset, ReadOnlyMemory<byte> Data,
    IReadOnlyList<long> FrameNumbers, StreamChunkKind Kind); // Data | Gap(bytes ausentes) | Retransmission
```

### 7.7 Workspace (orquestração)

```csharp
public interface ICaptureWorkspace : IAsyncDisposable
{
    WorkspaceSnapshot Current { get; }                   // contagens, estado, estatísticas
    IPacketStore Packets { get; }
    IReadOnlyList<long>? FilteredIndices { get; }        // null = sem filtro
    Task StartLiveAsync(CaptureOptions options, CancellationToken ct);
    Task OpenFileAsync(string path, IProgress<OperationProgress> progress, CancellationToken ct);
    Task ApplyDisplayFilterAsync(IDisplayFilter? filter, IProgress<OperationProgress> progress, CancellationToken ct);
    event EventHandler<WorkspaceSnapshot>? SnapshotPublished;   // coalescido (≤ 4 Hz)
}
```

---

## 8. Roadmap de implementação

Cada etapa termina com: **código compilável, testes passando, documento de decisões atualizado e roteiro de teste com NVDA** para o que tiver UI. Itens marcados com 🪟 precisam ser executados no Windows, por você ou pelo CI.

### Etapa 1 — Fundação arquitetural

- Solução `.slnx`, `global.json`, `Directory.Build.props` (nullable, *warnings* como erro, analisadores .NET), `Directory.Packages.props` e `.editorconfig`.
- Os 8 projetos e os projetos de teste, com as referências da seção 3.1.
- Contratos do Core (seção 7), com modelos e testes de domínio (`PacketTimestamp`, `ConversationKey` normalizada, etc.).
- DI: métodos `AddXxx()` por projeto e `Bootstrapper` na App.
- Logging: Serilog em arquivo rotativo em `%LOCALAPPDATA%`, níveis configuráveis e política de não registrar *payload*.
- Testes de arquitetura (regras de dependência).
- CI no GitHub Actions: `windows-latest` (tudo) e `ubuntu-latest` (bibliotecas).
- Janela principal mínima 🪟 com menus gerados pelo `CommandCatalog`, F6 entre painéis vazios e nomes acessíveis, mais o primeiro teste de acessibilidade com FlaUI.

**Critério de aceite:** `dotnet build` e `dotnet test` verdes, e o NVDA lê o título, os menus e os nomes dos painéis.

### Etapa 2 — Captura

- `NpcapEnvironmentProbe`, `SharpPcapDeviceProvider`, `SharpPcapCaptureSession` (iniciar, pausar, retomar, parar e estatísticas) e `ReplayCaptureSession`.
- `IPacketStore` com *spill* PCAPNG e índice (depende do gravador PCAPNG mínimo da Etapa 5, que será antecipado nesse ponto).
- `IngestionPipeline` com `Channel` limitado e publicação coalescida de *snapshots*.
- Tela de seleção de interface acessível (lista com nome, descrição, endereços e estado) e mensagens para Npcap ausente ou sem permissão.
- Lista de pacotes com colunas básicas (nº, tempo, tamanho, *link type*), ainda sem decodificação.
- **Spikes 🪟 (R1 e R10):** coleção virtual com lotes a 5 000 pacotes/s sem perda de foco no NVDA, e eventos de notificação UIA no NVDA e no Narrador. O resultado vira ADR.

**Critério de aceite:** capturar por 10 minutos a 5 000 pacotes/s via *replay*, com a UI responsiva, o foco preservado e a memória estável.

**Implementado:** ver [ADR-0006](adr/0006-pipeline-de-captura.md) e [ADR-0007](adr/0007-acessibilidade-durante-a-captura.md). Diferenças em relação ao plano:
- A captura ao vivo e o *replay* compartilham `CaptureSession`, com origens plugáveis (`SharpPcapBackend`, `ReplayBackend`), no lugar de duas sessões separadas.
- A ingestão fica em `CaptureWorkspace`, sem um `IngestionPipeline` separado nesta etapa.
- O nome amigável da interface vai em `CaptureOptions.DisplayName`.
- A verificação automatizada de foco durante a reprodução é feita por FlaUI (`ReplayTests`). O critério de 10 minutos com NVDA está no [roteiro manual da Etapa 2](acessibilidade/roteiro-etapa-2.md).

### Etapa 3 — Inspeção

- Motor de dissecação, registro de campos e tabelas de despacho.
- Ethernet, Null/Loopback, ARP, IPv4, IPv6 (com cabeçalhos de extensão), TCP (opções e *flags*), UDP, ICMP, ICMPv6, DNS e DHCP. Depois HTTP/1.x e TLS (*record layer*, *handshake*: versões, SNI, ALPN, *cipher suites*).
- Colunas origem, destino, protocolo e Info, com geração sob demanda e cache LRU.
- Árvore de detalhes acessível, com estado de expansão preservado.
- Hex view (`TextBox`), associação byte↔campo nos dois sentidos e cópia (hex, texto e "campo: valor").
- Testes com oráculo PacketDotNet e casos truncados ou malformados.

**Implementado:** ver [ADR-0008](adr/0008-motor-de-dissecacao-implementacao.md) e [ADR-0009](adr/0009-acessibilidade-da-inspecao.md). Diferenças em relação ao plano:
- O `DissectionContext` é uma classe reutilizável por thread, não um `ref struct`.
- Além dos protocolos previstos, entraram VLAN 802.1Q, Raw IP e Linux SLL/SLL2.
- Entraram também a pesquisa nas colunas (Ctrl+F, F3, Shift+F3), "ir para o pacote" (Ctrl+G) e a leitura do resumo (Ctrl+Shift+R) e do byte atual (Ctrl+Shift+B), no novo menu Editar.
- Números de sequência TCP relativos e remontagem de fluxos ficam para a Etapa 6. A ordenação por coluna, prevista para a Etapa 4, foi adiada para a Etapa 6 ([ADR-0010](adr/0010-filtros-de-exibicao.md)).
- A validação com NVDA e Narrador está no [roteiro manual da Etapa 3](acessibilidade/roteiro-etapa-3.md).

### Etapa 4 — Filtros

- Compilador de filtros de exibição (lexer, parser, *binder*, tipos e *delegate*) e diagnósticos com posição e sugestões.
- Aplicação em *background* com progresso, cancelamento e seleção preservada por número de frame.
- Validação de filtro BPF antes da captura.
- Barra de filtro acessível, com histórico e filtros salvos (SQLite).

**Implementado:** ver [ADR-0010](adr/0010-filtros-de-exibicao.md). Diferenças em relação ao plano:
- A validação BPF antes da captura já existia desde a Etapa 2 (`ICaptureFilterValidator`), e não mudou.
- Entraram campos combinados ocultos (`ip.addr`, `tcp.port`…), "aplicar campo como filtro" (Ctrl+Shift+F) e filtragem incremental durante a captura.
- Fatias, funções e operadores aritméticos do Wireshark são reconhecidos e recusados com mensagem própria; ficam para depois.
- A ordenação por coluna foi adiada para a Etapa 6, junto com as janelas de análise.
- A validação com NVDA e Narrador está no [roteiro manual da Etapa 4](acessibilidade/roteiro-etapa-4.md).

### Etapa 5 — Arquivos

- Leitor e gravador PCAP (µs e ns, LE e BE) e PCAPNG (SHB, IDB, EPB, SPB, opções).
- Abrir com indexação em *background*, salvar, salvar filtrados e exportar a seleção.
- Exportação CSV e JSON da lista de pacotes.
- Arquivos recentes (SQLite).

### Etapa 6 — Análise

- Conversações TCP/UDP, endpoints Ethernet/IPv4/IPv6, hierarquia de protocolos, resumo da captura e taxas (pacotes/s e bytes/s por janela).
- Janelas de análise com `DataGrid` acessível, ordenação, "aplicar como filtro" e exportação CSV/JSON.
- Follow TCP Stream: visualização acessível por direção, com lacunas sinalizadas, cópia e exportação (bruto, texto e hex).

### Etapa 7 — Refinamento

- *Profiling* e testes de carga (1 milhão e 5 milhões de pacotes).
- Bateria completa de acessibilidade (FlaUI + Accessibility Insights) e roteiros NVDA e Narrador.
- Tela de configurações (verbosidade de anúncios, colunas, atalhos configuráveis) e tema de alto contraste e escala de fonte (baixa visão).
- Distribuição: MSIX ou instalador e *self-contained* `win-x64`, com página de dependência do Npcap. Já antecipado: pacote `.zip` autocontido publicado por tag e atualizador automático ([ADR-0011](adr/0011-distribuicao-e-atualizacao.md)); falta assinatura de código e instalador.

---

## 9. Decisões validadas

| # | Decisão | Aprovada | Alternativa descartada |
|---|---|---|---|
| D1 | Motor de dissecação | **Dissectors próprios *span-based*; PacketDotNet só como oráculo de testes; TShark opcional no futuro** | PacketDotNet em produção para L2–L4 |
| D2 | Leitura e gravação PCAP/PCAPNG | **Implementação gerenciada própria** (sem Npcap, acesso aleatório) | Usar SharpPcap/libpcap para arquivos |
| D3 | Biblioteca MVVM | **CommunityToolkit.Mvvm** | Classes base próprias |
| D4 | Logging em arquivo | **Serilog** (2 pacotes) | *Provider* próprio |
| D5 | Semântica de "Pausar" | **Manter a captura e descartar com contagem** | Parar a leitura e manter o *handle* aberto |
| D6 | Idioma da interface | **pt-BR padrão, com recursos `.resx` prontos para en-US** | Só pt-BR |
| D7 | Licença do projeto | Você decide (MIT, Apache-2.0, GPL…). Nenhuma dependência proposta impõe GPL. | — |
