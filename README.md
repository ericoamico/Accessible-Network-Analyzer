# Accessible Network Analyzer

Analisador de tráfego de rede para Windows (C#, .NET 10, WPF) com recursos inspirados no Wireshark: captura via Npcap, decodificação de protocolos, filtros, conversações, estatísticas e fluxos TCP. A interface é projetada desde o início para ser plenamente utilizável com leitores de tela (NVDA e Narrador do Windows).

## Estado

**Etapas 1 (fundação), 2 (captura), 3 (inspeção) e 4 (filtros) concluídas.** A aplicação captura tráfego ao vivo via Npcap, com escolha acessível de interface e filtro de captura (BPF), pausa, parada e estatísticas de descarte. A lista de pacotes cresce durante a captura sem roubar o foco. Também é possível reproduzir um arquivo PCAP/PCAPNG como se fosse uma captura.

Os pacotes são decodificados por um motor próprio. Ele cobre Ethernet, VLAN, loopback, ARP, IPv4, IPv6, ICMP, ICMPv6, UDP, TCP, DNS, DHCP, HTTP/1.x e TLS.

- A lista mostra origem, destino, protocolo e Info, e cada linha é lida por completo pelo leitor de tela.
- A árvore de detalhes preserva os nós abertos entre pacotes.
- A árvore e o painel hexadecimal ficam sincronizados sem roubar o foco.
- Também há cópia, pesquisa e "ir para o pacote".

Filtros de exibição usam a sintaxe do Wireshark (`tcp.port == 443 && !dns`, `ip.addr == 10.0.0.0/8`, `http.host contains "exemplo"`). A barra de filtro (Ctrl+L) informa o estado em texto, sem anunciar nada enquanto se digita. O filtro é aplicado em segundo plano, com cancelamento (Esc), e preserva o pacote selecionado. Também há histórico, filtros salvos e "aplicar campo como filtro" (Ctrl+Shift+F).

Abrir e gravar arquivos e as janelas de análise chegam nas próximas etapas. Veja o [roadmap](docs/PLANEJAMENTO.md#8-roadmap-de-implementação).

- [Planejamento arquitetural](docs/PLANEJAMENTO.md)
- [Decisões arquiteturais (ADRs)](docs/adr/README.md)
- [Atalhos de teclado](docs/ATALHOS.md)
- Roteiros de teste manual com NVDA e Narrador: [Etapa 1](docs/acessibilidade/roteiro-etapa-1.md), [Etapa 2](docs/acessibilidade/roteiro-etapa-2.md), [Etapa 3](docs/acessibilidade/roteiro-etapa-3.md), [Etapa 4](docs/acessibilidade/roteiro-etapa-4.md)

## Instalar e atualizar

Baixe o `.zip` da [release mais recente](https://github.com/ericoamico/Accessible-Network-Analyzer/releases) e extraia em uma pasta sua, por exemplo `%LOCALAPPDATA%\Programs\AccessibleNetworkAnalyzer`. Depois execute `NetworkAnalyzer.App.exe`. O executável não é assinado: o Windows SmartScreen pode pedir "Mais informações" e "Executar assim mesmo".

A aplicação procura versões novas uma vez por dia e avisa com um único anúncio. **Ajuda > Verificar atualizações** baixa a versão nova, confere o SHA-256 e reabre a aplicação já atualizada, sem pedir privilégios de administrador. Os detalhes estão na [ADR-0011](docs/adr/0011-distribuicao-e-atualizacao.md).

Para publicar uma versão, abra a aba **Actions** do repositório, escolha **Release**, depois **Run workflow**, e informe a versão (por exemplo `v0.4.0-preview.1`). Outra forma é enviar uma tag com esse nome. O workflow testa, gera o pacote e cria a release.

## Requisitos

- Windows 10 ou 11 x64 para executar a aplicação
- [SDK .NET 10](https://dotnet.microsoft.com/download/dotnet/10.0) para compilar
- [Npcap](https://npcap.com/) para captura ao vivo. Não é necessário para reproduzir ou abrir arquivos PCAP/PCAPNG. A aplicação não pede privilégios de administrador: se o Npcap estiver configurado como "somente administradores", ela explica o que fazer.

## Compilar e executar

```bash
dotnet build AccessibleNetworkAnalyzer.slnx
```

```bash
dotnet run --project src/NetworkAnalyzer.App
```

Para reproduzir um arquivo de captura como se fosse uma captura ao vivo (útil para testes de carga e de acessibilidade, sem precisar de Npcap):

```bash
dotnet run --project src/NetworkAnalyzer.App -- --replay caminho/para/captura.pcapng --replay-rate 5000 --replay-loop
```

Sem `--replay-rate`, os intervalos originais do arquivo são respeitados. Os pacotes recebem o horário do momento da reprodução.

Configurações e logs ficam em `%LOCALAPPDATA%\AccessibleNetworkAnalyzer`. Para usar outro diretório (por exemplo, em uma instalação portátil), defina a variável de ambiente `ACCESSIBLE_NETWORK_ANALYZER_DATA_DIR`.

## Testes

Os testes usam xUnit v3 com a Microsoft.Testing.Platform. Para rodar um projeto:

```bash
dotnet test --project tests/NetworkAnalyzer.Core.Tests
```

| Projeto | Conteúdo | Plataforma |
|---|---|---|
| `NetworkAnalyzer.Core.Tests` | Modelos de domínio e contratos | Qualquer |
| `NetworkAnalyzer.Storage.Tests` | Configurações em SQLite, leitura PCAP/PCAPNG, gravador PCAPNG e armazenamento em *spill* | Qualquer |
| `NetworkAnalyzer.Capture.Tests` | Sessão de captura, reprodução, ambiente do Npcap, tradução de erros; captura real no loopback (`Category=Integration`, ignorada sem libpcap/Npcap ou sem permissão) | Qualquer |
| `NetworkAnalyzer.Infrastructure.Tests` | Caminhos, temporários, logging e área de trabalho de captura (inclui teste de carga com 200 mil pacotes) | Qualquer |
| `NetworkAnalyzer.Architecture.Tests` | Regras de dependência entre projetos | Qualquer |
| `NetworkAnalyzer.App.Tests` | Catálogo de comandos, atalhos, ViewModels e políticas de acessibilidade | Windows |
| `NetworkAnalyzer.Accessibility.Tests` | UI Automation no próprio processo e testes de teclado com FlaUI (`Category=UI`) | Windows, sessão interativa |

Os testes de teclado de ponta a ponta exigem a aplicação compilada na mesma configuração e uma área de trabalho interativa:

```bash
dotnet test --project tests/NetworkAnalyzer.Accessibility.Tests --filter-trait "Category=UI"
```

## Estrutura

```
src/
  NetworkAnalyzer.Core            contratos e modelos de domínio (sem dependências)
  NetworkAnalyzer.Capture         Npcap/SharpPcap e reprodução de arquivos
  NetworkAnalyzer.Decoding        motor de dissecação e protocolos
  NetworkAnalyzer.Filtering       compilador e aplicação de filtros de exibição
  NetworkAnalyzer.Analysis        conversações, endpoints, estatísticas, fluxos (Etapa 6)
  NetworkAnalyzer.Storage         configurações (SQLite), PCAP/PCAPNG, armazenamento de pacotes
  NetworkAnalyzer.Infrastructure  caminhos, temporários, logging, orquestração
  NetworkAnalyzer.App             WPF/MVVM, acessibilidade, composição de DI
tests/
```

## Uso responsável

Capture apenas tráfego de redes nas quais você tem autorização para monitorar. A aplicação não injeta nem modifica tráfego.
