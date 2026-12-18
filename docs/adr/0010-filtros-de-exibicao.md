# ADR-0010: Filtros de exibição

- **Estado:** Aceita (2026-12-18, Etapa 4). A validação com NVDA e Narrador consta do [roteiro da Etapa 4](../acessibilidade/roteiro-etapa-4.md).

## Contexto

O filtro de exibição é a ferramenta principal para encontrar algo em uma captura. Quem já usa o Wireshark espera a mesma sintaxe (`tcp.port == 443 && !dns`). Para quem usa leitor de tela, o filtro também substitui boa parte da exploração visual, porque reduz a lista ao que interessa. Os requisitos foram:

- Não inventar campos: o filtro só aceita campos que o motor de dissecação realmente decodifica (ADR-0008).
- Diagnósticos úteis em voz: posição do erro e sugestão, sem anunciar nada a cada tecla.
- Aplicar sobre milhões de pacotes sem travar a interface, com progresso e cancelamento.
- Não perder o lugar do usuário: a seleção é preservada pelo número do pacote.

## Decisão

1. **Compilador próprio em `NetworkAnalyzer.Filtering`.**
   - Etapas: lexer → parser (árvore sintática com posições) → *binder* (resolve campos no `IFieldRegistry`, converte literais pelo tipo do campo) → `PacketPredicate` (delegate).
   - O projeto depende só de `Core` (contratos de campos e de dissecação). A interface usa `IDisplayFilterCompiler` e `IDisplayFilterScanner`, registrados por `AddFiltering()`.
   - Semântica do Wireshark 4.x: uma relação vale se **alguma** ocorrência do campo a satisfaz; `!=` é `!(==)`; `~=` é "alguma ocorrência diferente". O valor de um protocolo são seus bytes, do cabeçalho ao fim da carga útil.
   - Campos combinados (`ip.addr`, `ipv6.addr`, `eth.addr`, `tcp.port`, `udp.port`) são emitidos como campos ocultos: valem no filtro, mas não aparecem na árvore.
   - Recursos do Wireshark ainda não implementados (fatias `[0:3]`, funções, `===`, operadores aritméticos) são reconhecidos e recusados com mensagem própria ("ainda não é suportado"), em vez de um erro de sintaxe genérico.
   - Diagnósticos em português, com coluna, comprimento e sugestões ("Você quis dizer “ip.src”?"). Avisos não impedem a aplicação (por exemplo, campo booleano sem comparação).
   - As definições de campo são comparadas por instância: compilador e dissector precisam usar o mesmo registro, que é um *singleton* na injeção de dependências.
2. **Aplicação em segundo plano.**
   - `DisplayFilterScanner` disseca e avalia em blocos de 2 048 pacotes, em paralelo (até núcleos − 1), mantendo a ordem. Progresso a cada 200 ms; cancelamento entre blocos. Pacotes ilegíveis são contados e informados, não derrubam a aplicação.
   - A lista (`PacketListCollection`) ganha um modo filtrado: um mapa crescente linha → índice no armazenamento. Aplicar ou limpar um filtro reinicia a lista uma única vez.
   - Durante a captura, só os pacotes novos são avaliados, e os que passam são acrescentados em lote, sem reiniciar a lista (o leitor de tela não perde a posição).
   - Uma nova captura mantém o filtro em vigor, como no Wireshark.
   - Pesquisa (Ctrl+F) e "ir para" (Ctrl+G) consideram só os pacotes exibidos. O "ir para" usa o número da captura e explica quando o pacote está escondido pelo filtro.
3. **Barra de filtro acessível.**
   - É o primeiro painel da ordem de tabulação e do F6, com Ctrl+L. `TextBox` com `LabeledBy`, `HelpText` descrevendo as teclas e `ItemStatus` com o estado ("Filtro válido. Enter aplica.", "Filtro inválido. Coluna 12: …"). O mesmo texto aparece visível ao lado; a cor da borda só reforça o texto.
   - Validação a cada tecla, sem anúncio. Enter aplica: o erro é anunciado com importância alta e o cursor seleciona o trecho com problema; o sucesso é anunciado uma vez com "X de N pacotes" e a mudança de seleção, se houve.
   - O anúncio "Aplicando filtro…" só acontece se a aplicação passar de 700 ms. Esc cancela e mantém a lista anterior.
   - A seleção é restaurada pelo índice do pacote; se ele não passa, é selecionado o pacote exibido seguinte (ou o último), e o anúncio explica. O foco não sai da barra.
4. **Histórico e filtros salvos.** Ficam como JSON na tabela de configurações do SQLite (`filters.display.history`, até 50, e `filters.display.saved`). Falha ao gravar vai para o log e não interrompe o uso. Os filtros salvos têm uma janela própria (lista com nome e expressão, Aplicar, Excluir com Delete, Fechar).
5. **Ordenação por coluna adiada.** Ordenar exige decodificar a captura inteira e manter um segundo mapa de índices, que interage com a filtragem incremental durante a captura. Ela fica para a Etapa 6, junto com as janelas de análise, que já precisam de ordenação acessível.

## Alternativas consideradas

- **Usar o TShark/dfilter do Wireshark:** exigiria distribuir o Wireshark e decodificar duas vezes; a lista não coincidiria com os campos do nosso motor.
- **Filtrar com LINQ sobre linhas decodificadas:** só enxerga as colunas, não os campos, e obriga a manter tudo em memória.
- **Anunciar o estado do filtro a cada tecla:** interromperia a digitação e a leitura caractere a caractere do leitor de tela.

## Consequências

- `Filtering.Tests` cobre sintaxe, binding (tipos, faixas, sugestões), avaliação sobre pacotes reais e o varredor (ordem, progresso, cancelamento, ilegíveis).
- `App.Tests` cobre a lista filtrada, a barra (estados, histórico, salvos, persistência) e os comandos (aplicar, cancelar, limpar, seleção, captura em andamento, nova captura, pesquisa e "ir para").
- Testes de acessibilidade verificam nome, rótulo, ajuda e `ItemStatus` da barra, a nova ordem de tabulação e o menu Filtros; o FlaUI aplica, erra e limpa um filtro com o teclado real.
