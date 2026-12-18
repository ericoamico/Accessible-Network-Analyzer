# ADR-0009: Acessibilidade da inspeção de pacotes

- **Estado:** Aceita (2026-12-16, Etapa 3). A validação com NVDA e Narrador consta do [roteiro da Etapa 3](../acessibilidade/roteiro-etapa-3.md).

## Contexto

Inspecionar um pacote é a tarefa central de um analisador de rede. Para quem usa leitor de tela, isso envolve três problemas:

- Ouvir um resumo útil de cada linha sem percorrer as células.
- Navegar por uma árvore que pode ter centenas de campos, sem reabrir os mesmos nós a cada pacote.
- Relacionar campos e bytes no painel hexadecimal, que visualmente é feito com cores e destaque.

## Decisão

1. **Linha com resumo falado completo.**
   - O nome acessível da linha segue o formato "Pacote N, protocolo, de origem para destino, Info, tamanho, tempo".
   - Quando é o caso, acrescenta "malformado" ou "com avisos".
   - Linhas decodificadas ficam em cache LRU de 4 096 entradas. A lista virtualizada decodifica só o que está visível, no modo Info, sem montar árvore.
   - Se os bytes de um pacote não puderem ser lidos, a linha diz isso em vez de mostrar campos vazios.
2. **Árvore com estado estável.**
   - Cada nó tem uma chave estável (caminho de abreviações, por exemplo `ip/ip.flags`).
   - Ao trocar de pacote, os nós abertos e o campo selecionado são restaurados pela chave. Quem está analisando o TTL de vários pacotes continua no TTL.
   - A árvore não é virtualizada, para que a seleção feita pelo ViewModel alcance os contêineres reais. Uma árvore típica tem dezenas ou poucas centenas de nós.
   - Shift+seta direita e Shift+seta esquerda expandem e recolhem a subárvore inteira.
3. **Sincronização árvore↔hexadecimal sem roubar o foco.**
   - Selecionar um campo destaca (seleciona) seus bytes no `TextBox` hexadecimal, que continua sem foco.
   - Mover o cursor no hexadecimal seleciona em silêncio o campo mais específico que contém o byte. Não há anúncio a cada tecla, porque o leitor já lê a linha do hexadecimal.
   - Ctrl+Shift+B lê o byte atual (posição, valor em hexadecimal, decimal e caractere) e o campo correspondente.
4. **Comandos por painel.**
   - Ctrl+C, Shift+seta direita e Shift+seta esquerda não são atalhos globais. Cada painel os trata, para não quebrar a cópia nativa nem a seleção de texto em diálogos e caixas de texto.
   - Ctrl+C copia o que faz sentido no painel com foco: a linha (colunas separadas por tabulação), o campo ("Nome: valor") ou os bytes selecionados em hexadecimal.
   - Toda cópia é confirmada por voz. A falha da área de transferência é anunciada como importante.
   - Ctrl+Shift+C copia o pacote inteiro como texto: o resumo e a árvore completa, indentada.
5. **Pesquisa e "ir para" que não perdem o usuário.**
   - Ctrl+F procura em Origem, Destino, Protocolo e Info, sem diferenciar maiúsculas. A pesquisa roda em segundo plano e é cancelável.
   - A pesquisa parte da seleção atual e dá a volta na lista, avisando quando recomeça.
   - Sem resultado, a seleção não muda e o motivo é anunciado.
   - Ctrl+G valida o número e explica o intervalo válido. Em ambos os casos o foco vai para a célula do pacote encontrado.
   - Uma nova captura cancela a pesquisa e limpa a seleção.

## Consequências

- **Testes de ViewModel:** cobrem expansão e seleção preservadas, mapeamento byte↔texto do hexadecimal, sincronização, cópia por painel, pesquisa com volta e "ir para" inválido.
- **Testes FlaUI (`InspectionTests`):** verificam na aplicação real os nomes dos protocolos na árvore, o destaque hexadecimal sem perda de foco, a expansão com Shift+seta direita e o foco após Ctrl+G.
- A ordenação por coluna continua desabilitada: ela exige decodificar a captura inteira. **Emenda (Etapa 4):** ela foi adiada para a Etapa 6; os motivos estão na [ADR-0010](0010-filtros-de-exibicao.md), item 5.
