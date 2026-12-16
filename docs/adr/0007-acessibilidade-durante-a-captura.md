# ADR-0007: Acessibilidade durante a captura

- **Estado:** Aceita (2026-12-16, Etapa 2). Resolve a parte automatizável dos riscos R1 e R10. A validação com NVDA e Narrador consta do roteiro da Etapa 2.

## Contexto

Durante uma captura, a lista de pacotes cresce continuamente e o estado muda várias vezes por segundo. Para quem usa leitor de tela, três coisas não podem acontecer: perder o foco ou a posição na lista, ouvir anúncios em excesso e ficar sem resposta ao acionar um comando.

## Decisão

1. **Lista virtual com crescimento item a item.** `PacketListCollection` implementa `IList` + `INotifyCollectionChanged` sobre o `IPacketStore`. As linhas (`PacketRow`) são criadas só quando o `DataGrid` virtualizado as pede. O crescimento é notificado com `Add` individuais (o `CollectionView` do WPF não aceita `Add` com vários itens), com no máximo 2 000 linhas por atualização. Se faltar mais, a atualização seguinte é agendada em prioridade `Background`, abaixo da entrada do usuário. `Reset` só ocorre ao trocar de captura. A ordenação por coluna fica desabilitada até a Etapa 3, porque forçaria a cópia da lista.
2. **Igualdade por valor nas linhas.** `PacketRow` é um `record`: a linha recriada pela virtualização é igual à anterior, o que preserva seleção e foco. `IndexOf` usa o número do frame (O(1)).
3. **Linha com nome acessível completo.** `AutomationProperties.Name` da linha recebe um resumo ("Pacote 42, 0,250000 segundos, 1.514 bytes, 96 capturados, Ethernet"), lido ao navegar com as setas.
4. **Sem rolagem automática.** A lista não rola sozinha nem move a seleção: o usuário decide quando ir ao fim (Ctrl+End).
5. **Status congelado enquanto tem foco.** O campo de status só muda quando não está focado. Com foco, a atualização fica pendente até o foco sair ou o usuário pressionar F5. Ctrl+Shift+I lê o estado detalhado (descartes por causa, taxa média e volume) de qualquer lugar.
6. **Anúncios só em transições.** Iniciada, pausada, retomada, parada e falhou são anunciadas uma vez cada. "Iniciando" e "parando" não são anunciados. O primeiro descarte de cada captura gera um anúncio importante. A contagem de pacotes nunca é anunciada sozinha.
7. **Comandos sempre habilitados, com explicação.** Os comandos de captura não são desabilitados. Quando não podem agir, explicam por voz ("Nenhuma captura em andamento", "Já existe uma captura em andamento. Pare-a com Ctrl+Shift+E…"). Um atalho desabilitado não produz resposta alguma, o que é confuso para quem não vê o menu.
8. **Anúncios a partir da janela ativa.** `AnnouncementService` emite o evento de notificação UIA a partir da janela ativa (por exemplo, o diálogo de interfaces), para que o leitor de tela não o descarte por vir de uma janela em segundo plano.
9. **Diálogo de interfaces.** O estado do driver fica em um campo somente leitura alcançável por Tab, junto com o aviso de autorização. Os campos têm rótulos com tecla de acesso, e Enter na lista inicia a captura. Erros (driver ausente, sem permissão, filtro inválido) movem o foco para o campo a corrigir e são anunciados.

## Consequências

- O teste FlaUI `ReplayTests` verifica, na aplicação real, que a lista cresce durante a reprodução sem mover o foco e a seleção, e que as setas continuam navegando.
- O limite de 2 000 linhas por atualização equivale a cerca de 8 000 linhas por segundo. Acima disso a lista acompanha com atraso, sem bloquear a interface; o armazenamento e os contadores não atrasam.
- O plano B de R1 (lista congelada durante a captura) não foi necessário na parte automatizada. Ele continua disponível caso o roteiro manual com NVDA mostre problemas.
