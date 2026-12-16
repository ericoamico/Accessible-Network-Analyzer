# ADR-0005: Fundação de acessibilidade da interface

- **Estado:** Aceita (2026-12-16)

## Decisão

1. **Somente controles nativos do WPF** nos painéis principais: `DataGrid` virtualizado para a lista de pacotes, `TreeView` para os detalhes e `TextBox` somente leitura para o hexadecimal e o status.
2. **Catálogo central de comandos** (`AppCommands` + `CommandCatalog`): menus, `KeyBinding`s, propriedades de automação (`Name`, `HelpText`, `AcceleratorKey`, `AutomationId`) e o diálogo de atalhos (F1) são gerados da mesma fonte.
3. **Navegação entre painéis** por F6/Shift+F6 (convenção do Windows) e Ctrl+1…4. O foco só é movido programaticamente em resposta a um comando do usuário (`PaneNavigator`).
4. **Anúncios** passam exclusivamente por `IAnnouncementService`, implementado com `AutomationPeer.RaiseNotificationEvent`, com filtragem por verbosidade e limitação de frequência por categoria (`AnnouncementPolicy`).
5. **Testes de acessibilidade em duas camadas:**
   - verificações estruturais no próprio processo (nomes, papéis, rótulos, ordem de tabulação, metadados de menu);
   - testes de ponta a ponta com teclado real via FlaUI (foco inicial, ciclo F6, atalhos diretos, diálogo e retorno do foco).

## Pendente de validação com leitores de tela reais

- Comportamento do `RaiseNotificationEvent` no NVDA e no Narrador. É o *spike* da Etapa 2; ainda não há anúncios disparados pela aplicação.
- Anúncio da lista vazia: o `DataGrid` vazio expõe o texto de ajuda "Nenhum pacote carregado.".

## Internacionalização (decisão D6)

Na Etapa 1 os textos estão em pt-BR diretamente no catálogo de comandos e no XAML. A extração para `.resx` (pt-BR padrão, en-US depois) fica para a Etapa 7. O catálogo central reduz o custo dessa extração.
