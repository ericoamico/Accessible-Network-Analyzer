# ADR-0011: Distribuição e atualização automática

- **Estado:** Aceita (2026-12-18). Antecipa parte da Etapa 7 (distribuição), a pedido do usuário.

## Contexto

O usuário quis uma release já na Etapa 4, com um atualizador automático. Requisitos do projeto que se aplicam:

- Não pedir privilégios de administrador sem necessidade.
- Não roubar o foco nem anunciar demais.
- Explicar os erros.

O Npcap continua sendo um requisito para captura ao vivo.

## Decisão

1. **Pacote:** `.zip` autocontido para Windows x64 (inclui o runtime do .NET), gerado pelo workflow `.github/workflows/release.yml` ao enviar uma tag `vMAJOR.MINOR.PATCH[-prévia]` ou ao dispará-lo pela aba Actions informando a versão (nesse caso, o próprio workflow cria a tag no commit testado).
   - O workflow roda os testes (exceto os FlaUI, que já rodam no CI), publica com `-p:Version=<tag>` e `-p:ReleaseChannel=github`, e anexa o pacote e o arquivo `.sha256` à release.
   - Tags com sufixo viram pré-lançamentos.
   - Sem instalador e sem MSIX por enquanto: basta extrair o pacote em uma pasta do usuário.
2. **O Npcap não vai no pacote.** A licença gratuita do Npcap não permite redistribuir o instalador. A aplicação já detecta a ausência dele e indica o download oficial, e as notas da release também explicam.
3. **Só cópias de release se atualizam sozinhas.** O metadado `ReleaseChannel` só é gravado no executável pelo workflow. Uma compilação local pode procurar versões novas, mas, se houver uma, só explica como atualizar pelo repositório.
4. **Verificação:** a API pública de releases do GitHub, sem token, inclui pré-lançamentos.
   - **Automática:** só em cópias de release, no máximo uma vez a cada 20 horas, em segundo plano. Se houver versão nova, faz um único anúncio, sem janela e sem foco. Falhas vão só para o log.
   - **Manual:** Ajuda > Verificar atualizações.
5. **Instalação, só depois de confirmar:**
   - A confirmação mostra a versão, as novidades e o aviso de que os pacotes da sessão serão descartados.
   - O pacote só é aceito se vier de endereços HTTPS do GitHub, se o SHA-256 publicado conferir e se contiver o executável. Senão nada muda e o erro é explicado.
   - Um script do PowerShell 5.1 (presente em todo Windows 10/11) espera a aplicação fechar e copia os arquivos novos por cima com o `robocopy` (`/E`, com novas tentativas, sem `/MIR`: nada da pasta é apagado). Depois reabre a aplicação.
   - O resultado fica em `%LOCALAPPDATA%\AccessibleNetworkAnalyzer\updates\last-install.json` e é anunciado uma vez na próxima abertura.
6. **Sem elevação:** se a pasta da aplicação não aceita gravação (por exemplo, `Arquivos de Programas`), a aplicação explica e sugere mover a pasta. Ela nunca pede privilégios de administrador.

## Alternativas consideradas

- **Squirrel/Velopack ou MSIX com App Installer:** atualizações mais robustas (versões lado a lado, *rollback*), mas acrescentam dependências e assinatura de código. Ficam para a Etapa 7.
- **Baixar e executar o instalador do Npcap automaticamente:** exigiria elevação e dependeria de um endereço de download que não é garantido. A licença também não permite empacotá-lo.

## Consequências

- O SHA-256 protege contra pacote corrompido ou trocado no caminho, não contra uma conta do GitHub comprometida. A assinatura de código fica para a Etapa 7.
- Se a cópia falhar no meio (por exemplo, por um antivírus bloqueando um arquivo), a pasta pode ficar com arquivos de duas versões. O resultado é anunciado e baixar a versão de novo resolve. Versões lado a lado (Etapa 7) eliminariam esse risco.
- Testes: `SemanticVersionTests` (Core); `GitHubUpdateServiceTests` (escolha da release, erros HTTP, SHA-256, extração, script e resultado); `UpdateCommandTests` (anúncio único, confirmação, download, fechamento, bloqueios).
