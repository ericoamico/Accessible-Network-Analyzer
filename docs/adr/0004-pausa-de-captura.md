# ADR-0004: Semântica de "pausar captura"

- **Estado:** Aceita (2026-12-16, decisão D5)

## Contexto

O libpcap não tem pausa nativa. Parar a leitura e manter o *handle* aberto faz o *buffer* do kernel encher. Ao retomar, chegam pacotes antigos e descartes difíceis de explicar ao usuário.

## Decisão

Ao pausar, a interface continua aberta e a leitura continua, mas os pacotes são **descartados na fronteira de ingestão** e contados em `CaptureStatistics.IgnoredWhilePaused`.

## Consequências

- A retomada é instantânea e previsível.
- O usuário pode consultar exatamente quantos pacotes foram ignorados durante a pausa.
- Há consumo de CPU durante a pausa, aceitável para o caso de uso.
