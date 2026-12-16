# ADR-0003: MVVM, logging e plataforma de testes

- **Estado:** Aceita (2026-12-16, decisões D3 e D4)

## Decisão

- **MVVM:** CommunityToolkit.Mvvm (`ObservableProperty`, `RelayCommand`).
- **Logging:** Microsoft.Extensions.Logging nas bibliotecas (apenas `Abstractions`) e Serilog com arquivo rotativo diário (14 arquivos, 20 MB cada) configurado em `NetworkAnalyzer.Infrastructure`. **Conteúdo de pacotes nunca é registrado.**
- **Testes:** xUnit v3 executado pela **Microsoft.Testing.Platform** (`global.json` → `"test": { "runner": "Microsoft.Testing.Platform" }`). No SDK .NET 10, o xUnit v3 4.x não aceita mais o modo VSTest. Por isso `Microsoft.NET.Test.Sdk` e `xunit.runner.visualstudio` não são necessários.
- **Testes de interface:** FlaUI.UIA3, que dirige a aplicação pelo UI Automation, o mesmo canal do NVDA e do Narrador.

## Consequências

- Os testes rodam com `dotnet test --project <projeto>`.
- Projetos `net10.0-windows` (App.Tests e Accessibility.Tests) compilam em Linux, mas só executam no Windows.
