using System.Windows.Threading;

namespace NetworkAnalyzer.App.Services;

/// <summary>Agenda trabalho na thread da interface. Abstraído para que os ViewModels sejam testáveis sem dispatcher.</summary>
public interface IUiScheduler
{
    /// <summary>Executa a ação na thread da interface, com prioridade inferior à entrada do usuário.</summary>
    void Post(Action action);
}

public sealed class DispatcherUiScheduler(Dispatcher dispatcher) : IUiScheduler
{
    public void Post(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);

        // Background: teclado e leitor de tela continuam sendo atendidos antes das atualizações da captura.
        dispatcher.InvokeAsync(action, DispatcherPriority.Background);
    }
}
