using System.Runtime.ExceptionServices;
using System.Windows.Threading;

namespace NetworkAnalyzer.Accessibility.Tests.InProcess;

/// <summary>Executa código WPF em uma thread STA dedicada, propagando exceções para o teste.</summary>
internal static class StaRunner
{
    public static void Run(Action action)
    {
        ExceptionDispatchInfo? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                action();
            }
            catch (Exception ex)
            {
                failure = ExceptionDispatchInfo.Capture(ex);
            }
            finally
            {
                Dispatcher.CurrentDispatcher.InvokeShutdown();
            }
        });

        thread.SetApartmentState(ApartmentState.STA);
        thread.IsBackground = true;
        thread.Start();
        if (!thread.Join(TimeSpan.FromMinutes(1)))
        {
            throw new TimeoutException("O teste em thread STA excedeu o tempo limite.");
        }

        failure?.Throw();
    }

    /// <summary>Processa a fila do dispatcher até o nível de prioridade informado (layout, renderização etc.).</summary>
    public static void DoEvents(DispatcherPriority priority = DispatcherPriority.ApplicationIdle) =>
        Dispatcher.CurrentDispatcher.Invoke(() => { }, priority);
}
