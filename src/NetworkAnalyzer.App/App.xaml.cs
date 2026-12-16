using System.Windows;
using System.Windows.Threading;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using NetworkAnalyzer.App.Views;
using NetworkAnalyzer.Core.Common;
using NetworkAnalyzer.Infrastructure.Platform;

namespace NetworkAnalyzer.App;

public partial class App : Application
{
    private ServiceProvider? _services;
    private ILogger<App>? _logger;
    private IApplicationPaths? _paths;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
        TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;

        try
        {
            _paths = ApplicationPaths.CreateDefault();
            _services = Bootstrapper.BuildServices(_paths);
            _logger = _services.GetRequiredService<ILogger<App>>();
            _logger.LogInformation("Aplicação iniciada. Versão {Version}.", ViewModels.MainWindowViewModel.Version);

            var window = _services.GetRequiredService<MainWindow>();
            MainWindow = window;
            window.Show();
        }
        catch (Exception ex)
        {
            _logger?.LogCritical(ex, "Falha na inicialização.");
            MessageBox.Show(
                $"Não foi possível iniciar o Accessible Network Analyzer.\n\n{ex.Message}",
                "Erro na inicialização",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            Shutdown(1);
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _logger?.LogInformation("Aplicação encerrada com código {ExitCode}.", e.ApplicationExitCode);
        _services?.Dispose();
        base.OnExit(e);
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        _logger?.LogError(e.Exception, "Exceção não tratada na thread da interface.");
        var logHint = _paths is null ? string.Empty : $"\n\nDetalhes técnicos foram registrados em:\n{_paths.LogsDirectory}";
        MessageBox.Show(
            $"Ocorreu um erro inesperado. A aplicação continuará em execução.\n\n{e.Exception.Message}{logHint}",
            "Erro inesperado",
            MessageBoxButton.OK,
            MessageBoxImage.Error);
        e.Handled = true;
    }

    private void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e) =>
        _logger?.LogCritical(e.ExceptionObject as Exception, "Exceção fatal não tratada (encerrando: {IsTerminating}).", e.IsTerminating);

    private void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        _logger?.LogError(e.Exception, "Exceção não observada em tarefa em segundo plano.");
        e.SetObserved();
    }
}
