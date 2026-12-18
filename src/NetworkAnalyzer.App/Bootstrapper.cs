using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using System.Reflection;
using System.Windows.Threading;
using NetworkAnalyzer.App.Accessibility;
using NetworkAnalyzer.App.Services;
using NetworkAnalyzer.App.ViewModels;
using NetworkAnalyzer.App.Views;
using NetworkAnalyzer.Core.Accessibility;
using NetworkAnalyzer.Capture;
using NetworkAnalyzer.Core.Common;
using NetworkAnalyzer.Core.Updates;
using NetworkAnalyzer.Decoding;
using NetworkAnalyzer.Filtering;
using NetworkAnalyzer.Infrastructure;
using NetworkAnalyzer.Infrastructure.Logging;
using NetworkAnalyzer.Infrastructure.Updates;
using NetworkAnalyzer.Storage;

namespace NetworkAnalyzer.App;

/// <summary>Raiz de composição: o único lugar que conhece as implementações concretas.</summary>
public static class Bootstrapper
{
    /// <summary>Repositório cujas releases trazem as atualizações.</summary>
    public const string UpdateRepositoryOwner = "ericoamico";

    public const string UpdateRepositoryName = "Accessible-Network-Analyzer";

    /// <summary>Valor do metadado <c>ReleaseChannel</c> gravado pelo workflow de release (ver o .csproj).</summary>
    public const string GitHubReleaseChannel = "github";

    /// <summary>Configuração do atualizador para esta cópia: versão, origem (release ou compilação local) e pasta.</summary>
    public static UpdateOptions CreateUpdateOptions()
    {
        var assembly = typeof(Bootstrapper).Assembly;
        var channel = assembly.GetCustomAttributes<AssemblyMetadataAttribute>().FirstOrDefault(a => a.Key == "ReleaseChannel")?.Value;
        return new UpdateOptions
        {
            RepositoryOwner = UpdateRepositoryOwner,
            RepositoryName = UpdateRepositoryName,
            CurrentVersion = SemanticVersion.TryParse(MainWindowViewModel.Version, out var version) ? version : SemanticVersion.Parse("0.0.0"),
            IsReleaseBuild = channel == GitHubReleaseChannel,
            InstallDirectory = AppContext.BaseDirectory,
        };
    }

    public static ServiceProvider BuildServices(IApplicationPaths paths, LogLevel minimumLogLevel = LogLevel.Information)
    {
        ArgumentNullException.ThrowIfNull(paths);
        var services = new ServiceCollection();

        services.AddLogging(logging =>
        {
            logging.AddApplicationLogging(paths, minimumLogLevel);
#if DEBUG
            logging.AddDebug();
#endif
        });

        services.AddInfrastructure(paths);
        services.AddStorage();
        services.AddCapture();
        services.AddDecoding();
        services.AddFiltering();
        services.AddCaptureWorkspace();
        services.AddUpdates(CreateUpdateOptions());

        services.AddSingleton<AnnouncementService>();
        services.AddSingleton<IAnnouncementService>(sp => sp.GetRequiredService<AnnouncementService>());
        services.AddSingleton<IDialogService, DialogService>();
        services.AddSingleton<IExternalLinkService, ExternalLinkService>();
        services.AddSingleton<IClipboardService, ClipboardService>();
        services.AddSingleton<IUiScheduler>(_ => new DispatcherUiScheduler(System.Windows.Application.Current?.Dispatcher ?? Dispatcher.CurrentDispatcher));
        services.AddTransient<CaptureInterfacesViewModel>();
        services.AddSingleton<Func<CaptureInterfacesViewModel>>(sp => sp.GetRequiredService<CaptureInterfacesViewModel>);
        services.AddSingleton<WindowPlacementService>();
        services.AddTransient<MainWindowViewModel>();
        services.AddTransient<MainWindow>();

        return services.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });
    }
}
