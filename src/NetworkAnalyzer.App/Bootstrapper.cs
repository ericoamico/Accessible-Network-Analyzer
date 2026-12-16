using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using NetworkAnalyzer.App.Accessibility;
using NetworkAnalyzer.App.Services;
using NetworkAnalyzer.App.ViewModels;
using NetworkAnalyzer.App.Views;
using NetworkAnalyzer.Core.Accessibility;
using NetworkAnalyzer.Core.Common;
using NetworkAnalyzer.Infrastructure;
using NetworkAnalyzer.Infrastructure.Logging;
using NetworkAnalyzer.Storage;

namespace NetworkAnalyzer.App;

/// <summary>Raiz de composição: o único lugar que conhece as implementações concretas.</summary>
public static class Bootstrapper
{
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

        services.AddSingleton<AnnouncementService>();
        services.AddSingleton<IAnnouncementService>(sp => sp.GetRequiredService<AnnouncementService>());
        services.AddSingleton<IDialogService, DialogService>();
        services.AddSingleton<WindowPlacementService>();
        services.AddTransient<MainWindowViewModel>();
        services.AddTransient<MainWindow>();

        return services.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });
    }
}
