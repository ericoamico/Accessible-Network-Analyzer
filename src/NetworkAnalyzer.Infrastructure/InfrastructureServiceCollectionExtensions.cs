using Microsoft.Extensions.DependencyInjection;
using NetworkAnalyzer.Core.Common;
using NetworkAnalyzer.Core.Updates;
using NetworkAnalyzer.Core.Workspace;
using NetworkAnalyzer.Infrastructure.Platform;
using NetworkAnalyzer.Infrastructure.Updates;
using NetworkAnalyzer.Infrastructure.Workspace;

namespace NetworkAnalyzer.Infrastructure;

public static class InfrastructureServiceCollectionExtensions
{
    /// <summary>Registra caminhos da aplicação, armazenamento temporário de sessão e relógio.</summary>
    public static IServiceCollection AddInfrastructure(this IServiceCollection services, IApplicationPaths paths)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(paths);
        services.AddSingleton(paths);
        services.AddSingleton<ITemporaryStorage, TemporaryStorage>();
        services.AddSingleton(TimeProvider.System);
        return services;
    }

    /// <summary>
    /// Registra a área de trabalho de captura. Requer <see cref="Core.Capture.ICaptureSessionFactory"/> e
    /// <see cref="Core.Storage.IPacketStoreFactory"/>, fornecidos pelos módulos de captura e armazenamento.
    /// </summary>
    public static IServiceCollection AddCaptureWorkspace(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddSingleton<ICaptureWorkspace, CaptureWorkspace>();
        return services;
    }

    /// <summary>Registra o atualizador baseado nas releases do GitHub.</summary>
    public static IServiceCollection AddUpdates(this IServiceCollection services, UpdateOptions options)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);
        services.AddSingleton(options);
        services.AddSingleton<IUpdateService, GitHubUpdateService>();
        return services;
    }
}
