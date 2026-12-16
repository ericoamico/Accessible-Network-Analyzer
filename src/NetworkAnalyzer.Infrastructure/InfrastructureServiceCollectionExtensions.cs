using Microsoft.Extensions.DependencyInjection;
using NetworkAnalyzer.Core.Common;
using NetworkAnalyzer.Infrastructure.Platform;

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
}
