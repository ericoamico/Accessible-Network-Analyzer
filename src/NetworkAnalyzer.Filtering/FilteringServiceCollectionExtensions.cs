using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NetworkAnalyzer.Core.Filtering;

namespace NetworkAnalyzer.Filtering;

public static class FilteringServiceCollectionExtensions
{
    /// <summary>Registra o compilador de filtros de exibição. Requer <see cref="Core.Decoding.IFieldRegistry"/> e <see cref="Core.Decoding.IPacketDissector"/> registrados.</summary>
    public static IServiceCollection AddFiltering(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton<IDisplayFilterCompiler, DisplayFilterCompiler>();
        services.TryAddSingleton<IDisplayFilterScanner, Evaluation.DisplayFilterScanner>();
        return services;
    }
}
