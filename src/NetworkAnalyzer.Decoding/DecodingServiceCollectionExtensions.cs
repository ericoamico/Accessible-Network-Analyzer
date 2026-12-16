using Microsoft.Extensions.DependencyInjection;
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Decoding.Engine;

namespace NetworkAnalyzer.Decoding;

public static class DecodingServiceCollectionExtensions
{
    /// <summary>Registra o motor de dissecação gerenciado com todos os protocolos embutidos.</summary>
    public static IServiceCollection AddDecoding(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddSingleton(_ => DissectorRegistry.CreateDefault());
        services.AddSingleton<IFieldRegistry>(sp => sp.GetRequiredService<DissectorRegistry>());
        services.AddSingleton<PacketDissector>();
        services.AddSingleton<IPacketDissector>(sp => sp.GetRequiredService<PacketDissector>());
        return services;
    }
}
