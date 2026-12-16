using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NetworkAnalyzer.Capture.Environment;
using NetworkAnalyzer.Capture.LibPcap;
using NetworkAnalyzer.Capture.Sessions;
using NetworkAnalyzer.Core.Capture;

namespace NetworkAnalyzer.Capture;

public static class CaptureServiceCollectionExtensions
{
    /// <summary>
    /// Registra a captura ao vivo (SharpPcap/Npcap) e a reprodução de arquivos. Requer um <c>ICaptureFileReader</c>
    /// (fornecido pelo módulo de armazenamento) e um <see cref="TimeProvider"/>.
    /// </summary>
    public static IServiceCollection AddCapture(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton<CaptureEnvironmentProbe>();
        services.AddSingleton<ICaptureDeviceProvider, SharpPcapDeviceProvider>();
        services.AddSingleton<ICaptureFilterValidator, BpfFilterValidator>();
        services.AddSingleton<ICaptureSessionFactory, CaptureSessionFactory>();
        return services;
    }
}
