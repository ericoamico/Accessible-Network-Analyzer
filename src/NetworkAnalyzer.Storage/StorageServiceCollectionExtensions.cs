using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using NetworkAnalyzer.Core.Common;
using NetworkAnalyzer.Core.Storage;
using NetworkAnalyzer.Storage.Formats;
using NetworkAnalyzer.Storage.PacketStore;
using NetworkAnalyzer.Storage.Settings;

namespace NetworkAnalyzer.Storage;

public static class StorageServiceCollectionExtensions
{
    /// <summary>
    /// Registra configurações, leitura de arquivos de captura e armazenamento de pacotes
    /// (requer <see cref="IApplicationPaths"/> e <see cref="ITemporaryStorage"/>).
    /// </summary>
    public static IServiceCollection AddStorage(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddSingleton<ISettingsStore>(provider => new SqliteSettingsStore(
            provider.GetRequiredService<IApplicationPaths>().SettingsDatabasePath,
            provider.GetRequiredService<ILogger<SqliteSettingsStore>>()));
        services.AddSingleton<ICaptureFileReader, CaptureFileReader>();
        services.AddSingleton<IPacketStoreFactory, SpillPacketStoreFactory>();
        return services;
    }
}
