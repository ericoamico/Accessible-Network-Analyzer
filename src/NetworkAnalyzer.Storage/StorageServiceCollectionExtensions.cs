using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using NetworkAnalyzer.Core.Common;
using NetworkAnalyzer.Core.Storage;
using NetworkAnalyzer.Storage.Settings;

namespace NetworkAnalyzer.Storage;

public static class StorageServiceCollectionExtensions
{
    /// <summary>Registra o armazenamento de configurações (requer <see cref="IApplicationPaths"/>).</summary>
    public static IServiceCollection AddStorage(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddSingleton<ISettingsStore>(provider => new SqliteSettingsStore(
            provider.GetRequiredService<IApplicationPaths>().SettingsDatabasePath,
            provider.GetRequiredService<ILogger<SqliteSettingsStore>>()));
        return services;
    }
}
