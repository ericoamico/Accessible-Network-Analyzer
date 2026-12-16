using Microsoft.Extensions.Logging;
using NetworkAnalyzer.Core.Common;
using Serilog;
using Serilog.Events;

namespace NetworkAnalyzer.Infrastructure.Logging;

public static class LoggingConfiguration
{
    public const string LogFilePrefix = "network-analyzer-";

    /// <summary>
    /// Configura logging em arquivo rotativo diário em <see cref="IApplicationPaths.LogsDirectory"/>,
    /// mantendo os últimos <paramref name="retainedFileCount"/> arquivos.
    /// </summary>
    /// <remarks>
    /// Política de privacidade: o código da aplicação nunca registra conteúdo (payload) de pacotes, apenas
    /// metadados operacionais (estado de captura, contagens, erros).
    /// </remarks>
    public static ILoggingBuilder AddApplicationLogging(
        this ILoggingBuilder builder,
        IApplicationPaths paths,
        LogLevel minimumLevel = LogLevel.Information,
        int retainedFileCount = 14)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(paths);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(retainedFileCount);

        Directory.CreateDirectory(paths.LogsDirectory);
        var serilog = new LoggerConfiguration()
            .MinimumLevel.Is(ToSerilogLevel(minimumLevel))
            .Enrich.FromLogContext()
            .WriteTo.File(
                Path.Combine(paths.LogsDirectory, LogFilePrefix + ".log"),
                rollingInterval: RollingInterval.Day,
                retainedFileCountLimit: retainedFileCount,
                fileSizeLimitBytes: 20 * 1024 * 1024,
                rollOnFileSizeLimit: true,
                shared: false,
                outputTemplate: "{Timestamp:yyyy-MM-dd HH:mm:ss.fff zzz} [{Level:u3}] {SourceContext}: {Message:lj}{NewLine}{Exception}",
                formatProvider: System.Globalization.CultureInfo.InvariantCulture)
            .CreateLogger();

        builder.SetMinimumLevel(minimumLevel);
        builder.AddSerilog(serilog, dispose: true);
        return builder;
    }

    internal static LogEventLevel ToSerilogLevel(LogLevel level) => level switch
    {
        LogLevel.Trace => LogEventLevel.Verbose,
        LogLevel.Debug => LogEventLevel.Debug,
        LogLevel.Information => LogEventLevel.Information,
        LogLevel.Warning => LogEventLevel.Warning,
        LogLevel.Error => LogEventLevel.Error,
        LogLevel.Critical => LogEventLevel.Fatal,
        _ => LogEventLevel.Fatal,
    };
}
