using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using NetworkAnalyzer.Infrastructure.Logging;
using Serilog.Events;

namespace NetworkAnalyzer.Infrastructure.Tests;

public class LoggingConfigurationTests
{
    [Fact]
    public void AddApplicationLogging_WritesToLogsDirectory()
    {
        using var paths = new TestPaths();
        using (var provider = new ServiceCollection()
                   .AddLogging(b => b.AddApplicationLogging(paths.Paths))
                   .BuildServiceProvider())
        {
            var logger = provider.GetRequiredService<ILogger<LoggingConfigurationTests>>();
            logger.LogInformation("Mensagem de teste {Value}", 123);
            logger.LogDebug("Não deve aparecer");
        }

        var file = Assert.Single(Directory.GetFiles(paths.Paths.LogsDirectory, LoggingConfiguration.LogFilePrefix + "*.log"));
        var content = File.ReadAllText(file);
        Assert.Contains("Mensagem de teste 123", content, StringComparison.Ordinal);
        Assert.Contains("[INF]", content, StringComparison.Ordinal);
        Assert.DoesNotContain("Não deve aparecer", content, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(LogLevel.Trace, LogEventLevel.Verbose)]
    [InlineData(LogLevel.Information, LogEventLevel.Information)]
    [InlineData(LogLevel.Critical, LogEventLevel.Fatal)]
    public void ToSerilogLevel_MapsLevels(LogLevel level, LogEventLevel expected)
    {
        Assert.Equal(expected, LoggingConfiguration.ToSerilogLevel(level));
    }

    [Fact]
    public void AddInfrastructure_RegistersServices()
    {
        using var paths = new TestPaths();
        using var provider = new ServiceCollection()
            .AddLogging()
            .AddInfrastructure(paths.Paths)
            .BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true });

        var storage = provider.GetRequiredService<NetworkAnalyzer.Core.Common.ITemporaryStorage>();
        Assert.True(Directory.Exists(storage.SessionDirectory));
        Assert.Same(TimeProvider.System, provider.GetRequiredService<TimeProvider>());
    }
}
