using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Core.Storage;
using NetworkAnalyzer.Storage.Formats;

namespace NetworkAnalyzer.Capture.Tests.LibPcap;

/// <summary>
/// Testes com a biblioteca de captura real. São ignorados quando o libpcap/Npcap não está instalado ou o processo
/// não tem permissão de captura (situação comum em CI).
/// </summary>
[Trait("Category", "Integration")]
public class LiveCaptureIntegrationTests
{
    private static ServiceProvider BuildServices() =>
        new ServiceCollection()
            .AddSingleton<ILoggerFactory>(NullLoggerFactory.Instance)
            .AddSingleton(typeof(ILogger<>), typeof(NullLogger<>))
            .AddSingleton<ICaptureFileReader, CaptureFileReader>()
            .AddCapture()
            .BuildServiceProvider();

    private static void SkipUnlessAvailable(ICaptureDeviceProvider provider)
    {
        var status = provider.GetEnvironmentStatus();
        Assert.SkipUnless(status.CanCapture, $"Captura indisponível: {status.Message}");
    }

    [Fact]
    public async Task Interfaces_CanBeListedWithoutPrivileges()
    {
        await using var services = BuildServices();
        var provider = services.GetRequiredService<ICaptureDeviceProvider>();
        SkipUnlessAvailable(provider);

        var interfaces = await provider.GetInterfacesAsync(TestContext.Current.CancellationToken);

        Assert.All(interfaces, i => Assert.False(string.IsNullOrWhiteSpace(i.FriendlyName)));
    }

    [Fact]
    public async Task FilterValidator_UsesLibpcapCompiler()
    {
        await using var services = BuildServices();
        SkipUnlessAvailable(services.GetRequiredService<ICaptureDeviceProvider>());
        var validator = services.GetRequiredService<ICaptureFilterValidator>();

        Assert.True(validator.Validate("tcp port 443 and host 10.0.0.1", LinkType.Ethernet).IsValid);
        Assert.True(validator.Validate("", LinkType.Ethernet).IsValid);
        var invalid = validator.Validate("tcp port abacaxi", LinkType.Ethernet);
        Assert.False(invalid.IsValid);
        Assert.Contains("Filtro de captura inválido", invalid.Diagnostics[0].Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Loopback_CapturesUdpDatagrams()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var services = BuildServices();
        var provider = services.GetRequiredService<ICaptureDeviceProvider>();
        SkipUnlessAvailable(provider);
        var loopback = (await provider.GetInterfacesAsync(ct)).FirstOrDefault(i => i.IsLoopback && i.IsUp);
        Assert.SkipWhen(loopback is null, "Nenhuma interface de loopback ativa.");

        using var receiver = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var port = ((IPEndPoint)receiver.Client.LocalEndPoint!).Port;
        var options = new CaptureOptions
        {
            InterfaceId = loopback!.Id,
            DisplayName = loopback.FriendlyName,
            CaptureFilter = $"udp and dst port {port}",
            Promiscuous = false,
        };
        await using var session = services.GetRequiredService<ICaptureSessionFactory>().Create(options);
        try
        {
            await session.StartAsync(ct);
        }
        catch (CaptureException ex) when (ex.Error.Kind is CaptureErrorKind.InsufficientPrivileges or CaptureErrorKind.InterfaceUnavailable)
        {
            Assert.Skip($"Sem permissão para capturar: {ex.Error.Describe()}");
        }

        Assert.Equal(loopback.FriendlyName, session.SourceName);
        using var sender = new UdpClient();
        var payload = "accessible-network-analyzer"u8.ToArray();
        var received = new List<RawFrame>();
        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (received.Count < 3 && DateTime.UtcNow < deadline)
        {
            await sender.SendAsync(payload, new IPEndPoint(IPAddress.Loopback, port), ct);
            await Task.Delay(50, ct);
            while (session.Frames.TryRead(out var frame))
            {
                received.Add(frame);
            }
        }

        await session.StopAsync(ct);
        try
        {
            Assert.True(received.Count >= 3, $"Esperados ao menos 3 pacotes, recebidos {received.Count}.");
            Assert.All(received, f => Assert.True(f.CapturedLength >= payload.Length));
            Assert.All(received, f => Assert.True(f.Timestamp.ToDateTimeOffset() > DateTimeOffset.UtcNow.AddMinutes(-5)));
            Assert.Equal(CaptureState.Stopped, session.State);
            Assert.True(session.GetStatistics().PacketsReceived >= received.Count);
        }
        finally
        {
            received.ForEach(f => f.Dispose());
        }
    }
}
