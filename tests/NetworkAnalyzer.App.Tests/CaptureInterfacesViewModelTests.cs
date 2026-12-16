using System.Net;
using Microsoft.Extensions.Logging.Abstractions;
using NetworkAnalyzer.App.ViewModels;
using NetworkAnalyzer.Core.Accessibility;
using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.App.Tests;

public class CaptureInterfacesViewModelTests
{
    private readonly FakeDeviceProvider _devices = new();
    private readonly FakeFilterValidator _validator = new();
    private readonly RecordingLinks _links = new();
    private readonly RecordingAnnouncer _announcer = new();

    private CaptureInterfacesViewModel Create() =>
        new(_devices, _validator, _links, _announcer, NullLogger<CaptureInterfacesViewModel>.Instance);

    private static NetworkInterfaceInfo Interface(string id, string name, InterfaceCapabilities caps, LinkType? linkType = null, params string[] addresses) =>
        new(id, name, $"Adaptador {name}", linkType, addresses.Select(IPAddress.Parse).ToList(), null, caps);

    private const InterfaceCapabilities Connected = InterfaceCapabilities.Up | InterfaceCapabilities.Running;

    [Fact]
    public async Task Load_SelectsFirstConnectedNonLoopbackInterface()
    {
        _devices.Interfaces.Add(Interface("lo", "Loopback", Connected | InterfaceCapabilities.Loopback));
        _devices.Interfaces.Add(Interface("off", "Ethernet 2", InterfaceCapabilities.None));
        _devices.Interfaces.Add(Interface("wifi", "Wi-Fi", Connected | InterfaceCapabilities.Wireless, null, "192.168.0.10"));
        var vm = Create();

        await vm.LoadAsync(null);

        Assert.Equal(3, vm.Interfaces.Count);
        Assert.Equal("wifi", vm.SelectedInterface?.Id);
        Assert.Equal("Wi-Fi, Conectada, sem fio, 192.168.0.10", vm.SelectedInterface?.AutomationName);
        Assert.Equal("Desativada", vm.Interfaces[1].State);
        Assert.True(vm.CanCapture);
        Assert.Contains(CaptureInterfacesViewModel.AuthorizationNotice, vm.EnvironmentMessage, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Load_RestoresPreviousOptions()
    {
        _devices.Interfaces.Add(Interface("a", "Ethernet", Connected));
        _devices.Interfaces.Add(Interface("b", "Wi-Fi", Connected));
        var vm = Create();

        await vm.LoadAsync(new CaptureOptions { InterfaceId = "b", CaptureFilter = "udp", Promiscuous = false, KernelBufferBytes = 16 * 1024 * 1024 });

        Assert.Equal("b", vm.SelectedInterface?.Id);
        Assert.Equal("udp", vm.CaptureFilter);
        Assert.False(vm.Promiscuous);
        Assert.Equal("16 MB", vm.SelectedBufferSize.Label);
    }

    [Fact]
    public async Task MissingDriver_ExplainsAndOffersDownload()
    {
        _devices.Status = new CaptureEnvironmentStatus(CaptureDriverState.NotInstalled, null, "O Npcap não está instalado.", "Instale o Npcap.");
        var vm = Create();
        CaptureInterfacesField? focused = null;
        vm.FocusRequested += (_, f) => focused = f;

        await vm.LoadAsync(null);
        vm.StartCommand.Execute(null);
        vm.OpenNpcapSiteCommand.Execute(null);

        Assert.False(vm.CanCapture);
        Assert.True(vm.IsDriverMissing);
        Assert.Equal("O Npcap não está instalado. Instale o Npcap.", vm.EnvironmentMessage);
        Assert.Empty(vm.Interfaces);
        Assert.Null(vm.Result);
        Assert.Equal(CaptureInterfacesField.Environment, focused);
        Assert.Equal([new Uri(CaptureEnvironmentStatus.NpcapDownloadUrl)], _links.Opened);
    }

    [Fact]
    public async Task RequiresElevation_ListsInterfaces_ButDoesNotStart()
    {
        _devices.Status = new CaptureEnvironmentStatus(CaptureDriverState.RequiresElevation, "1.80", "Somente administradores.", "Execute como administrador.");
        _devices.Interfaces.Add(Interface("a", "Ethernet", Connected));
        var vm = Create();

        await vm.LoadAsync(null);
        vm.StartCommand.Execute(null);

        Assert.Single(vm.Interfaces);
        Assert.Null(vm.Result);
        Assert.Contains("administrador", vm.ErrorMessage, StringComparison.Ordinal);
        Assert.Contains(_announcer.Messages, m => m.Importance == AnnouncementImportance.Important);
    }

    [Fact]
    public async Task InvalidFilter_KeepsDialogOpen_AndFocusesTheFilter()
    {
        _devices.Interfaces.Add(Interface("a", "Ethernet", Connected, LinkType.Ethernet));
        var vm = Create();
        await vm.LoadAsync(null);
        CaptureInterfacesField? focused = null;
        var closed = false;
        vm.FocusRequested += (_, f) => focused = f;
        vm.CloseRequested += (_, _) => closed = true;

        vm.CaptureFilter = "filtro inválido";
        vm.StartCommand.Execute(null);

        Assert.False(closed);
        Assert.Equal(CaptureInterfacesField.Filter, focused);
        Assert.Equal("Filtro de captura inválido: syntax error.", vm.ErrorMessage);
        Assert.Equal(("filtro inválido", LinkType.Ethernet), _validator.Calls.Single());
    }

    [Fact]
    public async Task Start_ProducesOptions_AndCloses()
    {
        _devices.Interfaces.Add(Interface("eth0", "Ethernet", Connected));
        var vm = Create();
        await vm.LoadAsync(null);
        bool? confirmed = null;
        vm.CloseRequested += (_, c) => confirmed = c;

        vm.CaptureFilter = "  tcp port 443 ";
        vm.Promiscuous = false;
        vm.SelectedBufferSize = vm.BufferSizes[2];
        vm.StartCommand.Execute(null);

        Assert.True(confirmed);
        Assert.Equal("eth0", vm.Result?.InterfaceId);
        Assert.Equal("Ethernet", vm.Result?.DisplayName);
        Assert.Equal("tcp port 443", vm.Result?.CaptureFilter);
        Assert.False(vm.Result?.Promiscuous);
        Assert.Equal(16 * 1024 * 1024, vm.Result?.KernelBufferBytes);
        Assert.Null(vm.ErrorMessage);
    }

    [Fact]
    public async Task EmptyFilter_IsNotValidated_AndBecomesNull()
    {
        _devices.Interfaces.Add(Interface("eth0", "Ethernet", Connected));
        var vm = Create();
        await vm.LoadAsync(null);

        vm.StartCommand.Execute(null);

        Assert.Empty(_validator.Calls);
        Assert.Null(vm.Result?.CaptureFilter);
    }

    [Fact]
    public async Task ListingFailure_IsExplained()
    {
        _devices.Failure = new CaptureException(new CaptureError(CaptureErrorKind.CaptureDriverMissing, "Falha ao carregar o Npcap.", "Reinstale."));
        var vm = Create();

        await vm.LoadAsync(null);

        Assert.False(vm.CanCapture);
        Assert.Equal("Falha ao carregar o Npcap. Reinstale.", vm.EnvironmentMessage);
    }

    [Fact]
    public async Task NoInterfaces_IsExplained()
    {
        var vm = Create();

        await vm.LoadAsync(null);
        vm.StartCommand.Execute(null);

        Assert.Contains("Nenhuma interface de captura foi encontrada.", vm.EnvironmentMessage, StringComparison.Ordinal);
        Assert.Equal("Escolha uma interface na lista.", vm.ErrorMessage);
    }
}
