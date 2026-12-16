using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Extensions.Logging;
using NetworkAnalyzer.App.Services;
using NetworkAnalyzer.Core.Accessibility;
using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.App.ViewModels;

/// <summary>Campo do diálogo que deve receber o foco para corrigir um problema.</summary>
public enum CaptureInterfacesField
{
    Environment,
    Interfaces,
    Filter,
}

/// <summary>Opção de tamanho do buffer do driver.</summary>
public sealed record BufferSizeOption(string Label, int? Bytes)
{
    public override string ToString() => Label;
}

/// <summary>Linha da lista de interfaces.</summary>
public sealed record InterfaceRow(
    string Id,
    string Name,
    string State,
    string Addresses,
    string Description,
    LinkType? LinkType,
    bool IsUsable,
    bool IsLoopback)
{
    public string AutomationName => string.IsNullOrEmpty(Addresses) ? $"{Name}, {State}" : $"{Name}, {State}, {Addresses}";

    public static InterfaceRow From(NetworkInterfaceInfo info)
    {
        ArgumentNullException.ThrowIfNull(info);
        var running = info.Capabilities.HasFlag(InterfaceCapabilities.Running);
        var traits = new List<string>(3)
        {
            !info.IsUp ? "desativada" : running ? "conectada" : "ativa, sem conexão",
        };
        if (info.IsLoopback)
        {
            traits.Add("loopback");
        }

        if (info.Capabilities.HasFlag(InterfaceCapabilities.Wireless))
        {
            traits.Add("sem fio");
        }

        var state = string.Join(", ", traits);
        state = char.ToUpperInvariant(state[0]) + state[1..];
        var addresses = string.Join(", ", info.Addresses.Select(a => a.ToString()));
        return new InterfaceRow(info.Id, info.FriendlyName, state, addresses, info.Description, info.LinkType, info.IsUp, info.IsLoopback);
    }
}

public sealed partial class CaptureInterfacesViewModel : ObservableObject
{
    private readonly ICaptureDeviceProvider _devices;
    private readonly ICaptureFilterValidator _filterValidator;
    private readonly IExternalLinkService _links;
    private readonly IAnnouncementService _announcer;
    private readonly ILogger<CaptureInterfacesViewModel> _logger;
    private string? _preferredInterfaceId;

    [ObservableProperty]
    private InterfaceRow? _selectedInterface;

    [ObservableProperty]
    private string _environmentMessage = "Verificando o driver de captura…";

    [ObservableProperty]
    private bool _canCapture;

    [ObservableProperty]
    private bool _isDriverMissing;

    [ObservableProperty]
    private bool _promiscuous = true;

    [ObservableProperty]
    private string _captureFilter = string.Empty;

    [ObservableProperty]
    private BufferSizeOption _selectedBufferSize;

    [ObservableProperty]
    private string? _errorMessage;

    public CaptureInterfacesViewModel(
        ICaptureDeviceProvider devices,
        ICaptureFilterValidator filterValidator,
        IExternalLinkService links,
        IAnnouncementService announcer,
        ILogger<CaptureInterfacesViewModel> logger)
    {
        ArgumentNullException.ThrowIfNull(devices);
        ArgumentNullException.ThrowIfNull(filterValidator);
        ArgumentNullException.ThrowIfNull(links);
        ArgumentNullException.ThrowIfNull(announcer);
        ArgumentNullException.ThrowIfNull(logger);
        _devices = devices;
        _filterValidator = filterValidator;
        _links = links;
        _announcer = announcer;
        _logger = logger;
        _selectedBufferSize = BufferSizes[0];
    }

    public const string AuthorizationNotice = "Capture apenas tráfego de redes que você tem autorização para monitorar.";

    public ObservableCollection<InterfaceRow> Interfaces { get; } = [];

    public IReadOnlyList<BufferSizeOption> BufferSizes { get; } =
    [
        new("Padrão do driver", null),
        new("4 MB", 4 * 1024 * 1024),
        new("16 MB", 16 * 1024 * 1024),
        new("64 MB", 64 * 1024 * 1024),
    ];

    /// <summary>Opções escolhidas quando o diálogo é confirmado.</summary>
    public CaptureOptions? Result { get; private set; }

    /// <summary>Pede à View para fechar o diálogo (verdadeiro: confirmado).</summary>
    public event EventHandler<bool>? CloseRequested;

    /// <summary>Pede à View para mover o foco para o campo que precisa de atenção.</summary>
    public event EventHandler<CaptureInterfacesField>? FocusRequested;

    /// <summary>Preenche o diálogo com as opções anteriores e carrega as interfaces.</summary>
    public async Task LoadAsync(CaptureOptions? previous)
    {
        if (previous is not null)
        {
            _preferredInterfaceId = previous.InterfaceId;
            Promiscuous = previous.Promiscuous;
            CaptureFilter = previous.CaptureFilter ?? string.Empty;
            SelectedBufferSize = BufferSizes.FirstOrDefault(b => b.Bytes == previous.KernelBufferBytes) ?? BufferSizes[0];
        }

        await RefreshAsync();
    }

    [RelayCommand]
    private async Task RefreshAsync()
    {
        ErrorMessage = null;
        var preferred = SelectedInterface?.Id ?? _preferredInterfaceId;
        Interfaces.Clear();
        SelectedInterface = null;

        var status = await Task.Run(_devices.GetEnvironmentStatus);
        CanCapture = status.CanCapture;
        IsDriverMissing = status.State == CaptureDriverState.NotInstalled;
        var message = status.SuggestedAction is null ? status.Message : $"{status.Message} {status.SuggestedAction}";
        if (status.State is CaptureDriverState.NotInstalled or CaptureDriverState.UnsupportedPlatform)
        {
            EnvironmentMessage = message;
            return;
        }

        try
        {
            var interfaces = await _devices.GetInterfacesAsync(CancellationToken.None);
            foreach (var info in interfaces)
            {
                Interfaces.Add(InterfaceRow.From(info));
            }
        }
        catch (CaptureException ex)
        {
            _logger.LogWarning(ex, "Falha ao listar interfaces.");
            CanCapture = false;
            EnvironmentMessage = ex.Error.Describe();
            return;
        }

        SelectedInterface = Interfaces.FirstOrDefault(i => i.Id == preferred)
            ?? Interfaces.FirstOrDefault(i => i.IsUsable && !i.IsLoopback)
            ?? Interfaces.FirstOrDefault();

        EnvironmentMessage = Interfaces.Count == 0
            ? $"{message} Nenhuma interface de captura foi encontrada."
            : $"{message} {Interfaces.Count} interface(s) encontrada(s). {AuthorizationNotice}";
    }

    [RelayCommand]
    private void Start()
    {
        if (!CanCapture)
        {
            ReportError(EnvironmentMessage, CaptureInterfacesField.Environment);
            return;
        }

        if (SelectedInterface is not { } selected)
        {
            ReportError("Escolha uma interface na lista.", CaptureInterfacesField.Interfaces);
            return;
        }

        var filter = CaptureFilter.Trim();
        if (filter.Length > 0)
        {
            var validation = _filterValidator.Validate(filter, selected.LinkType ?? LinkType.Ethernet);
            if (!validation.IsValid)
            {
                ReportError(validation.Diagnostics.FirstOrDefault()?.Message ?? "Filtro de captura inválido.", CaptureInterfacesField.Filter);
                return;
            }
        }

        ErrorMessage = null;
        Result = new CaptureOptions
        {
            InterfaceId = selected.Id,
            DisplayName = selected.Name,
            CaptureFilter = filter.Length == 0 ? null : filter,
            Promiscuous = Promiscuous,
            KernelBufferBytes = SelectedBufferSize.Bytes,
        };
        CloseRequested?.Invoke(this, true);
    }

    [RelayCommand]
    private void OpenNpcapSite()
    {
        if (!_links.Open(new Uri(CaptureEnvironmentStatus.NpcapDownloadUrl)))
        {
            ReportError($"Não foi possível abrir o navegador. Acesse {CaptureEnvironmentStatus.NpcapDownloadUrl}.", CaptureInterfacesField.Environment);
        }
    }

    private void ReportError(string message, CaptureInterfacesField field)
    {
        ErrorMessage = message;
        FocusRequested?.Invoke(this, field);
        _announcer.Announce(message, AnnouncementImportance.Important);
    }
}
