using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Threading;
using Microsoft.Extensions.Logging;
using NetworkAnalyzer.Core.Accessibility;

namespace NetworkAnalyzer.App.Accessibility;

/// <summary>
/// Emite anúncios para leitores de tela por meio de eventos de notificação do UI Automation
/// (<see cref="AutomationPeer.RaiseNotificationEvent"/>), suportados por NVDA e Narrador, sem mover o foco.
/// </summary>
public sealed class AnnouncementService : IAnnouncementService
{
    private const string DefaultActivityId = "NetworkAnalyzer.Announcement";

    private readonly AnnouncementPolicy _policy;
    private readonly ILogger<AnnouncementService> _logger;
    private UIElement? _host;

    public AnnouncementService(TimeProvider timeProvider, ILogger<AnnouncementService> logger)
    {
        ArgumentNullException.ThrowIfNull(logger);
        _policy = new AnnouncementPolicy(timeProvider, TimeSpan.FromSeconds(5));
        _logger = logger;
    }

    public AnnouncementVerbosity Verbosity { get; set; } = AnnouncementVerbosity.Essential;

    /// <summary>Define o elemento (normalmente a janela principal) a partir do qual os eventos são emitidos.</summary>
    public void AttachTo(UIElement host)
    {
        ArgumentNullException.ThrowIfNull(host);
        _host = host;
    }

    public void Announce(string message, AnnouncementImportance importance = AnnouncementImportance.Normal, string? category = null)
    {
        if (string.IsNullOrWhiteSpace(message) || !_policy.ShouldAnnounce(Verbosity, importance, category))
        {
            return;
        }

        var host = _host;
        if (host is null)
        {
            _logger.LogDebug("Anúncio descartado antes da inicialização da janela: {Message}", message);
            return;
        }

        if (host.Dispatcher.CheckAccess())
        {
            Raise(host, message, importance, category);
        }
        else
        {
            host.Dispatcher.InvokeAsync(() => Raise(host, message, importance, category), DispatcherPriority.Background);
        }
    }

    private void Raise(UIElement host, string message, AnnouncementImportance importance, string? category)
    {
        // Emite a partir da janela ativa (p.ex. um diálogo aberto), para que o leitor de tela não ignore o evento
        // por vir de uma janela em segundo plano.
        if (Application.Current?.Windows.OfType<Window>().FirstOrDefault(w => w.IsActive) is { } active)
        {
            host = active;
        }

        var peer = UIElementAutomationPeer.FromElement(host) ?? UIElementAutomationPeer.CreatePeerForElement(host);
        if (peer is null)
        {
            _logger.LogWarning("Sem automation peer para emitir anúncio.");
            return;
        }

        var processing = importance switch
        {
            AnnouncementImportance.Important => AutomationNotificationProcessing.ImportantAll,
            AnnouncementImportance.Informational when category is not null => AutomationNotificationProcessing.MostRecent,
            _ => AutomationNotificationProcessing.All,
        };

        peer.RaiseNotificationEvent(
            AutomationNotificationKind.Other,
            processing,
            message,
            category is null ? DefaultActivityId : $"{DefaultActivityId}.{category}");
    }
}
