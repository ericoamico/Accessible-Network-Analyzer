using NetworkAnalyzer.Core.Accessibility;

namespace NetworkAnalyzer.App.Accessibility;

/// <summary>
/// Regras que decidem se um anúncio deve ser emitido: filtragem por verbosidade e limitação de frequência
/// de anúncios informativos por categoria. Separado do serviço para ser testável sem UI Automation.
/// </summary>
public sealed class AnnouncementPolicy
{
    private readonly TimeProvider _timeProvider;
    private readonly Dictionary<string, long> _lastInformationalByCategory = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();

    public AnnouncementPolicy(TimeProvider timeProvider, TimeSpan informationalInterval)
    {
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentOutOfRangeException.ThrowIfLessThan(informationalInterval, TimeSpan.Zero);
        _timeProvider = timeProvider;
        InformationalInterval = informationalInterval;
    }

    /// <summary>Intervalo mínimo entre anúncios informativos da mesma categoria.</summary>
    public TimeSpan InformationalInterval { get; }

    public bool ShouldAnnounce(AnnouncementVerbosity verbosity, AnnouncementImportance importance, string? category)
    {
        var allowedByVerbosity = importance switch
        {
            AnnouncementImportance.Important => true,
            AnnouncementImportance.Normal => verbosity >= AnnouncementVerbosity.Essential,
            AnnouncementImportance.Informational => verbosity >= AnnouncementVerbosity.Detailed,
            _ => false,
        };

        if (!allowedByVerbosity)
        {
            return false;
        }

        if (importance != AnnouncementImportance.Informational)
        {
            return true;
        }

        var key = category ?? string.Empty;
        var now = _timeProvider.GetTimestamp();
        lock (_gate)
        {
            if (_lastInformationalByCategory.TryGetValue(key, out var last)
                && _timeProvider.GetElapsedTime(last, now) < InformationalInterval)
            {
                return false;
            }

            _lastInformationalByCategory[key] = now;
            return true;
        }
    }
}
