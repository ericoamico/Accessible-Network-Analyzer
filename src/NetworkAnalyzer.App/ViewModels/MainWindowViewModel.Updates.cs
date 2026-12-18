using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Extensions.Logging;
using NetworkAnalyzer.Core.Accessibility;
using NetworkAnalyzer.Core.Common;
using NetworkAnalyzer.Core.Storage;
using NetworkAnalyzer.Core.Updates;

namespace NetworkAnalyzer.App.ViewModels;

/// <summary>
/// Atualizações: verificação automática no máximo uma vez por período (só em cópias de release), com um único
/// anúncio e sem abrir janelas; instalação só quando o usuário pede, depois de confirmar.
/// </summary>
public sealed partial class MainWindowViewModel
{
    public static readonly SettingKey<DateTimeOffset?> LastUpdateCheckKey = new("updates.last-check", null);

    public static readonly SettingKey<bool> CheckUpdatesOnStartupKey = new("updates.check-on-startup", true);

    internal static readonly TimeSpan AutomaticUpdateCheckInterval = TimeSpan.FromHours(20);

    internal const int MaxNotesLength = 1500;

    private bool _updateBusy;

    [ObservableProperty]
    private OperationProgress? _updateProgress;

    /// <summary>
    /// Chamado pela aplicação depois de mostrar a janela: anuncia o resultado da última instalação e, se for a hora,
    /// procura uma versão nova em segundo plano. Falhas da verificação automática só vão para o log.
    /// </summary>
    public async Task RunStartupUpdateTasksAsync()
    {
        if (_updates.ConsumeLastInstallResult() is { } installed)
        {
            if (installed.Succeeded)
            {
                _announcer.Announce($"Atualização concluída. Você está usando a versão {_updates.CurrentVersion}.");
            }
            else
            {
                _announcer.Announce(
                    $"A atualização para a versão {installed.Version} não foi instalada. {installed.Message}",
                    AnnouncementImportance.Important);
            }
        }

        if (_updates.InstallBlocker == UpdateInstallBlocker.DevelopmentBuild || !_settings.Get(CheckUpdatesOnStartupKey)
            || (_settings.Get(LastUpdateCheckKey) is { } last && DateTimeOffset.UtcNow - last < AutomaticUpdateCheckInterval)
            || _updateBusy)
        {
            return;
        }

        _updateBusy = true;
        try
        {
            var check = await _updates.CheckAsync(CancellationToken.None);
            RememberUpdateCheck();
            if (check.Available is { } release)
            {
                _announcer.Announce($"Nova versão {release.Version} disponível. Para instalar, use o menu Ajuda, Verificar atualizações.");
            }
        }
        catch (UpdateException ex)
        {
            _logger.LogInformation("Verificação automática de atualizações falhou: {Message}", ex.Message);
        }
        finally
        {
            _updateBusy = false;
        }
    }

    [RelayCommand]
    private async Task CheckForUpdatesAsync()
    {
        if (_updateBusy)
        {
            _announcer.Announce("A atualização já está em andamento.");
            return;
        }

        _updateBusy = true;
        try
        {
            await CheckAndInstallAsync();
        }
        finally
        {
            _updateBusy = false;
            UpdateProgress = null;
            RefreshStatus();
        }
    }

    private async Task CheckAndInstallAsync()
    {
        const string title = "Atualizações";
        _announcer.Announce("Procurando atualizações…");
        UpdateCheckResult check;
        try
        {
            check = await _updates.CheckAsync(CancellationToken.None);
        }
        catch (UpdateException ex)
        {
            _dialogs.ShowError(title, ex.Message);
            return;
        }

        RememberUpdateCheck();
        if (check.Available is not { } release)
        {
            _announcer.Announce($"Você já usa a versão mais recente, {check.CurrentVersion}.");
            return;
        }

        var blocker = _updates.InstallBlocker;
        if (blocker != UpdateInstallBlocker.None)
        {
            _dialogs.ShowError(title,
                $"A versão {release.Version} está disponível; você usa a {check.CurrentVersion}.\n\n" +
                $"{blocker.Describe(_updates.InstallDirectory)}\n\nPágina da versão: {release.PageUrl}");
            return;
        }

        if (!_dialogs.Confirm(title, ConfirmationMessage(release, check.CurrentVersion)))
        {
            _announcer.Announce("Atualização não instalada.");
            return;
        }

        _announcer.Announce($"Baixando a versão {release.Version}. O andamento aparece na barra de status.");
        PreparedUpdate prepared;
        try
        {
            var progress = new UiProgress(_ui, p =>
            {
                if (_updateBusy)
                {
                    UpdateProgress = p;
                    RefreshStatus();
                }
            });
            prepared = await _updates.DownloadAsync(release, progress, CancellationToken.None);
            _updates.LaunchInstaller(prepared, Environment.ProcessId);
        }
        catch (UpdateException ex)
        {
            _dialogs.ShowError(title, ex.Message);
            return;
        }

        _logger.LogInformation("Fechando para instalar a versão {Version}.", release.Version);
        _announcer.Announce($"Versão {release.Version} baixada e conferida. A aplicação vai fechar e abrir de novo já atualizada.", AnnouncementImportance.Important);
        CloseRequested?.Invoke(this, EventArgs.Empty);
    }

    private string ConfirmationMessage(UpdateRelease release, SemanticVersion current)
    {
        var notes = release.Notes.Length > MaxNotesLength ? release.Notes[..MaxNotesLength].TrimEnd() + "…" : release.Notes;
        var message = $"A versão {release.Version} está disponível. Você usa a versão {current}.";
        if (notes.Length > 0)
        {
            message += $"\n\nNovidades:\n{notes}";
        }

        message += "\n\nBaixar e instalar agora? A aplicação será fechada e aberta de novo sozinha quando terminar.";
        if (Packets.Store is { Count: > 0 })
        {
            message += " Os pacotes desta sessão serão descartados, porque salvar capturas ainda não é possível nesta versão.";
        }

        return message;
    }

    private void RememberUpdateCheck() => _ = PersistAsync();

    private async Task PersistAsync()
    {
        try
        {
            await _settings.SetAsync(LastUpdateCheckKey, DateTimeOffset.UtcNow);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _logger.LogWarning(ex, "Não foi possível registrar a data da verificação de atualizações.");
        }
    }

    private string UpdateStatusSuffix() =>
        UpdateProgress is { } progress
            ? $" Baixando atualização{(progress.Percent is { } p ? $" {p.ToString("N0", _culture)}%" : string.Empty)}."
            : string.Empty;
}
