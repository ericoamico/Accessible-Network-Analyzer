using System.Globalization;
using Microsoft.Extensions.Logging.Abstractions;
using NetworkAnalyzer.App.ViewModels;
using NetworkAnalyzer.Core.Accessibility;
using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Updates;
using NetworkAnalyzer.Core.Workspace;

namespace NetworkAnalyzer.App.Tests;

/// <summary>Atualizações na janela principal: verificação automática discreta, confirmação, download e reinício.</summary>
public class UpdateCommandTests
{
    private static readonly CultureInfo PtBr = CultureInfo.GetCultureInfo("pt-BR");

    private readonly RecordingDialogs _dialogs = new();
    private readonly FakeWorkspace _workspace = new();
    private readonly RecordingAnnouncer _announcer = new();
    private readonly ManualScheduler _ui = new();
    private readonly RecordingClipboard _clipboard = new();
    private readonly RecordingSettings _settings = new();
    private readonly FakeUpdateService _updates = new();

    private MainWindowViewModel Create(long packets = 0)
    {
        var vm = new MainWindowViewModel(_dialogs, _workspace, _announcer, _ui, TestDecoding.Dissector, _clipboard,
            TestFiltering.Compiler, TestFiltering.Scanner, _settings, _updates, NullLogger<MainWindowViewModel>.Instance, PtBr);
        if (packets > 0)
        {
            _workspace.Packets = new FakePacketStore(packets);
            _workspace.Publish(FakeWorkspace.Snapshot(CaptureState.Stopped, packets));
            _ui.RunAll();
        }

        _announcer.Messages.Clear();
        return vm;
    }

    private string LastMessage => _announcer.Messages[^1].Message;

    [Fact]
    public async Task Startup_AnnouncesANewVersionOnce_WithoutOpeningDialogs()
    {
        var vm = Create();
        _updates.Available = FakeUpdateService.Release("0.5.0-preview.1");

        await vm.RunStartupUpdateTasksAsync();

        Assert.Equal("Nova versão 0.5.0-preview.1 disponível. Para instalar, use o menu Ajuda, Verificar atualizações.", Assert.Single(_announcer.Messages).Message);
        Assert.Empty(_dialogs.Confirmations);
        Assert.Empty(_updates.Downloads);
        Assert.NotNull(_settings.Get(MainWindowViewModel.LastUpdateCheckKey));

        // Logo depois, não verifica de novo (no máximo uma vez por período).
        await vm.RunStartupUpdateTasksAsync();
        Assert.Equal(1, _updates.Checks);
    }

    [Fact]
    public async Task Startup_IsSilent_WhenUpToDate_OrOffline_OrDevelopmentBuild_OrDisabled()
    {
        var vm = Create();
        await vm.RunStartupUpdateTasksAsync();
        Assert.Empty(_announcer.Messages);

        await _settings.RemoveAsync(MainWindowViewModel.LastUpdateCheckKey, TestContext.Current.CancellationToken);
        _updates.CheckFailure = new UpdateException("Sem internet.");
        await vm.RunStartupUpdateTasksAsync();
        Assert.Empty(_announcer.Messages);
        Assert.Empty(_dialogs.Errors);

        _updates.CheckFailure = null;
        _updates.Available = FakeUpdateService.Release("9.0.0");
        _updates.InstallBlocker = UpdateInstallBlocker.DevelopmentBuild;
        var checks = _updates.Checks;
        await vm.RunStartupUpdateTasksAsync();
        Assert.Equal(checks, _updates.Checks);

        _updates.InstallBlocker = UpdateInstallBlocker.None;
        await _settings.SetAsync(MainWindowViewModel.CheckUpdatesOnStartupKey, false, TestContext.Current.CancellationToken);
        await vm.RunStartupUpdateTasksAsync();
        Assert.Equal(checks, _updates.Checks);
        Assert.Empty(_announcer.Messages);
    }

    [Fact]
    public async Task Startup_AnnouncesTheResultOfTheLastInstall()
    {
        var vm = Create();
        _updates.LastInstall = new UpdateInstallResult("0.4.0-preview.1", true, null);
        await vm.RunStartupUpdateTasksAsync();
        Assert.Equal("Atualização concluída. Você está usando a versão 0.4.0-preview.1.", _announcer.Messages[0].Message);

        _announcer.Messages.Clear();
        _updates.LastInstall = new UpdateInstallResult("0.5.0", false, "A cópia dos arquivos falhou.");
        await vm.RunStartupUpdateTasksAsync();
        Assert.Equal("A atualização para a versão 0.5.0 não foi instalada. A cópia dos arquivos falhou.", _announcer.Messages[0].Message);
        Assert.Equal(AnnouncementImportance.Important, _announcer.Messages[0].Importance);
    }

    [Fact]
    public async Task Check_UpToDate_SaysSo()
    {
        var vm = Create();

        await vm.CheckForUpdatesCommand.ExecuteAsync(null);

        Assert.Equal(["Procurando atualizações…", "Você já usa a versão mais recente, 0.4.0-preview.1."], _announcer.Messages.Select(m => m.Message));
    }

    [Fact]
    public async Task Check_Failure_ShowsTheExplanation()
    {
        var vm = Create();
        _updates.CheckFailure = new UpdateException("O GitHub limitou temporariamente as consultas deste computador.");

        await vm.CheckForUpdatesCommand.ExecuteAsync(null);

        Assert.Equal(["O GitHub limitou temporariamente as consultas deste computador."], _dialogs.Errors);
    }

    [Fact]
    public async Task Install_AfterConfirmation_DownloadsLaunchesTheInstallerAndCloses()
    {
        var vm = Create(packets: 5);
        _updates.Available = FakeUpdateService.Release("0.5.0", notes: "Abrir e salvar arquivos.");
        var closed = false;
        vm.CloseRequested += (_, _) => closed = true;
        var statuses = new List<string>();
        vm.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(MainWindowViewModel.StatusMessage))
            {
                statuses.Add(vm.StatusMessage);
            }
        };

        var running = vm.CheckForUpdatesCommand.ExecuteAsync(null);
        _ui.RunAll();
        await running;

        var confirmation = Assert.Single(_dialogs.Confirmations);
        Assert.StartsWith("A versão 0.5.0 está disponível. Você usa a versão 0.4.0-preview.1.", confirmation, StringComparison.Ordinal);
        Assert.Contains("Novidades:\nAbrir e salvar arquivos.", confirmation, StringComparison.Ordinal);
        Assert.Contains("fechada e aberta de novo sozinha", confirmation, StringComparison.Ordinal);
        Assert.Contains("pacotes desta sessão serão descartados", confirmation, StringComparison.Ordinal);
        Assert.Equal("0.5.0", Assert.Single(_updates.Downloads).Version.ToString());
        Assert.Equal(Environment.ProcessId, Assert.Single(_updates.Launches).ProcessId);
        Assert.True(closed);
        Assert.Equal("Versão 0.5.0 baixada e conferida. A aplicação vai fechar e abrir de novo já atualizada.", LastMessage);
        Assert.DoesNotContain("Baixando atualização", vm.StatusMessage, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Install_Declined_ChangesNothing()
    {
        var vm = Create();
        _updates.Available = FakeUpdateService.Release("0.5.0");
        _dialogs.ConfirmAnswer = false;

        await vm.CheckForUpdatesCommand.ExecuteAsync(null);

        Assert.DoesNotContain("descartados", Assert.Single(_dialogs.Confirmations), StringComparison.Ordinal);
        Assert.Empty(_updates.Downloads);
        Assert.Equal("Atualização não instalada.", LastMessage);
    }

    [Fact]
    public async Task Install_DownloadFailure_ShowsTheErrorAndKeepsRunning()
    {
        var vm = Create();
        _updates.Available = FakeUpdateService.Release("0.5.0");
        _updates.DownloadFailure = new UpdateException("O pacote baixado está corrompido.");
        var closed = false;
        vm.CloseRequested += (_, _) => closed = true;

        await vm.CheckForUpdatesCommand.ExecuteAsync(null);

        Assert.Equal(["O pacote baixado está corrompido."], _dialogs.Errors);
        Assert.Empty(_updates.Launches);
        Assert.False(closed);
    }

    [Fact]
    public async Task Install_Blocked_ExplainsWhyAndShowsTheReleasePage()
    {
        var vm = Create();
        _updates.Available = FakeUpdateService.Release("0.5.0");
        _updates.InstallBlocker = UpdateInstallBlocker.InstallDirectoryNotWritable;

        await vm.CheckForUpdatesCommand.ExecuteAsync(null);

        var error = Assert.Single(_dialogs.Errors);
        Assert.Contains("C:\\Apps\\ANA", error, StringComparison.Ordinal);
        Assert.Contains("privilégios de administrador", error, StringComparison.Ordinal);
        Assert.Contains("https://github.com/dono/projeto/releases/tag/v0.5.0", error, StringComparison.Ordinal);
        Assert.Empty(_dialogs.Confirmations);
        Assert.Empty(_updates.Downloads);
    }
}
