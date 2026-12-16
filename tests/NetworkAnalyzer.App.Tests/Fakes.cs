using NetworkAnalyzer.App.Services;
using NetworkAnalyzer.Core.Accessibility;
using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Filtering;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Core.Storage;
using NetworkAnalyzer.Core.Workspace;

namespace NetworkAnalyzer.App.Tests;

internal sealed class RecordingDialogs : IDialogService
{
    public IReadOnlyList<ShortcutRow>? Shortcuts { get; private set; }

    public string? AboutMessage { get; private set; }

    public List<string> Errors { get; } = [];

    public List<string> Confirmations { get; } = [];

    public bool ConfirmAnswer { get; set; } = true;

    public Queue<CaptureOptions?> InterfaceChoices { get; } = new();

    public List<CaptureOptions?> InterfacePrompts { get; } = [];

    public void ShowShortcuts(IReadOnlyList<ShortcutRow> rows) => Shortcuts = rows;

    public void ShowAbout(string title, string message) => AboutMessage = message;

    public void ShowError(string title, string message) => Errors.Add(message);

    public bool Confirm(string title, string message)
    {
        Confirmations.Add(message);
        return ConfirmAnswer;
    }

    public CaptureOptions? ChooseCaptureInterface(CaptureOptions? previous)
    {
        InterfacePrompts.Add(previous);
        return InterfaceChoices.Count > 0 ? InterfaceChoices.Dequeue() : null;
    }
}

internal sealed class RecordingAnnouncer : IAnnouncementService
{
    public List<(string Message, AnnouncementImportance Importance)> Messages { get; } = [];

    public AnnouncementVerbosity Verbosity { get; set; } = AnnouncementVerbosity.Essential;

    public void Announce(string message, AnnouncementImportance importance = AnnouncementImportance.Normal, string? category = null) =>
        Messages.Add((message, importance));
}

/// <summary>Agendador manual: as ações postadas só executam quando o teste chama <see cref="RunAll"/>.</summary>
internal sealed class ManualScheduler : IUiScheduler
{
    private readonly Queue<Action> _queue = new();

    public int Pending => _queue.Count;

    public void Post(Action action) => _queue.Enqueue(action);

    /// <summary>Executa apenas as ações já enfileiradas; as que elas postarem ficam para a próxima chamada.</summary>
    public void RunPending()
    {
        var count = _queue.Count;
        for (var i = 0; i < count; i++)
        {
            _queue.Dequeue()();
        }
    }

    public int RunAll()
    {
        var count = 0;
        while (_queue.TryDequeue(out var action))
        {
            action();
            count++;
        }

        return count;
    }
}

internal sealed class FakePacketStore(long count) : IPacketStore
{
    public long Count { get; set; } = count;

    public PacketRecord GetRecord(long index)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(index, Count);
        return new PacketRecord(
            index + 1, 0, new PacketTimestamp(1_000_000_000 + (index * 1_500_000)), 60, index % 2 == 0 ? 60 : 1514,
            0, LinkType.Ethernet, 0, 0, 0, 0, PacketRecordFlags.None);
    }

    public int ReadFrame(long index, Span<byte> destination) => 0;

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}

internal sealed class FakeWorkspace : ICaptureWorkspace
{
    public WorkspaceSnapshot Current { get; set; } = WorkspaceSnapshot.Empty;

    public IPacketStore Packets { get; set; } = new FakePacketStore(0);

    public List<CaptureOptions> LiveStarts { get; } = [];

    public List<ReplayOptions> ReplayStarts { get; } = [];

    public Exception? StartFailure { get; set; }

    public int Pauses { get; private set; }

    public int Resumes { get; private set; }

    public int Stops { get; private set; }

    public event EventHandler<WorkspaceSnapshot>? SnapshotPublished;

    public Task StartLiveCaptureAsync(CaptureOptions options, CancellationToken cancellationToken)
    {
        if (StartFailure is not null)
        {
            throw StartFailure;
        }

        LiveStarts.Add(options);
        return Task.CompletedTask;
    }

    public Task StartReplayAsync(ReplayOptions options, CancellationToken cancellationToken)
    {
        if (StartFailure is not null)
        {
            throw StartFailure;
        }

        ReplayStarts.Add(options);
        return Task.CompletedTask;
    }

    public void PauseCapture() => Pauses++;

    public void ResumeCapture() => Resumes++;

    public Task StopCaptureAsync(CancellationToken cancellationToken)
    {
        Stops++;
        return Task.CompletedTask;
    }

    public void Publish(WorkspaceSnapshot snapshot)
    {
        Current = snapshot;
        SnapshotPublished?.Invoke(this, snapshot);
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    public static WorkspaceSnapshot Snapshot(
        CaptureState state,
        long packets = 0,
        int generation = 1,
        WorkspaceSource source = WorkspaceSource.LiveCapture,
        CaptureStatistics? stats = null,
        CaptureError? error = null) =>
        new(generation, source, source == WorkspaceSource.Replay ? "exemplo.pcapng" : "Ethernet", state, packets,
            stats ?? CaptureStatistics.Empty with { PacketsReceived = packets }, error);
}

internal sealed class FakeDeviceProvider : ICaptureDeviceProvider
{
    public CaptureEnvironmentStatus Status { get; set; } =
        new(CaptureDriverState.Available, "Npcap version 1.80", "Driver de captura disponível: Npcap version 1.80.", null);

    public List<NetworkInterfaceInfo> Interfaces { get; } = [];

    public CaptureException? Failure { get; set; }

    public CaptureEnvironmentStatus GetEnvironmentStatus() => Status;

    public Task<IReadOnlyList<NetworkInterfaceInfo>> GetInterfacesAsync(CancellationToken cancellationToken) =>
        Failure is not null ? Task.FromException<IReadOnlyList<NetworkInterfaceInfo>>(Failure) : Task.FromResult<IReadOnlyList<NetworkInterfaceInfo>>(Interfaces);
}

internal sealed class FakeFilterValidator : ICaptureFilterValidator
{
    public List<(string Expression, LinkType LinkType)> Calls { get; } = [];

    public FilterValidationResult Validate(string expression, LinkType linkType)
    {
        Calls.Add((expression, linkType));
        return expression.Contains("inválido", StringComparison.Ordinal)
            ? FilterValidationResult.Invalid("Filtro de captura inválido: syntax error.")
            : FilterValidationResult.Valid;
    }
}

internal sealed class RecordingLinks : IExternalLinkService
{
    public List<Uri> Opened { get; } = [];

    public bool Result { get; set; } = true;

    public bool Open(Uri address)
    {
        Opened.Add(address);
        return Result;
    }
}
