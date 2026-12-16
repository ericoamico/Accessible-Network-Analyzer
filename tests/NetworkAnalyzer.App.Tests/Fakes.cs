using System.Buffers.Binary;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using NetworkAnalyzer.App.Services;
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Decoding.Engine;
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

    /// <summary>Respostas dos pedidos de texto, em ordem; nulo simula Cancelar.</summary>
    public Queue<string?> TextAnswers { get; } = new();

    public List<string> TextPrompts { get; } = [];

    public void ShowShortcuts(IReadOnlyList<ShortcutRow> rows) => Shortcuts = rows;

    public string? PromptText(string title, string label, string help, string initialValue)
    {
        TextPrompts.Add(title);
        return TextAnswers.Count > 0 ? TextAnswers.Dequeue() : null;
    }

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

internal sealed class RecordingClipboard : IClipboardService
{
    public List<string> Texts { get; } = [];

    public bool Available { get; set; } = true;

    public bool SetText(string text)
    {
        if (Available)
        {
            Texts.Add(text);
        }

        return Available;
    }
}

internal static class TestDecoding
{
    public static IPacketDissector Dissector { get; } = new PacketDissector(DissectorRegistry.CreateDefault(), NullLogger<PacketDissector>.Instance);
}

/// <summary>
/// Pacotes reais e determinísticos: o pacote de índice <c>i</c> é UDP de 10.0.0.(i+1) para 192.168.1.1;
/// a cada cinco (i % 5 == 4) é uma consulta DNS por "pacote{i}.exemplo". Pacotes de índice ímpar foram capturados
/// com snaplen (tamanho original 1514).
/// </summary>
internal static class TestPackets
{
    public static byte[] Bytes(long index)
    {
        var source = new byte[] { 10, 0, 0, (byte)((index % 250) + 1) };
        byte[] payload;
        int sourcePort;
        int destinationPort;
        if (index % 5 == 4)
        {
            var name = Encoding.ASCII.GetBytes($"pacote{index}");
            var domain = Encoding.ASCII.GetBytes("exemplo");
            payload = [0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, (byte)name.Length, .. name, (byte)domain.Length, .. domain, 0, 0, 1, 0, 1];
            sourcePort = 53000;
            destinationPort = 53;
        }
        else
        {
            payload = [1, 2, 3, 4];
            sourcePort = 1024 + (int)index;
            destinationPort = 9999;
        }

        var udp = new byte[8 + payload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(udp, (ushort)sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(2), (ushort)destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(4), (ushort)udp.Length);
        payload.CopyTo(udp, 8);

        var ip = new byte[20 + udp.Length];
        ip[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(ip.AsSpan(2), (ushort)ip.Length);
        ip[8] = 64;
        ip[9] = 17;
        source.CopyTo(ip, 12);
        new byte[] { 192, 168, 1, 1 }.CopyTo(ip, 16);
        udp.CopyTo(ip, 20);

        byte[] ethernet = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x08, 0x00, .. ip];
        return ethernet;
    }

    public static int OriginalLength(long index) => index % 2 == 0 ? Bytes(index).Length : 1514;
}

internal sealed class FakePacketStore(long count) : IPacketStore
{
    public long Count { get; set; } = count;

    public bool Disposed { get; set; }

    public PacketRecord GetRecord(long index)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(index, Count);
        return new PacketRecord(
            index + 1, 0, new PacketTimestamp(1_000_000_000 + (index * 1_500_000)), TestPackets.Bytes(index).Length, TestPackets.OriginalLength(index),
            0, LinkType.Ethernet, 0, 0, 0, 0, PacketRecordFlags.None);
    }

    public int ReadFrame(long index, Span<byte> destination)
    {
        ObjectDisposedException.ThrowIf(Disposed, this);
        var bytes = TestPackets.Bytes(index);
        bytes.CopyTo(destination);
        return bytes.Length;
    }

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
