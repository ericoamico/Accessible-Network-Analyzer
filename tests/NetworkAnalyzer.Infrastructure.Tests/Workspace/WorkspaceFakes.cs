using System.Threading.Channels;
using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Core.Storage;

namespace NetworkAnalyzer.Infrastructure.Tests.Workspace;

internal sealed class FakeSession(string sourceName) : ICaptureSession
{
    private readonly Channel<RawFrame> _channel = Channel.CreateUnbounded<RawFrame>();
    private CaptureState _state = CaptureState.Idle;
    private long _received;

    public Exception? StartFailure { get; init; }

    public bool Disposed { get; private set; }

    public CaptureState State => _state;

    public CaptureError? Error { get; private set; }

    public string SourceName { get; } = sourceName;

    public ChannelReader<RawFrame> Frames => _channel.Reader;

    public event EventHandler<CaptureStateChangedEventArgs>? StateChanged;

    public Task StartAsync(CancellationToken cancellationToken)
    {
        if (StartFailure is not null)
        {
            SetState(CaptureState.Faulted);
            throw StartFailure;
        }

        SetState(CaptureState.Running);
        return Task.CompletedTask;
    }

    public void Pause() => SetState(CaptureState.Paused);

    public void Resume() => SetState(CaptureState.Running);

    public Task StopAsync(CancellationToken cancellationToken)
    {
        if (_state is CaptureState.Running or CaptureState.Paused)
        {
            _channel.Writer.TryComplete();
            SetState(CaptureState.Stopped);
        }

        return Task.CompletedTask;
    }

    public CaptureStatistics GetStatistics() => CaptureStatistics.Empty with { PacketsReceived = Interlocked.Read(ref _received) };

    public ValueTask DisposeAsync()
    {
        Disposed = true;
        _channel.Writer.TryComplete();
        while (_channel.Reader.TryRead(out var frame))
        {
            frame.Dispose();
        }

        return ValueTask.CompletedTask;
    }

    public void Emit(int count, int length = 60)
    {
        var data = new byte[length];
        for (var i = 0; i < count; i++)
        {
            data[0] = (byte)i;
            Interlocked.Increment(ref _received);
            _channel.Writer.TryWrite(RawFrame.Create(data, new PacketTimestamp(i * 1000L), LinkType.Ethernet));
        }
    }

    public void Fail(CaptureError error)
    {
        Error = error;
        _channel.Writer.TryComplete();
        SetState(CaptureState.Faulted, error);
    }

    private void SetState(CaptureState next, CaptureError? error = null)
    {
        var previous = _state;
        _state = next;
        StateChanged?.Invoke(this, new CaptureStateChangedEventArgs(previous, next, error));
    }
}

internal sealed class FakeSessionFactory : ICaptureSessionFactory
{
    public Queue<FakeSession> Next { get; } = new();

    public List<CaptureOptions> LiveRequests { get; } = [];

    public List<ReplayOptions> ReplayRequests { get; } = [];

    public ICaptureSession Create(CaptureOptions options)
    {
        LiveRequests.Add(options);
        return Next.Dequeue();
    }

    public ICaptureSession CreateReplay(ReplayOptions options)
    {
        ReplayRequests.Add(options);
        return Next.Dequeue();
    }
}

internal sealed class MemoryStore : IWritablePacketStore
{
    private readonly List<PacketRecord> _records = [];
    private readonly List<byte[]> _data = [];
    private long _published;

    public int FailAfter { get; init; } = int.MaxValue;

    public bool Disposed { get; private set; }

    public long Count => Interlocked.Read(ref _published);

    public PacketRecord Append(RawFrame frame)
    {
        if (_records.Count >= FailAfter)
        {
            throw new IOException("Disco cheio.");
        }

        var record = new PacketRecord(_records.Count + 1, 0, frame.Timestamp, frame.CapturedLength, frame.OriginalLength, (ushort)frame.InterfaceId, frame.LinkType, 0, 0, 0, 0, PacketRecordFlags.None);
        lock (_records)
        {
            _records.Add(record);
            _data.Add(frame.Data.ToArray());
        }

        return record;
    }

    public void Flush() => Interlocked.Exchange(ref _published, _records.Count);

    public PacketRecord GetRecord(long index)
    {
        lock (_records)
        {
            return _records[(int)index];
        }
    }

    public int ReadFrame(long index, Span<byte> destination)
    {
        lock (_records)
        {
            _data[(int)index].CopyTo(destination);
            return _data[(int)index].Length;
        }
    }

    public ValueTask DisposeAsync()
    {
        Disposed = true;
        return ValueTask.CompletedTask;
    }
}

internal sealed class MemoryStoreFactory : IPacketStoreFactory
{
    public Queue<MemoryStore> Next { get; } = new();

    public List<MemoryStore> Created { get; } = [];

    public Exception? Failure { get; set; }

    public IWritablePacketStore CreateSpillStore(string sourceName)
    {
        if (Failure is not null)
        {
            throw Failure;
        }

        var store = Next.Count > 0 ? Next.Dequeue() : new MemoryStore();
        Created.Add(store);
        return store;
    }
}
