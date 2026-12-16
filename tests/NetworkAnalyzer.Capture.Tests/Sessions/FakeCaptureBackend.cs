using NetworkAnalyzer.Capture.Sessions;
using NetworkAnalyzer.Core.Capture;
using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.Capture.Tests.Sessions;

internal sealed class FakeCaptureBackend : ICaptureBackend
{
    private FrameCallback? _onFrame;
    private Action<CaptureError?>? _onStopped;

    public string SourceName => "Falsa";

    public Exception? OpenFailure { get; set; }

    public KernelStatistics? Kernel { get; set; }

    public bool Opened { get; private set; }

    public bool Started { get; private set; }

    public int StopCalls { get; private set; }

    public bool Disposed { get; private set; }

    public void Open()
    {
        if (OpenFailure is not null)
        {
            throw OpenFailure;
        }

        Opened = true;
    }

    public void Start(FrameCallback onFrame, Action<CaptureError?> onStopped)
    {
        _onFrame = onFrame;
        _onStopped = onStopped;
        Started = true;
    }

    public void Stop() => StopCalls++;

    public KernelStatistics? GetKernelStatistics() => Kernel;

    public void Dispose() => Disposed = true;

    public void Emit(int length, int originalLength = -1, long timestampNs = 1_000)
    {
        var data = new byte[length];
        data.AsSpan().Fill(0xAB);
        _onFrame!(data, new PacketTimestamp(timestampNs), originalLength < 0 ? length : originalLength, LinkType.Ethernet, 0);
    }

    public void SimulateStop(CaptureError? error) => _onStopped!(error);
}
