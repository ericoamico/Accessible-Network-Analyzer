using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Core.Storage;
using NetworkAnalyzer.Storage.Formats;

namespace NetworkAnalyzer.Storage.PacketStore;

/// <summary>
/// Armazenamento de uma captura ao vivo: bytes em um arquivo PCAPNG temporário e índice compacto em memória.
/// O arquivo é removido quando o armazenamento é liberado.
/// </summary>
/// <remarks>
/// Concorrência: um escritor (ingestão) chama <see cref="Append"/> e <see cref="Flush"/>; leitores chamam
/// <see cref="Count"/>, <see cref="GetRecord"/> e <see cref="ReadFrame"/> a partir de qualquer thread.
/// Após a liberação, <see cref="GetRecord"/> continua respondendo (o índice fica em memória até ser coletado),
/// e <see cref="ReadFrame"/> lança <see cref="ObjectDisposedException"/>.
/// </remarks>
public sealed class SpillPacketStore : IWritablePacketStore
{
    private const int WriteBufferSize = 1024 * 1024;

    private readonly PacketIndex _index = new();
    private readonly Dictionary<(int InterfaceId, LinkType LinkType), int> _interfaceMap = [];
    private readonly FileStream _writeStream;
    private readonly PcapNgWriter _writer;
    private readonly SafeFileHandle _readHandle;
    private readonly string _sourceName;
    private readonly ILogger _logger;
    private long _published;
    private int _disposed;

    public SpillPacketStore(string path, string sourceName, string applicationName, ILogger<SpillPacketStore> logger)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentNullException.ThrowIfNull(logger);
        FilePath = Path.GetFullPath(path);
        _sourceName = sourceName ?? string.Empty;
        _logger = logger;

        _writeStream = new FileStream(FilePath, FileMode.CreateNew, FileAccess.Write, FileShare.Read | FileShare.Delete, WriteBufferSize);
        try
        {
            _writer = new PcapNgWriter(_writeStream, applicationName, leaveOpen: true);
            _writer.Flush();
            _readHandle = File.OpenHandle(FilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        }
        catch
        {
            _writeStream.Dispose();
            TryDeleteFile();
            throw;
        }
    }

    public string FilePath { get; }

    public long Count => Volatile.Read(ref _published);

    /// <summary>Memória aproximada do índice, para diagnóstico.</summary>
    public long IndexMemoryBytes => _index.ApproximateMemoryBytes;

    public PacketRecord Append(RawFrame frame)
    {
        ArgumentNullException.ThrowIfNull(frame);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        var key = (frame.InterfaceId, frame.LinkType);
        if (!_interfaceMap.TryGetValue(key, out var pcapInterface))
        {
            pcapInterface = _writer.AddInterface(frame.LinkType, snapLength: 0, name: _sourceName);
            _interfaceMap.Add(key, pcapInterface);
        }

        var data = frame.Data.Span;
        var offset = _writer.WriteEnhancedPacket(pcapInterface, frame.Timestamp, data, frame.OriginalLength);
        var record = new PacketRecord(
            FrameNumber: _index.Count + 1,
            FileOffset: offset,
            Timestamp: frame.Timestamp,
            CapturedLength: data.Length,
            OriginalLength: frame.OriginalLength,
            InterfaceId: (ushort)pcapInterface,
            LinkType: frame.LinkType,
            SourceAddressId: -1,
            DestinationAddressId: -1,
            TopProtocolId: 0,
            ConversationId: -1,
            Flags: frame.IsTruncated ? PacketRecordFlags.Truncated : PacketRecordFlags.None);

        _index.Add(record);
        return record;
    }

    public void Flush()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        _writer.Flush();
        Volatile.Write(ref _published, _index.Count);
    }

    public PacketRecord GetRecord(long index)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(index);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(index, Count);
        return _index.Get(index);
    }

    public int ReadFrame(long index, Span<byte> destination)
    {
        var record = GetRecord(index);
        if (destination.Length < record.CapturedLength)
        {
            throw new ArgumentException(
                $"Destino com {destination.Length} bytes; o pacote tem {record.CapturedLength}.", nameof(destination));
        }

        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        var target = destination[..record.CapturedLength];
        var dataOffset = record.FileOffset + PcapNgFormat.EnhancedPacketHeaderLength;
        var total = 0;
        while (total < target.Length)
        {
            var read = RandomAccess.Read(_readHandle, target[total..], dataOffset + total);
            if (read == 0)
            {
                throw new IOException($"Fim inesperado do arquivo temporário ao ler o pacote {record.FrameNumber}.");
            }

            total += read;
        }

        return total;
    }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return ValueTask.CompletedTask;
        }

        try
        {
            _writer.Dispose();
            _writeStream.Dispose();
        }
        catch (IOException ex)
        {
            _logger.LogWarning(ex, "Falha ao fechar o arquivo temporário de captura {Path}.", FilePath);
        }

        _readHandle.Dispose();
        TryDeleteFile();
        return ValueTask.CompletedTask;
    }

    private void TryDeleteFile()
    {
        try
        {
            File.Delete(FilePath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogWarning(ex, "Não foi possível remover o arquivo temporário de captura {Path}.", FilePath);
        }
    }
}
