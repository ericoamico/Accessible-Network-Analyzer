using System.Buffers;
using System.Buffers.Binary;
using System.Text;
using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.Storage.Formats;

/// <summary>
/// Gravador PCAPNG em little-endian com timestamps em nanossegundos (<c>if_tsresol = 9</c>).
/// Escreve um Section Header Block na criação; Interface Description Blocks são escritos sob demanda.
/// </summary>
/// <remarks>Não é thread-safe: destinado a um único escritor (o worker de ingestão).</remarks>
public sealed class PcapNgWriter : IDisposable
{
    private readonly Stream _stream;
    private readonly bool _leaveOpen;
    private readonly List<(LinkType LinkType, int SnapLength)> _interfaces = [];
    private byte[] _scratch = new byte[2048];
    private long _position;
    private bool _disposed;

    public PcapNgWriter(Stream stream, string? applicationName = null, bool leaveOpen = false)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanWrite)
        {
            throw new ArgumentException("O fluxo precisa permitir escrita.", nameof(stream));
        }

        _stream = stream;
        _leaveOpen = leaveOpen;
        _position = stream.CanSeek ? stream.Position : 0;
        WriteSectionHeader(applicationName);
    }

    /// <summary>Offset do próximo bloco a ser escrito.</summary>
    public long Position => _position;

    public int InterfaceCount => _interfaces.Count;

    /// <summary>Escreve um Interface Description Block e retorna o índice da interface na seção.</summary>
    /// <param name="snapLength">Tamanho máximo capturado por pacote; 0 significa sem limite.</param>
    public int AddInterface(LinkType linkType, int snapLength, string? name = null, string? description = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentOutOfRangeException.ThrowIfNegative(snapLength);

        var options = new OptionBuilder();
        if (!string.IsNullOrEmpty(name))
        {
            options.AddString(PcapNgFormat.OptionIfName, name);
        }

        if (!string.IsNullOrEmpty(description))
        {
            options.AddString(PcapNgFormat.OptionIfDescription, description);
        }

        options.Add(PcapNgFormat.OptionIfTsResolution, [9]);
        var optionBytes = options.Build();

        var total = 8 + 8 + optionBytes.Length + 4;
        var block = Rent(total);
        BinaryPrimitives.WriteUInt32LittleEndian(block, PcapNgFormat.InterfaceDescriptionBlock);
        BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(4), (uint)total);
        BinaryPrimitives.WriteUInt16LittleEndian(block.AsSpan(8), (ushort)linkType);
        BinaryPrimitives.WriteUInt16LittleEndian(block.AsSpan(10), 0);
        BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(12), (uint)snapLength);
        optionBytes.CopyTo(block.AsSpan(16));
        BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(total - 4), (uint)total);
        Write(block.AsSpan(0, total));

        _interfaces.Add((linkType, snapLength));
        return _interfaces.Count - 1;
    }

    /// <summary>Escreve um Enhanced Packet Block e retorna o offset do bloco.</summary>
    public long WriteEnhancedPacket(int interfaceIndex, PacketTimestamp timestamp, ReadOnlySpan<byte> data, int originalLength)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentOutOfRangeException.ThrowIfNegative(interfaceIndex);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(interfaceIndex, _interfaces.Count);
        ArgumentOutOfRangeException.ThrowIfLessThan(originalLength, data.Length);

        var padded = PcapNgFormat.Pad4(data.Length);
        var total = PcapNgFormat.EnhancedPacketHeaderLength + padded + 4;
        var units = (ulong)Math.Max(0, timestamp.UnixNanoseconds);

        var block = Rent(total);
        var span = block.AsSpan(0, total);
        BinaryPrimitives.WriteUInt32LittleEndian(span, PcapNgFormat.EnhancedPacketBlock);
        BinaryPrimitives.WriteUInt32LittleEndian(span[4..], (uint)total);
        BinaryPrimitives.WriteUInt32LittleEndian(span[8..], (uint)interfaceIndex);
        BinaryPrimitives.WriteUInt32LittleEndian(span[12..], (uint)(units >> 32));
        BinaryPrimitives.WriteUInt32LittleEndian(span[16..], (uint)units);
        BinaryPrimitives.WriteUInt32LittleEndian(span[20..], (uint)data.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(span[24..], (uint)originalLength);
        data.CopyTo(span[PcapNgFormat.EnhancedPacketHeaderLength..]);
        span.Slice(PcapNgFormat.EnhancedPacketHeaderLength + data.Length, padded - data.Length).Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(span[(total - 4)..], (uint)total);

        var offset = _position;
        Write(span);
        return offset;
    }

    public void Flush() => _stream.Flush();

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _stream.Flush();
        if (!_leaveOpen)
        {
            _stream.Dispose();
        }
    }

    private void WriteSectionHeader(string? applicationName)
    {
        var options = new OptionBuilder();
        if (!string.IsNullOrEmpty(applicationName))
        {
            options.AddString(PcapNgFormat.OptionShbUserApplication, applicationName);
        }

        var optionBytes = options.Build();
        var total = 8 + 16 + optionBytes.Length + 4;
        var block = Rent(total);
        BinaryPrimitives.WriteUInt32LittleEndian(block, PcapNgFormat.SectionHeaderBlock);
        BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(4), (uint)total);
        BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(8), PcapNgFormat.ByteOrderMagic);
        BinaryPrimitives.WriteUInt16LittleEndian(block.AsSpan(12), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(block.AsSpan(14), 0);
        BinaryPrimitives.WriteInt64LittleEndian(block.AsSpan(16), -1); // tamanho da seção desconhecido
        optionBytes.CopyTo(block.AsSpan(24));
        BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(total - 4), (uint)total);
        Write(block.AsSpan(0, total));
    }

    private byte[] Rent(int length)
    {
        if (_scratch.Length < length)
        {
            _scratch = new byte[Math.Max(length, _scratch.Length * 2)];
        }

        return _scratch;
    }

    private void Write(ReadOnlySpan<byte> bytes)
    {
        _stream.Write(bytes);
        _position += bytes.Length;
    }

    private sealed class OptionBuilder
    {
        private readonly ArrayBufferWriter<byte> _buffer = new();

        public void AddString(ushort code, string value) => Add(code, Encoding.UTF8.GetBytes(value));

        public void Add(ushort code, ReadOnlySpan<byte> value)
        {
            if (value.Length > ushort.MaxValue)
            {
                throw new ArgumentException("Valor de opção PCAPNG muito longo.", nameof(value));
            }

            var padded = PcapNgFormat.Pad4(value.Length);
            var span = _buffer.GetSpan(4 + padded)[..(4 + padded)];
            BinaryPrimitives.WriteUInt16LittleEndian(span, code);
            BinaryPrimitives.WriteUInt16LittleEndian(span[2..], (ushort)value.Length);
            value.CopyTo(span[4..]);
            span[(4 + value.Length)..].Clear();
            _buffer.Advance(4 + padded);
        }

        public byte[] Build()
        {
            if (_buffer.WrittenCount == 0)
            {
                return [];
            }

            Add(PcapNgFormat.OptionEndOfOptions, ReadOnlySpan<byte>.Empty);
            return _buffer.WrittenSpan.ToArray();
        }
    }
}
