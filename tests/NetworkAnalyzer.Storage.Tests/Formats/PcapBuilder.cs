using System.Buffers.Binary;

namespace NetworkAnalyzer.Storage.Tests.Formats;

/// <summary>Monta arquivos PCAP clássicos byte a byte, para testar o leitor de forma independente do gravador.</summary>
internal sealed class PcapBuilder(bool bigEndian, bool nanoseconds, uint linkType = 1, uint snapLength = 65535)
{
    private readonly MemoryStream _stream = new();
    private bool _headerWritten;

    public PcapBuilder Record(uint seconds, uint fraction, byte[] data, uint? originalLength = null)
    {
        EnsureHeader();
        Write32(seconds);
        Write32(fraction);
        Write32((uint)data.Length);
        Write32(originalLength ?? (uint)data.Length);
        _stream.Write(data);
        return this;
    }

    public PcapBuilder RawRecordHeader(uint seconds, uint fraction, uint captured, uint original)
    {
        EnsureHeader();
        Write32(seconds);
        Write32(fraction);
        Write32(captured);
        Write32(original);
        return this;
    }

    public byte[] Build()
    {
        EnsureHeader();
        return _stream.ToArray();
    }

    private void EnsureHeader()
    {
        if (_headerWritten)
        {
            return;
        }

        _headerWritten = true;
        Write32(nanoseconds ? 0xA1B23C4Du : 0xA1B2C3D4u);
        Write16(2);
        Write16(4);
        Write32(0);
        Write32(0);
        Write32(snapLength);
        Write32(linkType);
    }

    private void Write32(uint value)
    {
        Span<byte> b = stackalloc byte[4];
        if (bigEndian)
        {
            BinaryPrimitives.WriteUInt32BigEndian(b, value);
        }
        else
        {
            BinaryPrimitives.WriteUInt32LittleEndian(b, value);
        }

        _stream.Write(b);
    }

    private void Write16(ushort value)
    {
        Span<byte> b = stackalloc byte[2];
        if (bigEndian)
        {
            BinaryPrimitives.WriteUInt16BigEndian(b, value);
        }
        else
        {
            BinaryPrimitives.WriteUInt16LittleEndian(b, value);
        }

        _stream.Write(b);
    }
}
