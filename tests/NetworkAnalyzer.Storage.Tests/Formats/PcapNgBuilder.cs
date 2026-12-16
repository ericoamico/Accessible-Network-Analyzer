using System.Buffers.Binary;

namespace NetworkAnalyzer.Storage.Tests.Formats;

/// <summary>Monta arquivos PCAPNG byte a byte (inclusive big-endian), independentemente do gravador da aplicação.</summary>
internal sealed class PcapNgBuilder(bool bigEndian)
{
    private readonly MemoryStream _stream = new();

    public PcapNgBuilder Section()
    {
        var body = new List<byte>();
        body.AddRange(U32(0x1A2B3C4D));
        body.AddRange(U16(1));
        body.AddRange(U16(0));
        body.AddRange(new byte[] { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF });
        return Block(0x0A0D0D0A, body.ToArray());
    }

    public PcapNgBuilder Interface(ushort linkType, uint snapLength = 0, byte? tsResol = null, long? tsOffset = null)
    {
        var body = new List<byte>();
        body.AddRange(U16(linkType));
        body.AddRange(U16(0));
        body.AddRange(U32(snapLength));
        if (tsResol is not null)
        {
            body.AddRange(U16(9));
            body.AddRange(U16(1));
            body.AddRange(new byte[] { tsResol.Value, 0, 0, 0 });
        }

        if (tsOffset is not null)
        {
            body.AddRange(U16(14));
            body.AddRange(U16(8));
            var b = new byte[8];
            if (bigEndian)
            {
                BinaryPrimitives.WriteInt64BigEndian(b, tsOffset.Value);
            }
            else
            {
                BinaryPrimitives.WriteInt64LittleEndian(b, tsOffset.Value);
            }

            body.AddRange(b);
        }

        if (tsResol is not null || tsOffset is not null)
        {
            body.AddRange(new byte[4]);
        }

        return Block(1, body.ToArray());
    }

    public PcapNgBuilder Enhanced(uint interfaceId, ulong timestampUnits, byte[] data, uint? originalLength = null)
    {
        var body = new List<byte>();
        body.AddRange(U32(interfaceId));
        body.AddRange(U32((uint)(timestampUnits >> 32)));
        body.AddRange(U32((uint)timestampUnits));
        body.AddRange(U32((uint)data.Length));
        body.AddRange(U32(originalLength ?? (uint)data.Length));
        body.AddRange(data);
        body.AddRange(new byte[(4 - data.Length % 4) % 4]);
        return Block(6, body.ToArray());
    }

    public PcapNgBuilder Simple(byte[] data, uint originalLength)
    {
        var body = new List<byte>();
        body.AddRange(U32(originalLength));
        body.AddRange(data);
        body.AddRange(new byte[(4 - data.Length % 4) % 4]);
        return Block(3, body.ToArray());
    }

    public PcapNgBuilder Custom(uint type, byte[] body) => Block(type, body);

    public byte[] Build() => _stream.ToArray();

    private PcapNgBuilder Block(uint type, byte[] body)
    {
        var total = (uint)(12 + body.Length);
        _stream.Write(U32(type));
        _stream.Write(U32(total));
        _stream.Write(body);
        _stream.Write(U32(total));
        return this;
    }

    private byte[] U32(uint value)
    {
        var b = new byte[4];
        if (bigEndian)
        {
            BinaryPrimitives.WriteUInt32BigEndian(b, value);
        }
        else
        {
            BinaryPrimitives.WriteUInt32LittleEndian(b, value);
        }

        return b;
    }

    private byte[] U16(ushort value)
    {
        var b = new byte[2];
        if (bigEndian)
        {
            BinaryPrimitives.WriteUInt16BigEndian(b, value);
        }
        else
        {
            BinaryPrimitives.WriteUInt16LittleEndian(b, value);
        }

        return b;
    }
}
