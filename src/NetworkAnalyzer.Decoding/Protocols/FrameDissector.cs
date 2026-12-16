using System.Globalization;
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Packets;
using NetworkAnalyzer.Decoding.Engine;

namespace NetworkAnalyzer.Decoding.Protocols;

/// <summary>Metadados do frame (número, horário, tamanhos) e despacho pelo tipo de enlace.</summary>
internal sealed class FrameDissector : ProtocolDissector
{
    private static readonly Dictionary<ulong, string> LinkTypeNames = new()
    {
        [(ulong)LinkType.Null] = "Loopback BSD (Null)",
        [(ulong)LinkType.Ethernet] = "Ethernet",
        [(ulong)LinkType.Raw] = "IP bruto",
        [(ulong)LinkType.Ieee80211] = "IEEE 802.11",
        [(ulong)LinkType.Loop] = "Loopback OpenBSD",
        [(ulong)LinkType.LinuxSll] = "Linux cooked (SLL)",
        [(ulong)LinkType.Ieee80211Radiotap] = "IEEE 802.11 com Radiotap",
        [(ulong)LinkType.Ipv4] = "IPv4 bruto",
        [(ulong)LinkType.Ipv6] = "IPv6 bruto",
        [(ulong)LinkType.LinuxSll2] = "Linux cooked v2 (SLL2)",
    };

    private readonly FieldDefinition _time;
    private readonly FieldDefinition _number;
    private readonly FieldDefinition _length;
    private readonly FieldDefinition _capturedLength;
    private readonly FieldDefinition _interface;
    private readonly FieldDefinition _linkType;
    private readonly FieldDefinition _protocols;

    public FrameDissector()
        : base("frame", "Frame", "Frame")
    {
        _time = Field("frame.time", "Horário de chegada", FieldType.AbsoluteTime);
        _number = Field("frame.number", "Número do frame", FieldType.FrameNumber);
        _length = Field("frame.len", "Tamanho no fio (bytes)", FieldType.UInt32);
        _capturedLength = Field("frame.cap_len", "Tamanho capturado (bytes)", FieldType.UInt32);
        _interface = Field("frame.interface_id", "Interface de captura", FieldType.UInt32);
        _linkType = Field("frame.linktype", "Tipo de enlace", FieldType.UInt16, valueNames: LinkTypeNames);
        _protocols = Field("frame.protocols", "Protocolos no frame", FieldType.String);
    }

    public string Headline(in FrameView frame) => string.Create(
        CultureInfo.InvariantCulture,
        $"número {frame.FrameNumber}, {frame.OriginalLength} bytes no fio, {frame.CapturedLength} bytes capturados");

    public override void Dissect(DissectionContext context, int offset, int length)
    {
        var frame = context.Frame;
        context.AddTimestamp(_time, 0, 0, frame.Timestamp);
        context.AddUInt(_number, 0, 0, (ulong)frame.FrameNumber);
        context.AddUInt(_length, 0, 0, (ulong)frame.OriginalLength);
        context.AddUInt(_capturedLength, 0, 0, (ulong)frame.CapturedLength);
        context.AddUInt(_interface, 0, 0, (ulong)frame.InterfaceId);
        context.AddUInt(_linkType, 0, 0, (ulong)frame.LinkType);
        if (frame.IsTruncated)
        {
            // Observação, não aviso: o limite de captura é uma escolha de quem captura, e a linha da lista já
            // informa quantos bytes foram capturados. Campos que ficarem incompletos geram seus próprios avisos.
            context.AddExpert(
                ExpertSeverity.Note,
                string.Create(CultureInfo.InvariantCulture, $"Pacote capturado parcialmente: {frame.CapturedLength} de {frame.OriginalLength} bytes (limite de captura)."),
                0,
                0);
        }

        // O nó do frame é fechado antes do enlace: as camadas seguintes são nós de primeiro nível, como no Wireshark.
        context.EndProtocol();
        if (!context.TryDispatch(DispatchTables.LinkType, (uint)frame.LinkType, 0, length))
        {
            if (length > 0)
            {
                context.AddExpert(
                    ExpertSeverity.Note,
                    string.Create(CultureInfo.InvariantCulture, $"Tipo de enlace {(ushort)frame.LinkType} não suportado: os bytes são mostrados sem decodificação."),
                    0,
                    0);
                context.DissectData(0, length);
            }
        }
    }

    public void AddProtocolList(DissectionContext context, string protocols) =>
        context.AddToFirstRoot(_protocols, FieldValue.FromString(protocols), protocols);
}

/// <summary>Bytes não decodificados.</summary>
internal sealed class DataDissector : ProtocolDissector
{
    private readonly FieldDefinition _data;
    private readonly FieldDefinition _length;

    public DataDissector()
        : base("data", "Dados", "Dados")
    {
        _data = Field("data.data", "Dados", FieldType.Bytes);
        _length = Field("data.len", "Tamanho (bytes)", FieldType.UInt32);
    }

    public override bool IsPayloadOnly => true;

    public override void Dissect(DissectionContext context, int offset, int length)
    {
        context.BeginProtocol(this, offset, length, string.Create(CultureInfo.InvariantCulture, $"{length} bytes"));
        context.AddBytes(_data, offset, length);
        context.AddGenerated(_length, FieldValue.FromUnsigned((ulong)length));
        context.EndProtocol();
    }
}
