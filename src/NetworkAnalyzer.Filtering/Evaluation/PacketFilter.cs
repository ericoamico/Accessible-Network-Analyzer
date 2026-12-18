using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Filtering;
using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.Filtering.Evaluation;

/// <summary>
/// Aplica um filtro compilado a frames: extrai só os campos que o filtro consulta e avalia o predicado.
/// Cada thread deve usar sua própria instância.
/// </summary>
public sealed class PacketFilter
{
    private readonly IPacketDissector _dissector;
    private readonly FieldValueCollector _collector = new();

    public PacketFilter(IPacketDissector dissector, IDisplayFilter filter)
    {
        ArgumentNullException.ThrowIfNull(dissector);
        ArgumentNullException.ThrowIfNull(filter);
        _dissector = dissector;
        Filter = filter;
    }

    public IDisplayFilter Filter { get; }

    public bool Matches(in FrameView frame)
    {
        _collector.Reset(frame.Data);
        _dissector.ExtractFields(frame, Filter.RequiredFields, _collector);
        return Filter.Matches(_collector);
    }
}
