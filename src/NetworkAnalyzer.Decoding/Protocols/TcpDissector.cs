using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Network;
using NetworkAnalyzer.Decoding.Engine;

namespace NetworkAnalyzer.Decoding.Protocols;

/// <summary>Transmission Control Protocol (RFC 9293) com opções e sinalizadores.</summary>
/// <remarks>
/// Números de sequência são exibidos como estão no pacote (absolutos). Números relativos, análise de
/// retransmissões e remontagem de fluxo dependem de estado entre pacotes e ficam para a Etapa 6.
/// A soma de verificação é exibida, não validada (offload de checksum).
/// </remarks>
internal sealed class TcpDissector : ProtocolDissector
{
    private const int MinimumHeaderLength = 20;

    private static readonly Dictionary<ulong, string> OptionNames = new()
    {
        [0] = "Fim da lista de opções (EOL)",
        [1] = "Sem operação (NOP)",
        [2] = "Tamanho máximo de segmento (MSS)",
        [3] = "Escala de janela",
        [4] = "SACK permitido",
        [5] = "SACK",
        [8] = "Carimbos de tempo",
        [28] = "Tempo limite do usuário",
        [29] = "Autenticação TCP (TCP-AO)",
        [30] = "TCP multipath (MPTCP)",
        [34] = "TCP Fast Open",
    };

    private readonly FieldDefinition _sourcePort;
    private readonly FieldDefinition _destinationPort;
    private readonly FieldDefinition _port;
    private readonly FieldDefinition _sequence;
    private readonly FieldDefinition _nextSequence;
    private readonly FieldDefinition _acknowledgment;
    private readonly FieldDefinition _headerLength;
    private readonly FieldDefinition _flags;
    private readonly FieldDefinition _flagReserved;
    private readonly FieldDefinition _flagAe;
    private readonly FieldDefinition _flagCwr;
    private readonly FieldDefinition _flagEce;
    private readonly FieldDefinition _flagUrg;
    private readonly FieldDefinition _flagAck;
    private readonly FieldDefinition _flagPush;
    private readonly FieldDefinition _flagReset;
    private readonly FieldDefinition _flagSyn;
    private readonly FieldDefinition _flagFin;
    private readonly FieldDefinition _window;
    private readonly FieldDefinition _checksum;
    private readonly FieldDefinition _urgentPointer;
    private readonly FieldDefinition _payloadLength;
    private readonly FieldDefinition _option;
    private readonly FieldDefinition _optionLength;
    private readonly FieldDefinition _mss;
    private readonly FieldDefinition _windowScale;
    private readonly FieldDefinition _sackLeft;
    private readonly FieldDefinition _sackRight;
    private readonly FieldDefinition _timestampValue;
    private readonly FieldDefinition _timestampEcho;

    public TcpDissector()
        : base("tcp", "TCP", "Transmission Control Protocol")
    {
        _sourcePort = Field("tcp.srcport", "Porta de origem", FieldType.UInt16, valueNames: Names.Ports);
        _destinationPort = Field("tcp.dstport", "Porta de destino", FieldType.UInt16, valueNames: Names.Ports);
        _port = Field("tcp.port", "Porta (origem ou destino)", FieldType.UInt16, valueNames: Names.Ports);
        _sequence = Field("tcp.seq", "Número de sequência", FieldType.UInt32);
        _nextSequence = Field("tcp.nxtseq", "Próximo número de sequência", FieldType.UInt32);
        _acknowledgment = Field("tcp.ack", "Número de confirmação", FieldType.UInt32);
        _headerLength = Field("tcp.hdr_len", "Tamanho do cabeçalho (bytes)", FieldType.UInt8, bitmask: 0xf0);
        _flags = Field("tcp.flags", "Sinalizadores", FieldType.UInt16, IntegerDisplay.Hexadecimal, bitmask: 0x0fff);
        _flagReserved = Field("tcp.flags.res", "Reservado", FieldType.Boolean, bitmask: 0x0e00);
        _flagAe = Field("tcp.flags.ae", "Eco de ECN preciso (AE)", FieldType.Boolean, bitmask: 0x0100);
        _flagCwr = Field("tcp.flags.cwr", "Janela de congestionamento reduzida (CWR)", FieldType.Boolean, bitmask: 0x0080);
        _flagEce = Field("tcp.flags.ece", "Eco de ECN (ECE)", FieldType.Boolean, bitmask: 0x0040);
        _flagUrg = Field("tcp.flags.urg", "Urgente (URG)", FieldType.Boolean, bitmask: 0x0020);
        _flagAck = Field("tcp.flags.ack", "Confirmação (ACK)", FieldType.Boolean, bitmask: 0x0010);
        _flagPush = Field("tcp.flags.push", "Envio imediato (PSH)", FieldType.Boolean, bitmask: 0x0008);
        _flagReset = Field("tcp.flags.reset", "Reinício (RST)", FieldType.Boolean, bitmask: 0x0004);
        _flagSyn = Field("tcp.flags.syn", "Sincronização (SYN)", FieldType.Boolean, bitmask: 0x0002);
        _flagFin = Field("tcp.flags.fin", "Finalização (FIN)", FieldType.Boolean, bitmask: 0x0001);
        _window = Field("tcp.window_size_value", "Janela", FieldType.UInt16);
        _checksum = Field("tcp.checksum", "Soma de verificação (não verificada)", FieldType.UInt16, IntegerDisplay.Hexadecimal);
        _urgentPointer = Field("tcp.urgent_pointer", "Ponteiro de urgência", FieldType.UInt16);
        _payloadLength = Field("tcp.len", "Tamanho do segmento (bytes)", FieldType.UInt32);
        _option = Field("tcp.option_kind", "Opção", FieldType.UInt8, valueNames: OptionNames);
        _optionLength = Field("tcp.option_len", "Tamanho da opção", FieldType.UInt8);
        _mss = Field("tcp.options.mss_val", "Tamanho máximo de segmento", FieldType.UInt16);
        _windowScale = Field("tcp.options.wscale.shift", "Deslocamento da escala de janela", FieldType.UInt8);
        _sackLeft = Field("tcp.options.sack_le", "Borda esquerda do SACK", FieldType.UInt32);
        _sackRight = Field("tcp.options.sack_re", "Borda direita do SACK", FieldType.UInt32);
        _timestampValue = Field("tcp.options.timestamp.tsval", "Valor do carimbo de tempo (TSval)", FieldType.UInt32);
        _timestampEcho = Field("tcp.options.timestamp.tsecr", "Eco do carimbo de tempo (TSecr)", FieldType.UInt32);
    }

    public override void Register(DispatchTables tables) => tables.Add(DispatchTables.IpProtocol, 6, this);

    public override void Dissect(DissectionContext context, int offset, int length)
    {
        var limit = offset + length;
        if (!context.Require(offset, MinimumHeaderLength, limit, "Cabeçalho TCP"))
        {
            context.DissectData(offset, length);
            return;
        }

        var data = context.Data;
        var sourcePort = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2));
        var destinationPort = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 2, 2));
        var sequence = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(offset + 4, 4));
        var acknowledgment = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(offset + 8, 4));
        var offsetAndFlags = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 12, 2));
        var headerLength = (offsetAndFlags >> 12) * 4;
        var flags = (ushort)(offsetAndFlags & 0x0fff);
        var window = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 14, 2));
        context.SetTransport(TransportProtocol.Tcp, sourcePort, destinationPort);

        var flagText = context.BuildsTree || context.WantsInfo ? DescribeFlags(flags) : string.Empty;
        context.BeginProtocol(this, offset, Math.Max(MinimumHeaderLength, Math.Min(headerLength, length)),
            context.BuildsTree ? string.Create(CultureInfo.InvariantCulture, $"Porta de origem: {sourcePort}, Porta de destino: {destinationPort}, Sinalizadores: {flagText}") : null);
        context.AddUInt(_sourcePort, offset, 2, sourcePort);
        context.AddUInt(_destinationPort, offset + 2, 2, destinationPort);
        context.AddHidden(_port, FieldValue.FromUnsigned(sourcePort), offset, 2);
        context.AddHidden(_port, FieldValue.FromUnsigned(destinationPort), offset + 2, 2);
        context.AddUInt(_sequence, offset + 4, 4, sequence);
        context.AddUInt(_acknowledgment, offset + 8, 4, acknowledgment);
        context.AddUInt(_headerLength, offset + 12, 1, (ulong)headerLength);

        context.BeginField(_flags, offset + 12, 2, flags, context.BuildsTree ? string.Create(CultureInfo.InvariantCulture, $"0x{flags:x3} ({flagText})") : null);
        context.AddFlag(_flagReserved, offset + 12, 1, (flags & 0x0e00) != 0);
        context.AddFlag(_flagAe, offset + 12, 1, (flags & 0x0100) != 0);
        context.AddFlag(_flagCwr, offset + 13, 1, (flags & 0x0080) != 0);
        context.AddFlag(_flagEce, offset + 13, 1, (flags & 0x0040) != 0);
        context.AddFlag(_flagUrg, offset + 13, 1, (flags & 0x0020) != 0);
        context.AddFlag(_flagAck, offset + 13, 1, (flags & 0x0010) != 0);
        context.AddFlag(_flagPush, offset + 13, 1, (flags & 0x0008) != 0);
        context.AddFlag(_flagReset, offset + 13, 1, (flags & 0x0004) != 0);
        context.AddFlag(_flagSyn, offset + 13, 1, (flags & 0x0002) != 0);
        context.AddFlag(_flagFin, offset + 13, 1, (flags & 0x0001) != 0);
        context.EndField();

        context.AddUInt(_window, offset + 14, 2, window);
        context.AddUInt(_checksum, offset + 16, 2, BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 16, 2)));
        context.AddUInt(_urgentPointer, offset + 18, 2, BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 18, 2)));

        if (headerLength < MinimumHeaderLength)
        {
            context.AddExpert(ExpertSeverity.Error, $"Tamanho do cabeçalho TCP inválido: {headerLength} bytes (mínimo 20).", offset + 12, 1);
            context.EndProtocol();
            return;
        }

        if (!context.Require(offset, headerLength, limit, "Opções TCP"))
        {
            context.EndProtocol();
            return;
        }

        var optionSummary = context.WantsInfo ? new StringBuilder() : null;
        if (headerLength > MinimumHeaderLength)
        {
            DissectOptions(context, offset + MinimumHeaderLength, headerLength - MinimumHeaderLength, optionSummary);
        }

        var payloadLength = length - headerLength;
        context.AddGenerated(_payloadLength, FieldValue.FromUnsigned((ulong)payloadLength));
        var consumed = (ulong)payloadLength + ((flags & 0x0003) != 0 ? 1UL : 0UL);
        if (consumed > 0)
        {
            context.AddGenerated(_nextSequence, FieldValue.FromUnsigned((sequence + consumed) & 0xffffffffUL));
        }

        context.EndProtocol();

        if (optionSummary is not null)
        {
            var info = new StringBuilder(96);
            info.Append(CultureInfo.InvariantCulture, $"{sourcePort} → {destinationPort} [{flagText}] Seq={sequence}");
            if ((flags & 0x0010) != 0)
            {
                info.Append(CultureInfo.InvariantCulture, $" Ack={acknowledgment}");
            }

            info.Append(CultureInfo.InvariantCulture, $" Win={window} Len={payloadLength}");
            info.Append(optionSummary);
            context.SetInfo(info.ToString());
        }

        if (payloadLength <= 0)
        {
            return;
        }

        var payloadOffset = offset + headerLength;
        Span<uint> ports = stackalloc uint[2];
        if (!context.TryDispatchAny(DispatchTables.TcpPort, PortOrder.Fill(ports, sourcePort, destinationPort), payloadOffset, payloadLength))
        {
            context.DissectData(payloadOffset, payloadLength);
        }
    }

    internal static string DescribeFlags(ushort flags)
    {
        if ((flags & 0x01ff) == 0)
        {
            return "nenhum";
        }

        var builder = new StringBuilder(32);
        Append(builder, flags, 0x0002, "SYN");
        Append(builder, flags, 0x0001, "FIN");
        Append(builder, flags, 0x0004, "RST");
        Append(builder, flags, 0x0008, "PSH");
        Append(builder, flags, 0x0010, "ACK");
        Append(builder, flags, 0x0020, "URG");
        Append(builder, flags, 0x0040, "ECE");
        Append(builder, flags, 0x0080, "CWR");
        Append(builder, flags, 0x0100, "AE");
        return builder.ToString();

        static void Append(StringBuilder builder, ushort flags, int mask, string name)
        {
            if ((flags & mask) != 0)
            {
                if (builder.Length > 0)
                {
                    builder.Append(", ");
                }

                builder.Append(name);
            }
        }
    }

    private void DissectOptions(DissectionContext context, int offset, int length, StringBuilder? summary)
    {
        var data = context.Data;
        context.BeginGroup("Opções", offset, length, string.Create(CultureInfo.InvariantCulture, $"{length} bytes"));
        var end = offset + length;
        var position = offset;
        while (position < end)
        {
            var kind = data[position];
            if (kind is 0 or 1)
            {
                context.AddUInt(_option, position, 1, kind);
                position++;
                if (kind == 0)
                {
                    break;
                }

                continue;
            }

            if (position + 1 >= end)
            {
                context.AddExpert(ExpertSeverity.Error, "Opção TCP sem o byte de tamanho.", position, end - position);
                break;
            }

            var optionLength = data[position + 1];
            if (optionLength < 2 || position + optionLength > end)
            {
                context.AddExpert(ExpertSeverity.Error, $"Tamanho de opção TCP inválido: {optionLength}.", position, end - position);
                break;
            }

            context.BeginField(_option, position, optionLength, kind);
            context.AddUInt(_optionLength, position + 1, 1, optionLength);
            var value = data.Slice(position + 2, optionLength - 2);
            switch (kind)
            {
                case 2 when value.Length == 2:
                    var mss = BinaryPrimitives.ReadUInt16BigEndian(value);
                    context.AddUInt(_mss, position + 2, 2, mss);
                    summary?.Append(CultureInfo.InvariantCulture, $" MSS={mss}");
                    break;
                case 3 when value.Length == 1:
                    context.AddUInt(_windowScale, position + 2, 1, value[0],
                        context.BuildsTree ? string.Create(CultureInfo.InvariantCulture, $"{value[0]} (multiplicar por {1L << Math.Min((int)value[0], 30)})") : null);
                    summary?.Append(CultureInfo.InvariantCulture, $" WS={1L << Math.Min((int)value[0], 30)}");
                    break;
                case 4 when value.Length == 0:
                    summary?.Append(" SACK_PERM");
                    break;
                case 5 when value.Length % 8 == 0:
                    for (var block = 0; block < value.Length; block += 8)
                    {
                        var left = BinaryPrimitives.ReadUInt32BigEndian(value.Slice(block, 4));
                        var right = BinaryPrimitives.ReadUInt32BigEndian(value.Slice(block + 4, 4));
                        context.AddUInt(_sackLeft, position + 2 + block, 4, left);
                        context.AddUInt(_sackRight, position + 6 + block, 4, right);
                        summary?.Append(CultureInfo.InvariantCulture, $" SLE={left} SRE={right}");
                    }

                    break;
                case 8 when value.Length == 8:
                    var tsval = BinaryPrimitives.ReadUInt32BigEndian(value);
                    var tsecr = BinaryPrimitives.ReadUInt32BigEndian(value[4..]);
                    context.AddUInt(_timestampValue, position + 2, 4, tsval);
                    context.AddUInt(_timestampEcho, position + 6, 4, tsecr);
                    summary?.Append(CultureInfo.InvariantCulture, $" TSval={tsval} TSecr={tsecr}");
                    break;
                case 2 or 3 or 4 or 8:
                    context.AddExpert(ExpertSeverity.Error, $"Opção TCP {OptionNames[kind]} com tamanho inválido: {optionLength}.", position, optionLength);
                    break;
                default:
                    if (value.Length > 0 && context.BuildsTree)
                    {
                        context.AddText("Dados da opção", position + 2, value.Length, FieldFormatter.FormatBytes(value));
                    }

                    break;
            }

            context.EndField();
            position += optionLength;
        }

        context.EndGroup();
    }
}
