using Microsoft.Extensions.Logging;
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Packets;

namespace NetworkAnalyzer.Decoding.Engine;

/// <summary>
/// Motor de dissecação gerenciado. Seguro para uso concorrente: cada thread reutiliza seu próprio contexto nos modos
/// sem árvore (resumo, Info e campos), o que evita alocações por pacote nesses caminhos.
/// </summary>
public sealed class PacketDissector : IPacketDissector
{
    [ThreadStatic]
    private static DissectionContext? t_context;

    private readonly DissectorRegistry _registry;
    private readonly ILogger<PacketDissector> _logger;

    public PacketDissector(DissectorRegistry registry, ILogger<PacketDissector> logger)
    {
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(logger);
        _registry = registry;
        _logger = logger;
    }

    public DissectorRegistry Registry => _registry;

    public PacketSummary Summarize(in FrameView frame)
    {
        var context = Rent();
        try
        {
            context.Reset(frame, DissectionOutputs.Summary);
            Run(context);
            return context.BuildSummary();
        }
        finally
        {
            context.Clear();
        }
    }

    public string DescribeInfo(in FrameView frame)
    {
        var context = Rent();
        try
        {
            context.Reset(frame, DissectionOutputs.Info);
            Run(context);
            return context.Info ?? DefaultInfo(frame);
        }
        finally
        {
            context.Clear();
        }
    }

    public PacketDescription Describe(in FrameView frame)
    {
        var context = Rent();
        try
        {
            context.Reset(frame, DissectionOutputs.Info);
            Run(context);
            var summary = context.BuildSummary();
            var protocol = _registry.GetDisplayProtocol(summary.Protocols)?.ShortName ?? _registry.Frame.Protocol.ShortName;
            return new PacketDescription(summary, protocol, context.Info ?? DefaultInfo(frame));
        }
        finally
        {
            context.Clear();
        }
    }

    public void ExtractFields(in FrameView frame, FieldInterest interest, IFieldSink sink)
    {
        ArgumentNullException.ThrowIfNull(interest);
        ArgumentNullException.ThrowIfNull(sink);
        var context = Rent();
        try
        {
            context.Reset(frame, DissectionOutputs.Fields, interest, sink);
            Run(context);
        }
        finally
        {
            context.Clear();
        }
    }

    public ProtocolTree Dissect(in FrameView frame)
    {
        // A árvore aloca de qualquer forma; um contexto novo evita reter nós entre chamadas.
        var context = new DissectionContext(_registry);
        context.Reset(frame, DissectionOutputs.Tree | DissectionOutputs.Info);
        Run(context);
        var tree = new ProtocolTree(frame.FrameNumber, frame.OriginalLength, context.BuildTree());
        context.Clear();
        return tree;
    }

    /// <summary>
    /// Contexto reutilizado pela thread. O campo é estático e, portanto, compartilhado entre instâncias:
    /// um contexto criado para outro registro (p.ex. em testes) é substituído.
    /// </summary>
    private DissectionContext Rent()
    {
        var context = t_context;
        if (context is null || !ReferenceEquals(context.Registry, _registry))
        {
            context = new DissectionContext(_registry);
            t_context = context;
        }

        return context;
    }

    private void Run(DissectionContext context)
    {
        var frame = _registry.Frame;
        context.BeginProtocol(frame, 0, context.Data.Length, frame.Headline(context.Frame));
        try
        {
            frame.Dissect(context, 0, context.Data.Length);
        }
        catch (Exception ex) when (ex is IndexOutOfRangeException or ArgumentOutOfRangeException or ArgumentException or InvalidOperationException or OverflowException)
        {
            // Rede de segurança: um defeito de dissector não pode derrubar a interface nem esconder o pacote.
            var protocol = (context.FailedProtocol ?? frame).Protocol.ShortName;
            _logger.LogWarning(ex, "Falha no dissector {Protocol} ao decodificar o frame {Frame}.", protocol, context.Frame.FrameNumber);
            context.UnwindTo(0);
            context.AddExpert(
                ExpertSeverity.Error,
                $"Pacote malformado: o dissector {protocol} não conseguiu interpretar os dados ({ex.GetType().Name}).",
                0,
                0);
        }

        context.UnwindTo(0);
        frame.AddProtocolList(context, _registry.FormatPath(context.Protocols));
    }

    private static string DefaultInfo(in FrameView frame) => $"{frame.CapturedLength} bytes";
}
