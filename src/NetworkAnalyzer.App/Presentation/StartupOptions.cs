using System.Globalization;
using NetworkAnalyzer.Core.Capture;

namespace NetworkAnalyzer.App.Presentation;

/// <summary>
/// Opções de linha de comando. <c>--replay &lt;arquivo&gt; [--replay-rate N] [--replay-loop]</c> inicia a reprodução
/// de um arquivo como se fosse uma captura ao vivo (testes de carga e de acessibilidade).
/// </summary>
public sealed record StartupOptions(ReplayOptions? Replay)
{
    public static StartupOptions None { get; } = new((ReplayOptions?)null);

    public const string Usage =
        "Uso: NetworkAnalyzer.App [--replay <arquivo.pcap|arquivo.pcapng> [--replay-rate <pacotes por segundo>] [--replay-loop]]";

    /// <exception cref="ArgumentException">Argumentos inválidos; a mensagem é apresentável ao usuário.</exception>
    public static StartupOptions Parse(IReadOnlyList<string> args)
    {
        ArgumentNullException.ThrowIfNull(args);
        string? path = null;
        double? rate = null;
        var loop = false;

        for (var i = 0; i < args.Count; i++)
        {
            switch (args[i])
            {
                case "--replay":
                    path = Value(args, ref i);
                    break;
                case "--replay-rate":
                    var text = Value(args, ref i);
                    if (!double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var parsed)
                        || !double.IsFinite(parsed) || parsed <= 0)
                    {
                        throw new ArgumentException($"Taxa de reprodução inválida: \"{text}\". Informe um número maior que zero. {Usage}");
                    }

                    rate = parsed;
                    break;
                case "--replay-loop":
                    loop = true;
                    break;
                default:
                    throw new ArgumentException($"Argumento desconhecido: \"{args[i]}\". {Usage}");
            }
        }

        if (path is null)
        {
            if (rate is not null || loop)
            {
                throw new ArgumentException($"--replay-rate e --replay-loop exigem --replay. {Usage}");
            }

            return None;
        }

        return new StartupOptions(new ReplayOptions { FilePath = System.IO.Path.GetFullPath(path), PacketsPerSecond = rate, Loop = loop });
    }

    private static string Value(IReadOnlyList<string> args, ref int i)
    {
        if (i + 1 >= args.Count || args[i + 1].StartsWith("--", StringComparison.Ordinal))
        {
            throw new ArgumentException($"O argumento {args[i]} exige um valor. {Usage}");
        }

        return args[++i];
    }
}
