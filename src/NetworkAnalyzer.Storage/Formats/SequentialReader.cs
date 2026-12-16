using NetworkAnalyzer.Core.Storage;

namespace NetworkAnalyzer.Storage.Formats;

/// <summary>Leitura sequencial de um fluxo com controle de offset e buffer reutilizável.</summary>
internal sealed class SequentialReader(Stream stream)
{
    private byte[] _buffer = new byte[64 * 1024];

    /// <summary>Offset, no arquivo, do próximo byte a ser lido.</summary>
    public long Offset { get; private set; } = stream.CanSeek ? stream.Position : 0;

    /// <summary>
    /// Lê exatamente <paramref name="count"/> bytes para o buffer interno. Retorna nulo se o fluxo terminou
    /// antes do primeiro byte; lança <see cref="CaptureFileFormatException"/> se terminou no meio.
    /// </summary>
    /// <param name="what">Descrição do que está sendo lido, para a mensagem de erro.</param>
    public async ValueTask<Memory<byte>?> ReadExactlyOrEndAsync(int count, string what, CancellationToken cancellationToken)
    {
        if (_buffer.Length < count)
        {
            _buffer = new byte[Math.Max(count, _buffer.Length * 2)];
        }

        var memory = _buffer.AsMemory(0, count);
        var read = 0;
        while (read < count)
        {
            var n = await stream.ReadAsync(memory[read..], cancellationToken).ConfigureAwait(false);
            if (n == 0)
            {
                if (read == 0)
                {
                    return null;
                }

                throw new CaptureFileFormatException(
                    $"O arquivo termina no meio de {what}: esperados {count} bytes, encontrados {read}. O arquivo parece estar truncado.",
                    Offset);
            }

            read += n;
        }

        Offset += count;
        return memory;
    }

    public async ValueTask<Memory<byte>> ReadExactlyAsync(int count, string what, CancellationToken cancellationToken)
    {
        var start = Offset;
        return await ReadExactlyOrEndAsync(count, what, cancellationToken).ConfigureAwait(false)
            ?? throw new CaptureFileFormatException($"O arquivo termina antes de {what}.", start);
    }
}
