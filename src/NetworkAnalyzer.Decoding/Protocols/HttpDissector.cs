using System.Globalization;
using System.Text;
using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Decoding.Engine;

namespace NetworkAnalyzer.Decoding.Protocols;

/// <summary>HTTP/1.0 e HTTP/1.1 (RFC 9112): linha inicial e cabeçalhos do segmento.</summary>
/// <remarks>
/// Cada segmento TCP é decodificado isoladamente: segmentos que continuam um corpo ou cabeçalho anterior
/// não começam com método ou versão e são mostrados como dados. A remontagem é tema da Etapa 6.
/// </remarks>
internal sealed class HttpDissector : ProtocolDissector
{
    private static readonly string[] Methods =
        ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE"];

    private readonly FieldDefinition _requestMethod;
    private readonly FieldDefinition _requestUri;
    private readonly FieldDefinition _requestVersion;
    private readonly FieldDefinition _responseVersion;
    private readonly FieldDefinition _responseCode;
    private readonly FieldDefinition _responsePhrase;
    private readonly FieldDefinition _requestLine;
    private readonly FieldDefinition _responseLine;
    private readonly FieldDefinition _host;
    private readonly FieldDefinition _userAgent;
    private readonly FieldDefinition _contentType;
    private readonly FieldDefinition _contentLength;
    private readonly FieldDefinition _server;
    private readonly FieldDefinition _location;
    private readonly FieldDefinition _connection;
    private readonly FieldDefinition _transferEncoding;
    private readonly FieldDefinition _bodyLength;

    public HttpDissector()
        : base("http", "HTTP", "Hypertext Transfer Protocol")
    {
        _requestMethod = Field("http.request.method", "Método", FieldType.String);
        _requestUri = Field("http.request.uri", "URI", FieldType.String);
        _requestVersion = Field("http.request.version", "Versão", FieldType.String);
        _responseVersion = Field("http.response.version", "Versão", FieldType.String);
        _responseCode = Field("http.response.code", "Código de status", FieldType.UInt16);
        _responsePhrase = Field("http.response.phrase", "Frase de status", FieldType.String);
        _requestLine = Field("http.request.line", "Cabeçalho da requisição", FieldType.String);
        _responseLine = Field("http.response.line", "Cabeçalho da resposta", FieldType.String);
        _host = Field("http.host", "Host", FieldType.String);
        _userAgent = Field("http.user_agent", "Agente do usuário", FieldType.String);
        _contentType = Field("http.content_type", "Tipo de conteúdo", FieldType.String);
        _contentLength = Field("http.content_length", "Tamanho do conteúdo", FieldType.UInt64);
        _server = Field("http.server", "Servidor", FieldType.String);
        _location = Field("http.location", "Localização", FieldType.String);
        _connection = Field("http.connection", "Conexão", FieldType.String);
        _transferEncoding = Field("http.transfer_encoding", "Codificação de transferência", FieldType.String);
        _bodyLength = Field("http.file_data_len", "Corpo neste segmento (bytes)", FieldType.UInt32);
    }

    public override void Register(DispatchTables tables)
    {
        tables.Add(DispatchTables.TcpPort, 80, this);
        tables.Add(DispatchTables.TcpPort, 8080, this);
        tables.Add(DispatchTables.TcpPort, 8000, this);
        tables.AddHeuristic(DispatchTables.TcpPort, this);
    }

    public override bool Accepts(ReadOnlySpan<byte> payload)
    {
        if (payload.StartsWith("HTTP/1."u8))
        {
            return payload.Length >= 12 && payload[7] is (byte)'0' or (byte)'1' && payload[8] == (byte)' ';
        }

        foreach (var method in Methods)
        {
            if (payload.Length > method.Length + 1 && payload[method.Length] == (byte)' ' && StartsWithAscii(payload, method))
            {
                return true;
            }
        }

        return false;
    }

    public override void Dissect(DissectionContext context, int offset, int length)
    {
        length = context.ClampToCaptured(offset, length);
        var data = context.Data.Slice(offset, length);
        var headerEnd = data.IndexOf("\r\n\r\n"u8);
        var headersComplete = headerEnd >= 0;
        var headerBlock = headersComplete ? headerEnd + 4 : length;

        var firstLineEnd = data.IndexOf("\r\n"u8);
        var firstLine = Latin1(firstLineEnd >= 0 ? data[..firstLineEnd] : data[..Math.Min(length, 8192)]);
        var isResponse = firstLine.StartsWith("HTTP/", StringComparison.Ordinal);
        context.BeginProtocol(this, offset, length, context.BuildsTree ? firstLine : null);

        var lineLength = firstLineEnd >= 0 ? firstLineEnd + 2 : length;
        context.BeginGroup(isResponse ? "Linha de status" : "Linha de requisição", offset, lineLength, firstLine);
        var parts = firstLine.Split(' ', 3);
        if (isResponse)
        {
            context.AddString(_responseVersion, offset, parts[0].Length, parts[0]);
            if (parts.Length > 1 && ushort.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var code))
            {
                context.AddUInt(_responseCode, offset + parts[0].Length + 1, parts[1].Length, code,
                    context.BuildsTree ? DescribeStatus(code) : null);
            }
            else
            {
                context.AddExpert(ExpertSeverity.Warning, "Linha de status HTTP sem código numérico.", offset, lineLength);
            }

            if (parts.Length > 2)
            {
                context.AddString(_responsePhrase, offset + parts[0].Length + parts[1].Length + 2, parts[2].Length, parts[2]);
            }
        }
        else
        {
            var cursor = offset;
            context.AddString(_requestMethod, cursor, parts[0].Length, parts[0]);
            cursor += parts[0].Length + 1;
            if (parts.Length > 1)
            {
                context.AddString(_requestUri, cursor, parts[1].Length, parts[1]);
                cursor += parts[1].Length + 1;
            }

            if (parts.Length > 2)
            {
                context.AddString(_requestVersion, cursor, parts[2].Length, parts[2]);
            }
        }

        context.EndGroup();

        long? contentLength = null;
        var position = lineLength;
        while (position < headerBlock)
        {
            var remaining = data[position..headerBlock];
            var end = remaining.IndexOf("\r\n"u8);
            if (end == 0)
            {
                position += 2;
                break;
            }

            var lineBytes = end >= 0 ? remaining[..end] : remaining;
            var line = Latin1(lineBytes);
            var colon = line.IndexOf(':');
            if (colon > 0)
            {
                var name = line[..colon];
                var value = line[(colon + 1)..].Trim();
                var field = SpecificField(name);
                if (field == _contentLength)
                {
                    if (long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed))
                    {
                        contentLength = parsed;
                        context.AddUInt(_contentLength, offset + position, lineBytes.Length, (ulong)parsed);
                    }
                    else
                    {
                        context.AddExpert(ExpertSeverity.Warning, $"Content-Length inválido: \"{value}\".", offset + position, lineBytes.Length);
                    }
                }
                else if (field is not null)
                {
                    context.AddString(field, offset + position, lineBytes.Length, value, context.BuildsTree ? line : null);
                }
                else
                {
                    context.AddString(isResponse ? _responseLine : _requestLine, offset + position, lineBytes.Length, line);
                }
            }
            else
            {
                context.AddString(isResponse ? _responseLine : _requestLine, offset + position, lineBytes.Length, line);
            }

            position += lineBytes.Length + (end >= 0 ? 2 : 0);
        }

        if (!headersComplete)
        {
            context.AddExpert(ExpertSeverity.Note, "Os cabeçalhos HTTP continuam em outro segmento TCP; a remontagem não é feita nesta versão.", offset, length);
        }
        else if (headerBlock < length)
        {
            var body = length - headerBlock;
            context.AddGenerated(_bodyLength, FieldValue.FromUnsigned((ulong)body));
            if (context.BuildsTree)
            {
                var detail = contentLength is { } declared && declared > body
                    ? string.Create(CultureInfo.InvariantCulture, $"{body} de {declared} bytes; o restante está em outros segmentos")
                    : string.Create(CultureInfo.InvariantCulture, $"{body} bytes");
                context.AddText("Corpo da mensagem", offset + headerBlock, body, detail);
            }
        }

        context.EndProtocol();
        if (context.WantsInfo)
        {
            context.SetInfo(firstLine.Length > 200 ? firstLine[..200] + "…" : firstLine);
        }
    }

    private FieldDefinition? SpecificField(string name) => name.ToLowerInvariant() switch
    {
        "host" => _host,
        "user-agent" => _userAgent,
        "content-type" => _contentType,
        "content-length" => _contentLength,
        "server" => _server,
        "location" => _location,
        "connection" => _connection,
        "transfer-encoding" => _transferEncoding,
        _ => null,
    };

    private static string DescribeStatus(ushort code) => code switch
    {
        >= 100 and < 200 => string.Create(CultureInfo.InvariantCulture, $"{code} (informativo)"),
        >= 200 and < 300 => string.Create(CultureInfo.InvariantCulture, $"{code} (sucesso)"),
        >= 300 and < 400 => string.Create(CultureInfo.InvariantCulture, $"{code} (redirecionamento)"),
        >= 400 and < 500 => string.Create(CultureInfo.InvariantCulture, $"{code} (erro do cliente)"),
        >= 500 and < 600 => string.Create(CultureInfo.InvariantCulture, $"{code} (erro do servidor)"),
        _ => code.ToString(CultureInfo.InvariantCulture),
    };

    private static bool StartsWithAscii(ReadOnlySpan<byte> data, string text)
    {
        for (var i = 0; i < text.Length; i++)
        {
            if (data[i] != text[i])
            {
                return false;
            }
        }

        return true;
    }

    private static string Latin1(ReadOnlySpan<byte> bytes) => Encoding.Latin1.GetString(bytes);
}
