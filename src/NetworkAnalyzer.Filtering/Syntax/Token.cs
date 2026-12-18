namespace NetworkAnalyzer.Filtering.Syntax;

internal enum TokenKind
{
    End,
    /// <summary>Nome de campo ou literal sem aspas (número, endereço, bytes): <c>ip.src</c>, <c>0x1f</c>, <c>10.0.0.0/8</c>.</summary>
    Word,
    /// <summary>Texto entre aspas, já sem as aspas e com os escapes resolvidos.</summary>
    String,
    LeftParen,
    RightParen,
    LeftBrace,
    RightBrace,
    Comma,
    Equal,
    NotEqual,
    AnyNotEqual,
    Greater,
    Less,
    GreaterOrEqual,
    LessOrEqual,
    And,
    Or,
    Xor,
    Not,
    Contains,
    In,
    /// <summary>Construções do Wireshark reconhecidas, mas ainda não suportadas (<c>matches</c>, fatias, funções…).</summary>
    Unsupported,
}

/// <param name="Start">Posição (0-based) do primeiro caractere no texto do filtro.</param>
/// <param name="Length">Quantidade de caracteres do token no texto original (incluindo aspas).</param>
/// <param name="Text">Texto do token; para <see cref="TokenKind.String"/>, o valor sem aspas.</param>
internal readonly record struct Token(TokenKind Kind, string Text, int Start, int Length)
{
    public int End => Start + Length;

    public bool IsComparison => Kind is TokenKind.Equal or TokenKind.NotEqual or TokenKind.AnyNotEqual
        or TokenKind.Greater or TokenKind.Less or TokenKind.GreaterOrEqual or TokenKind.LessOrEqual;

    /// <summary>Como o token aparece para o usuário nas mensagens.</summary>
    public string Display => Kind switch
    {
        TokenKind.End => "o fim do filtro",
        TokenKind.String => $"o texto \"{Text}\"",
        _ => $"“{Text}”",
    };
}
