using System.Globalization;
using System.Text;

namespace NetworkAnalyzer.Filtering.Syntax;

/// <summary>
/// Divide o texto do filtro em tokens com posição. Palavras agrupam letras, dígitos e os caracteres
/// <c>_ - . : /</c>, o que mantém nomes de campos, números, endereços IPv4, IPv6, MAC, prefixos CIDR
/// e sequências de bytes em um único token, como faz o Wireshark.
/// </summary>
internal static class Lexer
{
    private static readonly Dictionary<string, TokenKind> Keywords = new(StringComparer.Ordinal)
    {
        ["and"] = TokenKind.And,
        ["or"] = TokenKind.Or,
        ["xor"] = TokenKind.Xor,
        ["not"] = TokenKind.Not,
        ["eq"] = TokenKind.Equal,
        ["ne"] = TokenKind.NotEqual,
        ["any_ne"] = TokenKind.AnyNotEqual,
        ["gt"] = TokenKind.Greater,
        ["lt"] = TokenKind.Less,
        ["ge"] = TokenKind.GreaterOrEqual,
        ["le"] = TokenKind.LessOrEqual,
        ["contains"] = TokenKind.Contains,
        ["in"] = TokenKind.In,
        ["matches"] = TokenKind.Unsupported,
        ["all_eq"] = TokenKind.Unsupported,
        ["bitand"] = TokenKind.Unsupported,
    };

    public static List<Token> Tokenize(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var tokens = new List<Token>();
        var i = 0;
        while (i < text.Length)
        {
            var c = text[i];
            if (char.IsWhiteSpace(c))
            {
                i++;
                continue;
            }

            if (IsWordChar(c))
            {
                var start = i;
                while (i < text.Length && IsWordChar(text[i]))
                {
                    i++;
                }

                var word = text[start..i];
                tokens.Add(Keywords.TryGetValue(word.ToLowerInvariant(), out var keyword) && IsKeywordCandidate(word)
                    ? new Token(keyword, word, start, word.Length)
                    : new Token(TokenKind.Word, word, start, word.Length));
                continue;
            }

            if (c == '"')
            {
                tokens.Add(ReadString(text, ref i));
                continue;
            }

            var two = i + 1 < text.Length ? text.Substring(i, 2) : string.Empty;
            var three = i + 2 < text.Length ? text.Substring(i, 3) : string.Empty;
            if (three is "===" or "!==")
            {
                tokens.Add(new Token(TokenKind.Unsupported, three, i, 3));
                i += 3;
                continue;
            }

            TokenKind? twoKind = two switch
            {
                "==" => TokenKind.Equal,
                "!=" => TokenKind.NotEqual,
                "~=" => TokenKind.AnyNotEqual,
                ">=" => TokenKind.GreaterOrEqual,
                "<=" => TokenKind.LessOrEqual,
                "&&" => TokenKind.And,
                "||" => TokenKind.Or,
                "^^" => TokenKind.Xor,
                _ => null,
            };
            if (twoKind is { } kind2)
            {
                tokens.Add(new Token(kind2, two, i, 2));
                i += 2;
                continue;
            }

            TokenKind? oneKind = c switch
            {
                '(' => TokenKind.LeftParen,
                ')' => TokenKind.RightParen,
                '{' => TokenKind.LeftBrace,
                '}' => TokenKind.RightBrace,
                ',' => TokenKind.Comma,
                '>' => TokenKind.Greater,
                '<' => TokenKind.Less,
                '!' => TokenKind.Not,
                '=' => TokenKind.Equal,
                '~' or '[' or ']' or '&' or '|' or '\'' or '$' or '@' or '#' or '+' or '*' or '%' or '^' => TokenKind.Unsupported,
                _ => null,
            };
            if (oneKind is null)
            {
                throw new FilterSyntaxException($"Caractere inesperado “{c}”.", i, 1);
            }

            if (c == '=')
            {
                // Um único "=" é um erro comum: o Wireshark exige "==".
                throw new FilterSyntaxException("Use “==” para comparar (um único “=” não é aceito).", i, 1);
            }

            if (c == '|')
            {
                throw new FilterSyntaxException("Use “||” (ou “or”) para combinar condições (um único “|” não é aceito).", i, 1);
            }

            tokens.Add(new Token(oneKind.Value, c.ToString(), i, 1));
            i++;
        }

        tokens.Add(new Token(TokenKind.End, string.Empty, text.Length, 0));
        return tokens;
    }

    public static bool IsWordChar(char c) =>
        char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.' or ':' or '/';

    /// <summary>"in", "and" etc. só são palavras-chave quando escritos sem pontos, para não confundir com campos.</summary>
    private static bool IsKeywordCandidate(string word) => !word.Contains('.') && !word.Contains(':');

    private static Token ReadString(string text, ref int i)
    {
        var start = i;
        i++;
        var value = new StringBuilder();
        while (i < text.Length)
        {
            var c = text[i];
            if (c == '"')
            {
                i++;
                return new Token(TokenKind.String, value.ToString(), start, i - start);
            }

            if (c == '\\')
            {
                if (i + 1 >= text.Length)
                {
                    break;
                }

                var next = text[i + 1];
                switch (next)
                {
                    case '"' or '\\':
                        value.Append(next);
                        i += 2;
                        continue;
                    case 'n':
                        value.Append('\n');
                        i += 2;
                        continue;
                    case 'r':
                        value.Append('\r');
                        i += 2;
                        continue;
                    case 't':
                        value.Append('\t');
                        i += 2;
                        continue;
                    case 'x' when i + 3 < text.Length
                        && byte.TryParse(text.AsSpan(i + 2, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var b):
                        value.Append((char)b);
                        i += 4;
                        continue;
                    default:
                        throw new FilterSyntaxException(
                            $"Sequência de escape inválida “\\{next}”. Use \\\", \\\\, \\n, \\r, \\t ou \\xHH.", i, 2);
                }
            }

            value.Append(c);
            i++;
        }

        throw new FilterSyntaxException("Texto entre aspas não foi fechado: falta a aspa final.", start, text.Length - start);
    }
}
