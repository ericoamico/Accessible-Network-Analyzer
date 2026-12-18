namespace NetworkAnalyzer.Filtering.Syntax;

/// <summary>
/// Parser de descida recursiva. Precedência, da menor para a maior: <c>||</c>, <c>^^</c>, <c>&amp;&amp;</c>,
/// <c>!</c>, relações. Reporta o primeiro erro com a posição exata.
/// </summary>
internal sealed class Parser
{
    private readonly List<Token> _tokens;
    private int _position;

    private Parser(List<Token> tokens) => _tokens = tokens;

    private Token Current => _tokens[_position];

    private Token Peek(int ahead = 1) => _tokens[Math.Min(_position + ahead, _tokens.Count - 1)];

    public static SyntaxNode Parse(string text)
    {
        var tokens = Lexer.Tokenize(text);
        if (tokens.Count == 1)
        {
            throw new FilterSyntaxException("O filtro está vazio.", 0, 0);
        }

        var parser = new Parser(tokens);
        var node = parser.ParseOr();
        var current = parser.Current;
        if (current.Kind != TokenKind.End)
        {
            if (current.Kind == TokenKind.RightParen)
            {
                throw new FilterSyntaxException("Parêntese “)” sem o “(” correspondente.", current.Start, 1);
            }

            parser.ThrowIfUnsupported(current);
            throw new FilterSyntaxException(
                $"Esperado “&&”, “||” ou o fim do filtro, mas foi encontrado {current.Display}.", current.Start, current.Length);
        }

        return node;
    }

    private SyntaxNode ParseOr()
    {
        var left = ParseXor();
        while (Current.Kind == TokenKind.Or)
        {
            var op = Next();
            var right = ParseXor(op);
            left = new LogicalNode(LogicalOperator.Or, left, right, left.Start, right.End - left.Start);
        }

        return left;
    }

    private SyntaxNode ParseXor(Token? after = null)
    {
        var left = ParseAnd(after);
        while (Current.Kind == TokenKind.Xor)
        {
            var op = Next();
            var right = ParseAnd(op);
            left = new LogicalNode(LogicalOperator.Xor, left, right, left.Start, right.End - left.Start);
        }

        return left;
    }

    private SyntaxNode ParseAnd(Token? after = null)
    {
        var left = ParseNot(after);
        while (Current.Kind == TokenKind.And)
        {
            var op = Next();
            var right = ParseNot(op);
            left = new LogicalNode(LogicalOperator.And, left, right, left.Start, right.End - left.Start);
        }

        return left;
    }

    private SyntaxNode ParseNot(Token? after)
    {
        if (Current.Kind == TokenKind.Not)
        {
            var op = Next();
            var operand = ParseNot(op);
            return new NotNode(operand, op.Start, operand.End - op.Start);
        }

        return ParsePrimary(after);
    }

    private SyntaxNode ParsePrimary(Token? after)
    {
        var token = Current;
        if (token.Kind == TokenKind.LeftParen)
        {
            Next();
            var inner = ParseOr();
            if (Current.Kind != TokenKind.RightParen)
            {
                ThrowIfUnsupported(Current);
                var found = Current.Kind == TokenKind.End ? string.Empty : $" Foi encontrado {Current.Display}.";
                throw new FilterSyntaxException(
                    $"O parêntese aberto na coluna {token.Start + 1} não foi fechado.{found}", token.Start, Math.Max(1, Current.Start - token.Start));
            }

            var close = Next();
            return inner with { Start = token.Start, Length = close.End - token.Start };
        }

        if (token.Kind is TokenKind.Word or TokenKind.String)
        {
            return ParseRelation();
        }

        ThrowIfUnsupported(token);
        var context = after is { } previous ? $" depois de “{previous.Text}”" : string.Empty;
        var hint = token.Kind == TokenKind.End
            ? $"O filtro terminou antes da hora: esperado um campo, protocolo ou “(”{context}."
            : $"Esperado um campo, protocolo ou “(”{context}, mas foi encontrado {token.Display}.";
        throw new FilterSyntaxException(hint, token.Start, Math.Max(token.Length, 0));
    }

    private SyntaxNode ParseRelation()
    {
        var left = ParseValue(null);
        var op = Current;
        if (op.IsComparison || op.Kind == TokenKind.Contains)
        {
            Next();
            var right = ParseValue(op);
            return new RelationNode(left, ToRelational(op.Kind), op, right, left.Start, right.End - left.Start);
        }

        if (op.Kind == TokenKind.In)
        {
            Next();
            return ParseSet(left, op);
        }

        ThrowIfUnsupported(op);
        if (op.Kind is TokenKind.Word or TokenKind.String)
        {
            throw new FilterSyntaxException(
                $"Esperado um operador (como “==”, “contains” ou “in”) ou “&&”/“||” depois de “{left.Text}”, mas foi encontrado {op.Display}.",
                op.Start, op.Length);
        }

        return new ExistsNode(left);
    }

    private MembershipNode ParseSet(ValueNode left, Token inToken)
    {
        if (Current.Kind != TokenKind.LeftBrace)
        {
            throw new FilterSyntaxException(
                "Depois de “in”, abra um conjunto entre chaves, por exemplo: tcp.port in {80 443}.", Current.Start, Math.Max(Current.Length, inToken.Length));
        }

        var open = Next();
        var items = new List<SetItem>();
        while (true)
        {
            var token = Current;
            if (token.Kind == TokenKind.RightBrace)
            {
                if (items.Count == 0)
                {
                    throw new FilterSyntaxException("O conjunto está vazio: inclua ao menos um valor entre as chaves.", open.Start, token.End - open.Start);
                }

                Next();
                return new MembershipNode(left, items, left.Start, token.End - left.Start);
            }

            if (token.Kind == TokenKind.Comma && items.Count > 0)
            {
                Next();
                continue;
            }

            if (token.Kind == TokenKind.End)
            {
                throw new FilterSyntaxException($"A chave aberta na coluna {open.Start + 1} não foi fechada.", open.Start, token.Start - open.Start);
            }

            if (token.Kind is not (TokenKind.Word or TokenKind.String))
            {
                ThrowIfUnsupported(token);
                throw new FilterSyntaxException($"Esperado um valor do conjunto, mas foi encontrado {token.Display}.", token.Start, token.Length);
            }

            Next();
            items.Add(SplitRange(token));
        }
    }

    /// <summary>Intervalos são escritos sem espaços (<c>8000..8010</c>) e chegam como uma única palavra.</summary>
    private static SetItem SplitRange(Token token)
    {
        var separator = token.Kind == TokenKind.Word ? token.Text.IndexOf("..", StringComparison.Ordinal) : -1;
        if (separator < 0)
        {
            return new SetItem(new ValueNode(token.Text, token.Kind == TokenKind.String, token.Start, token.Length), null);
        }

        var low = token.Text[..separator];
        var high = token.Text[(separator + 2)..];
        if (low.Length == 0 || high.Length == 0)
        {
            throw new FilterSyntaxException(
                $"Intervalo incompleto “{token.Text}”: use a forma baixo..alto, por exemplo 8000..8010.", token.Start, token.Length);
        }

        return new SetItem(
            new ValueNode(low, false, token.Start, low.Length),
            new ValueNode(high, false, token.Start + separator + 2, high.Length));
    }

    private ValueNode ParseValue(Token? after)
    {
        var token = Current;
        if (token.Kind is TokenKind.Word or TokenKind.String)
        {
            Next();
            if (token.Kind == TokenKind.Word && Current.Kind == TokenKind.LeftParen && Current.Start == token.End)
            {
                throw new FilterSyntaxException($"Funções como “{token.Text}()” ainda não são suportadas nesta versão.", token.Start, Current.End - token.Start);
            }

            if (token.Kind == TokenKind.Word && Current.Kind == TokenKind.Unsupported && Current.Text == "[" && Current.Start == token.End)
            {
                throw new FilterSyntaxException("Fatias de campo, como eth.src[0:3], ainda não são suportadas nesta versão.", Current.Start, 1);
            }

            return new ValueNode(token.Text, token.Kind == TokenKind.String, token.Start, token.Length);
        }

        ThrowIfUnsupported(token);
        var where = token.Kind == TokenKind.End ? "mas o filtro terminou" : $"mas foi encontrado {token.Display}";
        throw new FilterSyntaxException(
            $"Esperado um valor depois de “{after?.Text}”, {where}.", token.Start, token.Length);
    }

    private void ThrowIfUnsupported(Token token)
    {
        if (token.Kind != TokenKind.Unsupported)
        {
            return;
        }

        var message = token.Text.ToLowerInvariant() switch
        {
            "matches" or "~" => "O operador “matches” (~), de expressões regulares, ainda não é suportado nesta versão. Use “contains”.",
            "[" => "Fatias de campo, como eth.src[0:3], ainda não são suportadas nesta versão.",
            "&" or "bitand" => "O operador bit a bit “&” ainda não é suportado nesta versão.",
            "===" or "all_eq" => "O operador “===” (all_eq) ainda não é suportado nesta versão. Use “==”.",
            "!==" => "O operador “!==” ainda não é suportado nesta versão. Use “!=”.",
            "'" => "Use aspas duplas (\") para textos.",
            "$" => "Referências de campo com “$” ainda não são suportadas nesta versão.",
            "@" => "Campos brutos com “@” ainda não são suportados nesta versão.",
            "+" or "*" or "%" or "^" => "Operações aritméticas ainda não são suportadas nesta versão.",
            _ => $"“{token.Text}” não é suportado nesta versão.",
        };
        throw new FilterSyntaxException(message, token.Start, token.Length);
    }

    private Token Next()
    {
        var token = Current;
        if (_position < _tokens.Count - 1)
        {
            _position++;
        }

        return token;
    }

    private static RelationalOperator ToRelational(TokenKind kind) => kind switch
    {
        TokenKind.Equal => RelationalOperator.Equal,
        TokenKind.NotEqual => RelationalOperator.NotEqual,
        TokenKind.AnyNotEqual => RelationalOperator.AnyNotEqual,
        TokenKind.Greater => RelationalOperator.Greater,
        TokenKind.Less => RelationalOperator.Less,
        TokenKind.GreaterOrEqual => RelationalOperator.GreaterOrEqual,
        TokenKind.LessOrEqual => RelationalOperator.LessOrEqual,
        TokenKind.Contains => RelationalOperator.Contains,
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, null),
    };
}
