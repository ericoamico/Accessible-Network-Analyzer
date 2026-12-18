namespace NetworkAnalyzer.Filtering.Syntax;

/// <summary>Nó da árvore sintática. Guarda o trecho do texto original para mensagens com posição.</summary>
internal abstract record SyntaxNode(int Start, int Length)
{
    public int End => Start + Length;
}

internal enum LogicalOperator
{
    And,
    Or,
    Xor,
}

internal enum RelationalOperator
{
    Equal,
    NotEqual,
    AnyNotEqual,
    Greater,
    Less,
    GreaterOrEqual,
    LessOrEqual,
    Contains,
}

internal sealed record LogicalNode(LogicalOperator Operator, SyntaxNode Left, SyntaxNode Right, int Start, int Length)
    : SyntaxNode(Start, Length);

internal sealed record NotNode(SyntaxNode Operand, int Start, int Length) : SyntaxNode(Start, Length);

/// <summary>Teste de presença: <c>dns</c>, <c>tcp.flags.syn</c>.</summary>
internal sealed record ExistsNode(ValueNode Value) : SyntaxNode(Value.Start, Value.Length);

internal sealed record RelationNode(ValueNode Left, RelationalOperator Operator, Token OperatorToken, ValueNode Right, int Start, int Length)
    : SyntaxNode(Start, Length);

internal sealed record MembershipNode(ValueNode Left, IReadOnlyList<SetItem> Items, int Start, int Length)
    : SyntaxNode(Start, Length);

/// <summary>Operando: palavra (campo ou literal sem aspas) ou texto entre aspas.</summary>
internal sealed record ValueNode(string Text, bool IsQuoted, int Start, int Length) : SyntaxNode(Start, Length);

/// <summary>Elemento de um conjunto <c>in { … }</c>: valor único ou intervalo <c>baixo..alto</c>.</summary>
internal sealed record SetItem(ValueNode Low, ValueNode? High);
