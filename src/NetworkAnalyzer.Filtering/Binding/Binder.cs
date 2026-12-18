using NetworkAnalyzer.Core.Decoding;
using NetworkAnalyzer.Core.Filtering;
using NetworkAnalyzer.Filtering.Syntax;

namespace NetworkAnalyzer.Filtering.Binding;

/// <summary>Predicado compilado: avalia um pacote a partir dos valores de seus campos.</summary>
internal delegate bool PacketPredicate(IFieldValueSource packet);

/// <summary>
/// Liga a árvore sintática ao registro de campos: resolve nomes, converte literais para o tipo de cada campo,
/// valida operadores e gera predicados. A semântica de campos repetidos segue o Wireshark 4.x: uma relação
/// é verdadeira se alguma ocorrência a satisfaz, e <c>a != b</c> equivale a <c>!(a == b)</c>.
/// </summary>
internal sealed class Binder(IFieldRegistry registry)
{
    private readonly HashSet<FieldDefinition> _fields = new(ReferenceEqualityComparer.Instance);

    private readonly List<FilterDiagnostic> _warnings = [];

    public IReadOnlyCollection<FieldDefinition> Fields => _fields;

    /// <summary>Avisos: o filtro é válido, mas provavelmente não faz o que o usuário espera.</summary>
    public IReadOnlyList<FilterDiagnostic> Warnings => _warnings;

    public PacketPredicate Bind(SyntaxNode node) => node switch
    {
        LogicalNode logical => BindLogical(logical),
        NotNode not => Negate(Bind(not.Operand)),
        ExistsNode exists => BindExists(exists),
        RelationNode relation => BindRelation(relation),
        MembershipNode membership => BindMembership(membership),
        _ => throw new InvalidOperationException($"Nó inesperado: {node.GetType().Name}."),
    };

    private static PacketPredicate Negate(PacketPredicate inner) => packet => !inner(packet);

    private PacketPredicate BindLogical(LogicalNode node)
    {
        var left = Bind(node.Left);
        var right = Bind(node.Right);
        return node.Operator switch
        {
            LogicalOperator.And => packet => left(packet) && right(packet),
            LogicalOperator.Or => packet => left(packet) || right(packet),
            _ => packet => left(packet) ^ right(packet),
        };
    }

    private PacketPredicate BindExists(ExistsNode node)
    {
        var field = RequireField(node.Value, "Um filtro precisa de um campo ou protocolo, por exemplo dns ou tcp.port == 80.");
        if (field.Type == FieldType.Boolean)
        {
            // Como no Wireshark, a presença de uma flag não diz se ela está ativada: o campo existe com 0 ou 1.
            _warnings.Add(new FilterDiagnostic(
                FilterDiagnosticSeverity.Warning,
                $"“{field.Abbreviation}” sozinho testa só se o campo existe, ativado ou não. Para o bit ativado, use {field.Abbreviation} == 1.",
                node.Start,
                node.Length,
                [$"{field.Abbreviation} == 1"]));
        }

        return packet => packet.GetValues(field).Count > 0;
    }

    private PacketPredicate BindRelation(RelationNode node)
    {
        var left = node.Left;
        var right = node.Right;
        var op = node.Operator;
        var leftField = TryResolve(left);
        if (leftField is null && TryResolve(right) is not null && op != RelationalOperator.Contains && !right.IsQuoted)
        {
            // Literal à esquerda (80 == tcp.port): inverte os lados mantendo o significado.
            (left, right) = (right, left);
            leftField = TryResolve(left);
            op = Mirror(op);
        }

        if (leftField is null)
        {
            RequireField(left, "O lado esquerdo de uma comparação precisa ser um campo, por exemplo ip.ttl > 64.");
            throw new InvalidOperationException("RequireField deveria ter lançado.");
        }

        ValidateOperator(leftField, op, node.OperatorToken, left);

        Literal? literal = null;
        FilterSyntaxException? literalError = null;
        try
        {
            literal = op == RelationalOperator.Contains
                ? ParseContainsOperand(leftField, right)
                : LiteralParser.Parse(right, leftField, allowPrefix: op is RelationalOperator.Equal or RelationalOperator.NotEqual or RelationalOperator.AnyNotEqual);
        }
        catch (FilterSyntaxException ex)
        {
            literalError = ex;
        }

        if (literal is null)
        {
            // O lado direito não é um literal válido: pode ser outro campo (ip.src == ip.dst).
            if (!right.IsQuoted && TryResolve(right) is { } rightField)
            {
                if (!Compatible(leftField, rightField))
                {
                    throw new FilterSyntaxException(
                        $"Não é possível comparar {leftField.Abbreviation} ({Describe(leftField.Type)}) com {rightField.Abbreviation} ({Describe(rightField.Type)}).",
                        right.Start, right.Length);
                }

                return FieldToField(leftField, op, rightField);
            }

            throw literalError!;
        }

        return FieldToLiteral(leftField, op, literal);
    }

    private PacketPredicate BindMembership(MembershipNode node)
    {
        var field = RequireField(node.Left, "O lado esquerdo de “in” precisa ser um campo, por exemplo tcp.port in {80 443}.");
        if (field.Type is FieldType.None)
        {
            throw NoValue(field, node.Left);
        }

        var tests = new List<Func<FieldValue, bool>>();
        foreach (var item in node.Items)
        {
            var low = LiteralParser.Parse(item.Low, field, allowPrefix: item.High is null);
            if (item.High is null)
            {
                tests.Add(value => low.Matches(value));
                continue;
            }

            var high = LiteralParser.Parse(item.High, field, allowPrefix: false);
            if (!low.IsSingle || !high.IsSingle || field.Type == FieldType.Boolean)
            {
                throw new FilterSyntaxException(
                    $"Intervalos só podem usar valores únicos e ordenáveis em {field.Abbreviation}.", item.Low.Start, item.High.End - item.Low.Start);
            }

            var lowValue = low.Value;
            var highValue = high.Value;
            if (ValueComparer.Compare(lowValue, highValue) > 0)
            {
                throw new FilterSyntaxException(
                    $"Intervalo invertido: {item.Low.Text} é maior que {item.High.Text}.", item.Low.Start, item.High.End - item.Low.Start);
            }

            tests.Add(value => ValueComparer.Compare(value, lowValue) >= 0 && ValueComparer.Compare(value, highValue) <= 0);
        }

        var all = tests.ToArray();
        return packet =>
        {
            foreach (var value in packet.GetValues(field))
            {
                foreach (var test in all)
                {
                    if (test(value))
                    {
                        return true;
                    }
                }
            }

            return false;
        };
    }

    private static PacketPredicate FieldToLiteral(FieldDefinition field, RelationalOperator op, Literal literal)
    {
        PacketPredicate any(Func<FieldValue, bool> test) => packet =>
        {
            foreach (var value in packet.GetValues(field))
            {
                if (test(value))
                {
                    return true;
                }
            }

            return false;
        };

        if (op is RelationalOperator.Equal or RelationalOperator.NotEqual or RelationalOperator.AnyNotEqual)
        {
            var equal = any(v => literal.Matches(v));
            return op switch
            {
                RelationalOperator.Equal => equal,
                RelationalOperator.NotEqual => Negate(equal),
                _ => any(v => !literal.Matches(v)),
            };
        }

        var target = literal.Value;
        return op switch
        {
            RelationalOperator.Contains => any(v => ValueComparer.Contains(v, target)),
            RelationalOperator.Greater => any(v => ValueComparer.Compare(v, target) > 0),
            RelationalOperator.Less => any(v => ValueComparer.Compare(v, target) < 0),
            RelationalOperator.GreaterOrEqual => any(v => ValueComparer.Compare(v, target) >= 0),
            _ => any(v => ValueComparer.Compare(v, target) <= 0),
        };
    }

    private static PacketPredicate FieldToField(FieldDefinition leftField, RelationalOperator op, FieldDefinition rightField)
    {
        PacketPredicate anyPair(Func<FieldValue, FieldValue, bool> test) => packet =>
        {
            var rights = packet.GetValues(rightField);
            foreach (var l in packet.GetValues(leftField))
            {
                foreach (var r in rights)
                {
                    if (test(l, r))
                    {
                        return true;
                    }
                }
            }

            return false;
        };

        return op switch
        {
            RelationalOperator.Equal => anyPair((l, r) => ValueComparer.Compare(l, r) == 0),
            RelationalOperator.NotEqual => Negate(anyPair((l, r) => ValueComparer.Compare(l, r) == 0)),
            RelationalOperator.AnyNotEqual => anyPair((l, r) => ValueComparer.Compare(l, r) is { } c && c != 0),
            RelationalOperator.Contains => anyPair((l, r) => ValueComparer.Contains(l, r)),
            RelationalOperator.Greater => anyPair((l, r) => ValueComparer.Compare(l, r) > 0),
            RelationalOperator.Less => anyPair((l, r) => ValueComparer.Compare(l, r) < 0),
            RelationalOperator.GreaterOrEqual => anyPair((l, r) => ValueComparer.Compare(l, r) >= 0),
            _ => anyPair((l, r) => ValueComparer.Compare(l, r) <= 0),
        };
    }

    private static Literal ParseContainsOperand(FieldDefinition field, ValueNode right)
    {
        if (field.Type == FieldType.String)
        {
            return right.IsQuoted
                ? Literal.Of(FieldValue.FromString(right.Text))
                : throw new FilterSyntaxException(
                    $"Coloque o texto entre aspas, por exemplo: {field.Abbreviation} contains \"{right.Text}\".", right.Start, right.Length);
        }

        return Literal.Of(FieldValue.FromBytes(LiteralParser.ParseBytes(right)));
    }

    private static void ValidateOperator(FieldDefinition field, RelationalOperator op, Token token, ValueNode left)
    {
        if (field.Type == FieldType.None)
        {
            throw NoValue(field, left);
        }

        var ordering = op is RelationalOperator.Greater or RelationalOperator.Less or RelationalOperator.GreaterOrEqual or RelationalOperator.LessOrEqual;
        if (op == RelationalOperator.Contains && field.Type is not (FieldType.String or FieldType.Bytes or FieldType.Protocol))
        {
            throw new FilterSyntaxException(
                $"“contains” só se aplica a textos, bytes e protocolos; {field.Abbreviation} é {Describe(field.Type)}. Use “==” para comparar.",
                token.Start, token.Length);
        }

        if (ordering && field.Type is FieldType.Boolean or FieldType.MacAddress)
        {
            throw new FilterSyntaxException(
                $"“{token.Text}” não se aplica a {field.Abbreviation}, que é {Describe(field.Type)}. Use “==” ou “!=”.", token.Start, token.Length);
        }
    }

    private static bool Compatible(FieldDefinition left, FieldDefinition right)
    {
        if (LiteralParser.IsInteger(left.Type) && LiteralParser.IsInteger(right.Type))
        {
            return true;
        }

        if (LiteralParser.IsBytesLike(left.Type) && LiteralParser.IsBytesLike(right.Type))
        {
            return true;
        }

        return left.Type == right.Type && left.Type != FieldType.None;
    }

    private FieldDefinition? TryResolve(ValueNode node)
    {
        if (node.IsQuoted)
        {
            return null;
        }

        if (registry.TryGetField(node.Text, out var field) || registry.TryGetField(node.Text.ToLowerInvariant(), out field))
        {
            _fields.Add(field);
            return field;
        }

        return null;
    }

    private FieldDefinition RequireField(ValueNode node, string notAFieldMessage)
    {
        if (TryResolve(node) is { } field)
        {
            return field;
        }

        var looksLikeLiteral = node.IsQuoted || node.Text.Length == 0 || !char.IsAsciiLetter(node.Text[0]) || node.Text.Contains(':');
        if (looksLikeLiteral)
        {
            throw new FilterSyntaxException($"“{node.Text}” não é um campo nem um protocolo. {notAFieldMessage}", node.Start, node.Length);
        }

        var suggestions = registry.Suggest(node.Text, 3);
        var hint = suggestions.Count > 0 ? $" Você quis dizer “{suggestions[0]}”?" : " Verifique o nome; esta versão ainda não decodifica todos os protocolos do Wireshark.";
        throw new FilterSyntaxException($"Campo ou protocolo desconhecido: “{node.Text}”.{hint}", node.Start, node.Length, suggestions);
    }

    private static FilterSyntaxException NoValue(FieldDefinition field, ValueNode node) =>
        new($"{field.Abbreviation} não tem valor para comparar; use apenas “{field.Abbreviation}” para testar se está presente.", node.Start, node.Length);

    private static RelationalOperator Mirror(RelationalOperator op) => op switch
    {
        RelationalOperator.Greater => RelationalOperator.Less,
        RelationalOperator.Less => RelationalOperator.Greater,
        RelationalOperator.GreaterOrEqual => RelationalOperator.LessOrEqual,
        RelationalOperator.LessOrEqual => RelationalOperator.GreaterOrEqual,
        _ => op,
    };

    private static string Describe(FieldType type) => type switch
    {
        FieldType.Boolean => "verdadeiro ou falso",
        FieldType.MacAddress => "um endereço MAC",
        FieldType.IPv4Address => "um endereço IPv4",
        FieldType.IPv6Address => "um endereço IPv6",
        FieldType.AbsoluteTime => "uma data e hora",
        FieldType.String => "um texto",
        FieldType.Bytes => "uma sequência de bytes",
        FieldType.Protocol => "um protocolo",
        FieldType.RelativeTime => "uma duração",
        _ when LiteralParser.IsInteger(type) => "um número",
        _ => "um valor",
    };
}
