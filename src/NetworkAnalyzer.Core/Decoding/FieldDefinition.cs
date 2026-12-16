namespace NetworkAnalyzer.Core.Decoding;

/// <summary>Tipo de dado de um campo de protocolo; determina parsing de literais em filtros e formatação.</summary>
public enum FieldType : byte
{
    /// <summary>Marca a presença de um protocolo (p.ex. <c>dns</c>); não carrega valor.</summary>
    Protocol,
    /// <summary>Campo sem valor próprio (agrupador ou presença, p.ex. uma opção TCP).</summary>
    None,
    Boolean,
    UInt8,
    UInt16,
    UInt24,
    UInt32,
    UInt48,
    UInt64,
    Int8,
    Int16,
    Int32,
    Int64,
    IPv4Address,
    IPv6Address,
    MacAddress,
    Bytes,
    String,
    AbsoluteTime,
    RelativeTime,
    FrameNumber,
}

/// <summary>Base numérica preferida para exibir campos inteiros.</summary>
public enum IntegerDisplay : byte
{
    Decimal,
    Hexadecimal,
    DecimalAndHexadecimal,
}

/// <summary>
/// Definição estática de um campo declarado por um dissector. A mesma definição é usada pela árvore de
/// detalhes (nome acessível), pelo compilador de filtros (abreviação e tipo), pelo autocompletar e pelas colunas.
/// </summary>
/// <remarks>
/// Instâncias são criadas uma vez por dissector e comparadas por referência, o que permite consultas
/// rápidas em <see cref="FieldInterest"/> no caminho quente.
/// </remarks>
public sealed class FieldDefinition
{
    public FieldDefinition(
        string abbreviation,
        string displayName,
        FieldType type,
        string? description = null,
        IntegerDisplay integerDisplay = IntegerDisplay.Decimal,
        IReadOnlyDictionary<ulong, string>? valueNames = null,
        ulong bitmask = 0)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(abbreviation);
        ArgumentException.ThrowIfNullOrWhiteSpace(displayName);
        if (!IsValidAbbreviation(abbreviation))
        {
            throw new ArgumentException(
                $"Abreviação de campo inválida: '{abbreviation}'. Use segmentos minúsculos separados por ponto (p.ex. 'tcp.srcport').",
                nameof(abbreviation));
        }

        if (bitmask != 0 && type is not (FieldType.Boolean or FieldType.UInt8 or FieldType.UInt16 or FieldType.UInt24 or FieldType.UInt32 or FieldType.UInt48 or FieldType.UInt64))
        {
            throw new ArgumentException("Máscara de bits só é permitida em campos booleanos ou inteiros sem sinal.", nameof(bitmask));
        }

        Abbreviation = abbreviation;
        DisplayName = displayName;
        Type = type;
        Description = description;
        IntegerDisplay = integerDisplay;
        ValueNames = valueNames;
        Bitmask = bitmask;
        ProtocolId = abbreviation.Split('.', 2)[0];
    }

    /// <summary>Nome usado em filtros, p.ex. <c>tcp.srcport</c>.</summary>
    public string Abbreviation { get; }

    /// <summary>Nome legível, anunciado pelo leitor de tela, p.ex. "Porta de origem".</summary>
    public string DisplayName { get; }

    public FieldType Type { get; }

    public string? Description { get; }

    public IntegerDisplay IntegerDisplay { get; }

    /// <summary>Nomes de valores conhecidos (p.ex. 6 → "TCP" em <c>ip.proto</c>).</summary>
    public IReadOnlyDictionary<ulong, string>? ValueNames { get; }

    /// <summary>Máscara de bits para campos que ocupam parte de um inteiro (flags); 0 quando não se aplica.</summary>
    public ulong Bitmask { get; }

    /// <summary>Primeiro segmento da abreviação (p.ex. <c>tcp</c>).</summary>
    public string ProtocolId { get; }

    public bool IsProtocol => Type == FieldType.Protocol;

    public override string ToString() => Abbreviation;

    /// <summary>Segmentos com letras minúsculas, dígitos, '_' ou '-', separados por ponto; o primeiro começa com letra.</summary>
    public static bool IsValidAbbreviation(string abbreviation)
    {
        if (string.IsNullOrEmpty(abbreviation) || abbreviation[0] is < 'a' or > 'z')
        {
            return false;
        }

        var previousWasDot = false;
        foreach (var c in abbreviation)
        {
            if (c == '.')
            {
                if (previousWasDot)
                {
                    return false;
                }

                previousWasDot = true;
                continue;
            }

            previousWasDot = false;
            if (c is not ((>= 'a' and <= 'z') or (>= '0' and <= '9') or '_' or '-'))
            {
                return false;
            }
        }

        return !previousWasDot;
    }
}

/// <summary>Descrição de um protocolo registrado.</summary>
/// <param name="Id">Identificador usado em filtros (p.ex. <c>tcp</c>).</param>
/// <param name="ShortName">Nome curto exibido na coluna Protocolo (p.ex. "TCP").</param>
/// <param name="FullName">Nome completo, usado na árvore (p.ex. "Transmission Control Protocol").</param>
public sealed record ProtocolDescriptor(string Id, string ShortName, string FullName);
