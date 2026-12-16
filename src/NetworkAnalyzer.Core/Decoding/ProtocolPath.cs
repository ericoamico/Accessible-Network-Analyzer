using System.Runtime.CompilerServices;

namespace NetworkAnalyzer.Core.Decoding;

/// <summary>
/// Sequência das camadas de protocolo de um pacote (p.ex. eth → ip → tcp → tls), representada por ids
/// numéricos do registro de protocolos. Valor inline, sem alocação, com até <see cref="MaxDepth"/> camadas.
/// </summary>
public struct ProtocolPath : IEquatable<ProtocolPath>
{
    public const int MaxDepth = 12;

    private ProtocolIdBuffer _ids;
    private byte _count;

    /// <summary>Quantidade de camadas registradas.</summary>
    public readonly int Count => _count;

    /// <summary>Indica que houve mais camadas do que <see cref="MaxDepth"/>; as excedentes foram descartadas.</summary>
    public bool Overflowed { readonly get; private set; }

    public readonly ushort this[int index]
    {
        get
        {
            ArgumentOutOfRangeException.ThrowIfNegative(index);
            ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(index, (int)_count);
            return _ids[index];
        }
    }

    /// <summary>Id da camada mais alta, ou 0 se vazio.</summary>
    public readonly ushort Top => _count == 0 ? (ushort)0 : _ids[_count - 1];

    public void Push(ushort protocolId)
    {
        if (_count >= MaxDepth)
        {
            Overflowed = true;
            return;
        }

        _ids[_count++] = protocolId;
    }

    public readonly bool Contains(ushort protocolId)
    {
        for (var i = 0; i < _count; i++)
        {
            if (_ids[i] == protocolId)
            {
                return true;
            }
        }

        return false;
    }

    public readonly ushort[] ToArray()
    {
        var result = new ushort[_count];
        for (var i = 0; i < _count; i++)
        {
            result[i] = _ids[i];
        }

        return result;
    }

    public readonly bool Equals(ProtocolPath other)
    {
        if (_count != other._count || Overflowed != other.Overflowed)
        {
            return false;
        }

        for (var i = 0; i < _count; i++)
        {
            if (_ids[i] != other._ids[i])
            {
                return false;
            }
        }

        return true;
    }

    public override readonly bool Equals(object? obj) => obj is ProtocolPath other && Equals(other);

    public override readonly int GetHashCode()
    {
        var hash = new HashCode();
        for (var i = 0; i < _count; i++)
        {
            hash.Add(_ids[i]);
        }

        return hash.ToHashCode();
    }

    public static bool operator ==(ProtocolPath left, ProtocolPath right) => left.Equals(right);

    public static bool operator !=(ProtocolPath left, ProtocolPath right) => !left.Equals(right);

    [InlineArray(MaxDepth)]
    private struct ProtocolIdBuffer
    {
        private ushort _element0;
    }
}
