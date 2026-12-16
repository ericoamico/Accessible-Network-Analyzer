namespace NetworkAnalyzer.Core.Common;

/// <summary>Progresso de uma operação longa (abrir arquivo, aplicar filtro, salvar).</summary>
/// <param name="Operation">Nome legível da operação, p.ex. "Aplicando filtro".</param>
/// <param name="Completed">Unidades concluídas (pacotes, bytes).</param>
/// <param name="Total">Total de unidades; nulo quando desconhecido.</param>
public sealed record OperationProgress(string Operation, long Completed, long? Total)
{
    /// <summary>Percentual de 0 a 100, ou nulo quando o total é desconhecido.</summary>
    public double? Percent =>
        Total is > 0 ? Math.Clamp(Completed * 100.0 / Total.Value, 0, 100) : (Total == 0 ? 100 : null);
}
