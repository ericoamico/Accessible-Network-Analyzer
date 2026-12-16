using NetworkAnalyzer.Core.Common;
using NetworkAnalyzer.Core.Filtering;
using NetworkAnalyzer.Core.Storage;

namespace NetworkAnalyzer.Core.Tests;

public class CommonTests
{
    [Theory]
    [InlineData(50, 200L, 25.0)]
    [InlineData(300, 200L, 100.0)]
    [InlineData(0, 0L, 100.0)]
    public void OperationProgress_Percent(long completed, long total, double expected)
    {
        Assert.Equal(expected, new OperationProgress("x", completed, total).Percent);
    }

    [Fact]
    public void OperationProgress_UnknownTotal_HasNoPercent()
    {
        Assert.Null(new OperationProgress("x", 10, null).Percent);
    }

    [Fact]
    public void FilterDiagnostic_Describe_UsesOneBasedColumn()
    {
        var diagnostic = new FilterDiagnostic(FilterDiagnosticSeverity.Error, "Campo desconhecido 'tcp.prot'.", 0, 8, ["tcp.port"]);

        Assert.Equal("Coluna 1: Campo desconhecido 'tcp.prot'.", diagnostic.Describe());
        Assert.Equal("Sem posição.", (diagnostic with { Start = -1, Message = "Sem posição." }).Describe());
    }

    [Fact]
    public void SettingKey_RejectsEmptyName()
    {
        Assert.Throws<ArgumentException>(() => new SettingKey<int>(" ", 0));
    }
}
