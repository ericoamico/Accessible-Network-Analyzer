using NetworkAnalyzer.Core.Filtering;

namespace NetworkAnalyzer.Filtering.Tests;

public class BindingTests
{
    [Fact]
    public void UnknownField_SuggestsTheClosestName()
    {
        var diagnostic = Filters.Error("tcp.prot == 80");

        Assert.Equal("Campo ou protocolo desconhecido: “tcp.prot”. Você quis dizer “tcp.port”?", diagnostic.Message);
        Assert.Equal((0, 8), (diagnostic.Start, diagnostic.Length));
        Assert.Contains("tcp.port", diagnostic.Suggestions);
    }

    [Fact]
    public void UnknownFieldOnTheRight_IsReportedAtItsPosition()
    {
        var diagnostic = Filters.Error("udp && ip.scr == 1.2.3.4");

        Assert.Equal(7, diagnostic.Start);
        Assert.Contains("“ip.src”", diagnostic.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void UndecodedProtocol_SaysSoHonestly()
    {
        var diagnostic = Filters.Error("zzzzzz");
        Assert.Contains("ainda não decodifica", diagnostic.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("ip.ttl == 300", "O valor 300 está fora do intervalo de ip.ttl (0 a 255).")]
    [InlineData("tcp.port == -1", "O valor -1 está fora do intervalo de tcp.port (0 a 65535). Este campo não aceita números negativos.")]
    [InlineData("ip.ttl == abc", "ip.ttl espera um número inteiro (decimal ou hexadecimal, como 0x1f), mas recebeu “abc”.")]
    [InlineData("ip.src == 10.0.0.300", "“10.0.0.300” não é um endereço IPv4 válido.")]
    [InlineData("ip.src == exemplo.com", "“exemplo.com” não é um endereço IPv4 válido. Nomes de host não são resolvidos: use o endereço numérico.")]
    [InlineData("ip.src == fe80::1", "ip.src é um endereço IPv4, mas “fe80::1” é IPv6. Use ipv6.src.")]
    [InlineData("ip.src == 10.0.0.0/33", "Prefixo de rede inválido em “10.0.0.0/33”: depois da barra use um número de 0 a 32.")]
    [InlineData("ip.src > 10.0.0.0/8", "Prefixos de rede como “10.0.0.0/8” só podem ser usados com “==”, “!=” ou “in”.")]
    [InlineData("eth.src == 00:11:22", "“00:11:22” não é um endereço MAC válido para eth.src. Use seis pares hexadecimais, por exemplo 00:11:22:33:44:55.")]
    [InlineData("dns.qry.name == exemplo", "Coloque o texto entre aspas, por exemplo: dns.qry.name == \"exemplo\".")]
    [InlineData("tcp.flags.syn == sim", "tcp.flags.syn é verdadeiro ou falso: use true, false, 1 ou 0 (recebeu “sim”). Para testar se está presente, use só “tcp.flags.syn”.")]
    [InlineData("tcp.flags.syn > 0", "“>” não se aplica a tcp.flags.syn, que é verdadeiro ou falso. Use “==” ou “!=”.")]
    [InlineData("ip.ttl contains 4", "“contains” só se aplica a textos, bytes e protocolos; ip.ttl é um número. Use “==” para comparar.")]
    [InlineData("data.data contains zz", "“zz” não é uma sequência de bytes válida. Use pares hexadecimais separados por dois-pontos (por exemplo 47:45:54) ou um texto entre aspas.")]
    [InlineData("frame.time > 2026", "frame.time espera data e hora entre aspas no formato \"AAAA-MM-DD HH:MM:SS\" (hora local; acrescente Z para UTC), mas recebeu “2026”.")]
    [InlineData("tcp.port in {90..80}", "Intervalo invertido: 90 é maior que 80.")]
    [InlineData("\"abc\" == \"def\"", "“abc” não é um campo nem um protocolo. O lado esquerdo de uma comparação precisa ser um campo, por exemplo ip.ttl > 64.")]
    [InlineData("\"abc\" == ip.ttl", "ip.ttl espera um número inteiro (decimal ou hexadecimal, como 0x1f), mas recebeu “abc”.")]
    [InlineData("ip.src == ip.ttl", "Não é possível comparar ip.src (um endereço IPv4) com ip.ttl (um número).")]
    public void TypeErrors_ExplainTheExpectedFormat(string expression, string message)
    {
        var diagnostic = Filters.Error(expression);
        Assert.Equal(message, diagnostic.Message);
        Assert.True(diagnostic.HasPosition);
    }

    [Fact]
    public void ProtocolComparedToANumber_IsAnError()
    {
        var diagnostic = Filters.Error("dns == 300");
        Assert.Contains("sequência de bytes", diagnostic.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void BareBooleanField_CompilesWithAWarningAndSuggestion()
    {
        var result = Filters.Compiler.Compile("tcp.flags.syn");

        Assert.True(result.Success);
        var warning = Assert.Single(result.Diagnostics);
        Assert.Equal(FilterDiagnosticSeverity.Warning, warning.Severity);
        Assert.Equal(["tcp.flags.syn == 1"], warning.Suggestions);
    }

    [Fact]
    public void RequiredFields_ListOnlyWhatTheFilterReads()
    {
        var filter = Filters.Compile("tcp.port == 80 && !dns");

        Assert.Equal(["dns", "tcp.port"], filter.RequiredFields.Fields.Select(f => f.Abbreviation).Order(StringComparer.Ordinal));
        Assert.False(filter.RequiredFields.IsAll);
        Assert.Equal("tcp.port == 80 && !dns", filter.Expression);
    }

    [Theory]
    [InlineData("80")]
    [InlineData("0x50")]
    [InlineData("0120")]
    [InlineData("0b1010000")]
    public void IntegerLiterals_FollowWiresharkBases(string literal) =>
        Assert.True(Filters.Matches($"tcp.dstport == {literal}", Packets.TcpSyn(80)));
}
