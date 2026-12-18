using NetworkAnalyzer.Core.Filtering;
using NetworkAnalyzer.Filtering.Syntax;

namespace NetworkAnalyzer.Filtering.Tests;

public class SyntaxTests
{
    [Theory]
    [InlineData("tcp.port == 80")]
    [InlineData("tcp.port eq 80")]
    [InlineData("ip.src==192.168.0.10&&udp")]
    [InlineData("not (dns or arp)")]
    [InlineData("!dns || tcp.port in {80 443, 8000..8010}")]
    [InlineData("ip.addr == 10.0.0.0/8 and ip.ttl >= 64")]
    [InlineData("eth.src == 00:11:22:33:44:55")]
    [InlineData("ipv6.addr == fe80::/10")]
    [InlineData("dns.qry.name contains \"exem\\\"plo\"")]
    [InlineData("TCP.PORT == 80 AND IP.TTL GT 1")]
    [InlineData("dns ^^ udp")]
    [InlineData("80 == tcp.port")]
    public void ValidExpressions_Compile(string expression) => Filters.Compile(expression);

    [Fact]
    public void Lexer_KeepsAddressesAndBytesAsSingleWords()
    {
        var tokens = Lexer.Tokenize("ipv6.addr == fe80::1/64 && eth.src == 00:11:22:33:44:55");
        Assert.Equal(
            [TokenKind.Word, TokenKind.Equal, TokenKind.Word, TokenKind.And, TokenKind.Word, TokenKind.Equal, TokenKind.Word, TokenKind.End],
            tokens.Select(t => t.Kind));
        Assert.Equal("fe80::1/64", tokens[2].Text);
        Assert.Equal(13, tokens[2].Start);
    }

    [Theory]
    [InlineData("", "O filtro está vazio.", 0)]
    [InlineData("tcp.port = 80", "Use “==” para comparar (um único “=” não é aceito).", 9)]
    [InlineData("tcp.port ==", "Esperado um valor depois de “==”, mas o filtro terminou.", 11)]
    [InlineData("(dns or arp", "O parêntese aberto na coluna 1 não foi fechado.", 0)]
    [InlineData("dns)", "Parêntese “)” sem o “(” correspondente.", 3)]
    [InlineData("dns &&", "O filtro terminou antes da hora: esperado um campo, protocolo ou “(” depois de “&&”.", 6)]
    [InlineData("dns udp", "Esperado um operador (como “==”, “contains” ou “in”) ou “&&”/“||” depois de “dns”, mas foi encontrado “udp”.", 4)]
    [InlineData("http.host == \"abc", "Texto entre aspas não foi fechado: falta a aspa final.", 13)]
    [InlineData("tcp.port in 80", "Depois de “in”, abra um conjunto entre chaves, por exemplo: tcp.port in {80 443}.", 12)]
    [InlineData("tcp.port in {80", "A chave aberta na coluna 13 não foi fechada.", 12)]
    [InlineData("tcp.port in {}", "O conjunto está vazio: inclua ao menos um valor entre as chaves.", 12)]
    [InlineData("tcp.port | udp", "Use “||” (ou “or”) para combinar condições (um único “|” não é aceito).", 9)]
    public void SyntaxErrors_HavePositionAndClearMessage(string expression, string message, int start)
    {
        var diagnostic = Filters.Error(expression);
        Assert.Equal(message, diagnostic.Message);
        Assert.Equal(start, diagnostic.Start);
        Assert.Equal($"Coluna {start + 1}: {message}", diagnostic.Describe());
    }

    [Theory]
    [InlineData("http.host matches \"a.*\"", "matches")]
    [InlineData("http.host ~ \"a\"", "matches")]
    [InlineData("eth.src[0:3] == 00:11:22", "Fatias")]
    [InlineData("len(http.host) > 3", "Funções")]
    [InlineData("tcp.flags & 0x02", "bit a bit")]
    [InlineData("ip.addr === 1.1.1.1", "===")]
    [InlineData("http.host == 'a'", "aspas duplas")]
    public void UnsupportedWiresharkSyntax_IsExplained(string expression, string fragment)
    {
        var diagnostic = Filters.Error(expression);
        Assert.Contains(fragment, diagnostic.Message, StringComparison.Ordinal);
        Assert.True(diagnostic.HasPosition);
    }
}
