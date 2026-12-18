using System.Globalization;
using System.Text;

namespace NetworkAnalyzer.Infrastructure.Updates;

/// <summary>
/// Script do PowerShell (5.1, presente em todo Windows 10/11) que substitui os arquivos da aplicação depois que ela
/// fecha. Os arquivos em uso não podem ser substituídos pelo próprio processo, por isso a cópia é feita fora dele.
/// O robocopy copia por cima, com novas tentativas, sem apagar nada da pasta de destino.
/// </summary>
internal static class UpdateInstallerScript
{
    public static readonly Encoding FileEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: true); // O PowerShell 5.1 só lê acentos em UTF-8 com BOM.

    public static string Build(int processId, string source, string target, string executable, string version, string resultFile, string logFile)
    {
        var script = new StringBuilder();
        script.AppendLine("# Instalador de atualização do Accessible Network Analyzer, gerado pela aplicação.");
        script.AppendLine("$ErrorActionPreference = 'Continue'");
        script.AppendLine(CultureInfo.InvariantCulture, $"$processId = {processId}");
        script.AppendLine(CultureInfo.InvariantCulture, $"$source = {Quote(TrimDirectory(source))}");
        script.AppendLine(CultureInfo.InvariantCulture, $"$target = {Quote(TrimDirectory(target))}");
        script.AppendLine(CultureInfo.InvariantCulture, $"$executable = {Quote(executable)}");
        script.AppendLine(CultureInfo.InvariantCulture, $"$version = {Quote(version)}");
        script.AppendLine(CultureInfo.InvariantCulture, $"$resultFile = {Quote(resultFile)}");
        script.AppendLine(CultureInfo.InvariantCulture, $"$logFile = {Quote(logFile)}");
        script.AppendLine("""
            function Write-Result([bool]$succeeded, [string]$message) {
                [ordered]@{ version = $version; succeeded = $succeeded; message = $message } |
                    ConvertTo-Json | Set-Content -LiteralPath $resultFile -Encoding UTF8
            }

            try { Wait-Process -Id $processId -Timeout 120 -ErrorAction Stop } catch { }

            if (Get-Process -Id $processId -ErrorAction SilentlyContinue) {
                Write-Result $false 'A aplicação não fechou a tempo; os arquivos não foram substituídos.'
            } else {
                & robocopy.exe $source $target /E /R:10 /W:1 /NP "/LOG:$logFile" | Out-Null
                $code = $LASTEXITCODE
                if ($code -lt 8) {
                    Write-Result $true $null
                    Remove-Item -LiteralPath $source -Recurse -Force -ErrorAction SilentlyContinue
                } else {
                    Write-Result $false "A cópia dos arquivos falhou (código $code do robocopy). Detalhes em $logFile."
                }
            }

            Start-Process -FilePath (Join-Path $target $executable) -WorkingDirectory $target
            """);
        return script.ToString();
    }

    /// <summary>Texto entre aspas simples do PowerShell, onde só a aspa simples precisa ser duplicada.</summary>
    internal static string Quote(string value)
    {
        if (value.Contains('\n', StringComparison.Ordinal) || value.Contains('\r', StringComparison.Ordinal))
        {
            throw new ArgumentException("O valor não pode conter quebras de linha.", nameof(value));
        }

        return "'" + value.Replace("'", "''", StringComparison.Ordinal) + "'";
    }

    // Uma barra final antes da aspa ("C:\pasta\") seria lida pelo robocopy como aspa escapada.
    private static string TrimDirectory(string path) => Path.TrimEndingDirectorySeparator(path);
}
