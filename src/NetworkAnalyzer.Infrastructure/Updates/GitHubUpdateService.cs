using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using NetworkAnalyzer.Core.Common;
using NetworkAnalyzer.Core.Updates;

namespace NetworkAnalyzer.Infrastructure.Updates;

/// <summary>
/// Atualizador baseado nas releases do GitHub. Verificar e baixar não alteram a instalação; o pacote só é usado
/// se o SHA-256 publicado conferir. A substituição dos arquivos é feita por um script, depois que a aplicação fecha.
/// </summary>
public sealed class GitHubUpdateService : IUpdateService, IDisposable
{
    public const string OperationName = "Baixando atualização";

    private const string ResultFileName = "last-install.json";

    private readonly UpdateOptions _options;
    private readonly ILogger<GitHubUpdateService> _logger;
    private readonly HttpClient _http;
    private readonly Action<ProcessStartInfo> _startProcess;
    private readonly Lazy<UpdateInstallBlocker> _blocker;

    public GitHubUpdateService(UpdateOptions options, IApplicationPaths paths, ILogger<GitHubUpdateService> logger)
        : this(options, paths, logger, null, null)
    {
    }

    internal GitHubUpdateService(
        UpdateOptions options,
        IApplicationPaths paths,
        ILogger<GitHubUpdateService> logger,
        HttpMessageHandler? handler,
        Action<ProcessStartInfo>? startProcess)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(paths);
        ArgumentNullException.ThrowIfNull(logger);
        _options = options;
        _logger = logger;
        UpdatesDirectory = Path.Combine(paths.DataDirectory, "updates");
        _http = handler is null ? new HttpClient() : new HttpClient(handler, disposeHandler: false);
        _http.Timeout = TimeSpan.FromMinutes(10);
        _http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("AccessibleNetworkAnalyzer-Updater", options.CurrentVersion.ToString()));
        _startProcess = startProcess ?? (info => Process.Start(info)?.Dispose());
        _blocker = new Lazy<UpdateInstallBlocker>(ComputeBlocker);
    }

    public SemanticVersion CurrentVersion => _options.CurrentVersion;

    public UpdateInstallBlocker InstallBlocker => _blocker.Value;

    public string InstallDirectory => _options.InstallDirectory;

    /// <summary>Pasta dos pacotes baixados, do script e do resultado da instalação.</summary>
    public string UpdatesDirectory { get; }

    public async Task<UpdateCheckResult> CheckAsync(CancellationToken cancellationToken)
    {
        var address = new Uri(_options.ApiBaseAddress,
            $"repos/{Uri.EscapeDataString(_options.RepositoryOwner)}/{Uri.EscapeDataString(_options.RepositoryName)}/releases?per_page=30");
        using var request = new HttpRequestMessage(HttpMethod.Get, address);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        request.Headers.Add("X-GitHub-Api-Version", "2022-11-28");

        string json;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(30));
            using var response = await _http.SendAsync(request, timeout.Token).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                throw new UpdateException(DescribeStatus(response.StatusCode));
            }

            json = await response.Content.ReadAsStringAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new UpdateException("O GitHub não respondeu a tempo. Verifique a conexão com a internet e tente de novo.");
        }
        catch (HttpRequestException ex)
        {
            _logger.LogWarning(ex, "Falha ao consultar as releases.");
            throw new UpdateException($"Não foi possível consultar as atualizações. Verifique a conexão com a internet. ({ex.Message})", ex);
        }

        UpdateRelease? newest;
        try
        {
            newest = GitHubReleaseParser.FindNewest(json, _options);
        }
        catch (JsonException ex)
        {
            _logger.LogWarning(ex, "Resposta de releases ilegível.");
            throw new UpdateException("A resposta do GitHub sobre as atualizações não pôde ser lida.", ex);
        }

        _logger.LogInformation("Verificação de atualizações: em uso {Current}, mais recente {Newest}.", CurrentVersion, newest?.Version.ToString() ?? "nenhuma");
        return new UpdateCheckResult(CurrentVersion, newest is not null && newest.Version > CurrentVersion ? newest : null);
    }

    public async Task<PreparedUpdate> DownloadAsync(UpdateRelease release, IProgress<OperationProgress>? progress, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(release);
        var versionDirectory = Path.Combine(UpdatesDirectory, SafeName(release.Version.ToString()));
        Directory.CreateDirectory(UpdatesDirectory);
        RemoveOldDownloads(versionDirectory);
        Directory.CreateDirectory(versionDirectory);

        var expected = await DownloadChecksumAsync(release, cancellationToken).ConfigureAwait(false);
        var package = Path.Combine(versionDirectory, "package.zip");
        var partial = package + ".part";
        try
        {
            var actual = await DownloadPackageAsync(release, partial, progress, cancellationToken).ConfigureAwait(false);
            if (!string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase))
            {
                throw new UpdateException("O pacote baixado está corrompido: o SHA-256 não confere com o publicado. Nada foi alterado; tente de novo.");
            }

            File.Move(partial, package, overwrite: true);
            var staging = Path.Combine(versionDirectory, "app");
            if (Directory.Exists(staging))
            {
                Directory.Delete(staging, recursive: true);
            }

            try
            {
                ZipFile.ExtractToDirectory(package, staging);
            }
            catch (InvalidDataException ex)
            {
                throw new UpdateException("O pacote baixado não é um arquivo ZIP válido. Nada foi alterado.", ex);
            }

            if (!File.Exists(Path.Combine(staging, _options.ExecutableName)))
            {
                throw new UpdateException($"O pacote da versão {release.Version} não contém a aplicação ({_options.ExecutableName}). Nada foi alterado.");
            }

            File.Delete(package);
            _logger.LogInformation("Atualização {Version} baixada e conferida em {Staging}.", release.Version, staging);
            return new PreparedUpdate(release, staging);
        }
        catch (Exception ex) when (ex is OperationCanceledException or UpdateException or IOException or UnauthorizedAccessException or HttpRequestException)
        {
            TryDeleteDirectory(versionDirectory);
            if (ex is IOException or UnauthorizedAccessException)
            {
                _logger.LogWarning(ex, "Falha ao gravar a atualização.");
                throw new UpdateException($"Não foi possível gravar a atualização em {UpdatesDirectory}: {ex.Message}", ex);
            }

            if (ex is HttpRequestException)
            {
                _logger.LogWarning(ex, "Falha ao baixar a atualização.");
                throw new UpdateException($"O download da atualização falhou. Verifique a conexão e tente de novo. ({ex.Message})", ex);
            }

            throw;
        }
    }

    public void LaunchInstaller(PreparedUpdate update, int processIdToWaitFor)
    {
        ArgumentNullException.ThrowIfNull(update);
        var blocker = InstallBlocker;
        if (blocker != UpdateInstallBlocker.None)
        {
            throw new UpdateException(blocker.Describe(InstallDirectory));
        }

        if (!File.Exists(Path.Combine(update.StagingDirectory, _options.ExecutableName)))
        {
            throw new UpdateException("Os arquivos da atualização não foram encontrados. Baixe-a de novo.");
        }

        var script = UpdateInstallerScript.Build(
            processIdToWaitFor,
            update.StagingDirectory,
            InstallDirectory,
            _options.ExecutableName,
            update.Release.Version.ToString(),
            Path.Combine(UpdatesDirectory, ResultFileName),
            Path.Combine(UpdatesDirectory, "install.log"));
        var scriptPath = Path.Combine(UpdatesDirectory, "install-update.ps1");
        File.WriteAllText(scriptPath, script, UpdateInstallerScript.FileEncoding);

        var info = new ProcessStartInfo("powershell.exe")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = UpdatesDirectory,
        };
        foreach (var argument in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", scriptPath })
        {
            info.ArgumentList.Add(argument);
        }

        _logger.LogInformation("Iniciando o instalador da versão {Version} (aguarda o processo {ProcessId}).", update.Release.Version, processIdToWaitFor);
        try
        {
            _startProcess(info);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or PlatformNotSupportedException)
        {
            throw new UpdateException($"Não foi possível iniciar o instalador da atualização (PowerShell): {ex.Message}", ex);
        }
    }

    public UpdateInstallResult? ConsumeLastInstallResult()
    {
        var path = Path.Combine(UpdatesDirectory, ResultFileName);
        if (!File.Exists(path))
        {
            return null;
        }

        try
        {
            var result = JsonSerializer.Deserialize<UpdateInstallResult>(File.ReadAllText(path), JsonOptions);
            return result is null || string.IsNullOrWhiteSpace(result.Version) ? null : result;
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            _logger.LogWarning(ex, "Resultado da última atualização ilegível.");
            return null;
        }
        finally
        {
            try
            {
                File.Delete(path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _logger.LogWarning(ex, "Não foi possível apagar {Path}.", path);
            }
        }
    }

    public void Dispose() => _http.Dispose();

    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    private UpdateInstallBlocker ComputeBlocker()
    {
        if (!_options.IsReleaseBuild)
        {
            return UpdateInstallBlocker.DevelopmentBuild;
        }

        try
        {
            var probe = Path.Combine(InstallDirectory, $".write-test-{Guid.NewGuid():N}");
            using (new FileStream(probe, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose))
            {
            }

            return UpdateInstallBlocker.None;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogInformation("A pasta {Directory} não aceita gravação: {Message}", InstallDirectory, ex.Message);
            return UpdateInstallBlocker.InstallDirectoryNotWritable;
        }
    }

    private async Task<string> DownloadChecksumAsync(UpdateRelease release, CancellationToken cancellationToken)
    {
        string text;
        try
        {
            using var response = await _http.GetAsync(release.ChecksumUrl, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                throw new UpdateException(DescribeStatus(response.StatusCode));
            }

            text = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (HttpRequestException ex)
        {
            throw new UpdateException($"Não foi possível baixar o SHA-256 da atualização. ({ex.Message})", ex);
        }

        var hash = text.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? string.Empty;
        if (hash.Length != 64 || !hash.All(char.IsAsciiHexDigit))
        {
            throw new UpdateException("O arquivo com o SHA-256 da atualização é inválido. Nada foi alterado.");
        }

        return hash;
    }

    private async Task<string> DownloadPackageAsync(UpdateRelease release, string destination, IProgress<OperationProgress>? progress, CancellationToken cancellationToken)
    {
        using var response = await _http.GetAsync(release.PackageUrl, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new UpdateException(DescribeStatus(response.StatusCode));
        }

        var total = release.PackageSize > 0 ? release.PackageSize : response.Content.Headers.ContentLength;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        await using var source = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        await using var target = new FileStream(destination, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true);
        var buffer = new byte[81920];
        long received = 0;
        long reported = 0;
        progress?.Report(new OperationProgress(OperationName, 0, total));
        int read;
        while ((read = await source.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
        {
            hash.AppendData(buffer, 0, read);
            await target.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            received += read;
            if (received - reported >= 1024 * 1024)
            {
                reported = received;
                progress?.Report(new OperationProgress(OperationName, received, total));
            }
        }

        progress?.Report(new OperationProgress(OperationName, received, total));
        if (release.PackageSize > 0 && received != release.PackageSize)
        {
            throw new UpdateException($"O download foi interrompido ({received} de {release.PackageSize} bytes). Nada foi alterado; tente de novo.");
        }

        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    private void RemoveOldDownloads(string keep)
    {
        foreach (var directory in Directory.EnumerateDirectories(UpdatesDirectory))
        {
            if (!string.Equals(Path.GetFullPath(directory), Path.GetFullPath(keep), StringComparison.OrdinalIgnoreCase))
            {
                TryDeleteDirectory(directory);
            }
        }
    }

    private void TryDeleteDirectory(string directory)
    {
        try
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogWarning(ex, "Não foi possível apagar {Directory}.", directory);
        }
    }

    private static string SafeName(string version) =>
        string.Concat(version.Select(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' ? c : '_'));

    private static string DescribeStatus(HttpStatusCode status) => status switch
    {
        HttpStatusCode.Forbidden or HttpStatusCode.TooManyRequests =>
            "O GitHub limitou temporariamente as consultas deste computador. Tente de novo mais tarde.",
        HttpStatusCode.NotFound => "As atualizações não foram encontradas no GitHub (repositório ou arquivo inexistente).",
        _ => $"O GitHub respondeu com erro {(int)status} ao procurar atualizações. Tente de novo mais tarde.",
    };
}
