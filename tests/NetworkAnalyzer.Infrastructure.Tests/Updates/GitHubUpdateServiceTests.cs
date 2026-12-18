using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using NetworkAnalyzer.Core.Common;
using NetworkAnalyzer.Core.Updates;
using NetworkAnalyzer.Infrastructure.Updates;

namespace NetworkAnalyzer.Infrastructure.Tests.Updates;

public sealed class GitHubUpdateServiceTests : IDisposable
{
    private const string Api = "https://api.github.com/repos/dono/projeto/releases?per_page=30";

    private readonly TestPaths _paths = new();
    private readonly FakeHandler _http = new();
    private readonly List<ProcessStartInfo> _started = [];
    private readonly string _install;

    public GitHubUpdateServiceTests()
    {
        _install = Path.Combine(_paths.Paths.DataDirectory, "instalacao");
        Directory.CreateDirectory(_install);
    }

    public void Dispose() => _paths.Dispose();

    private GitHubUpdateService Create(string current = "0.4.0-preview.1", bool release = true, bool prereleases = true) =>
        new(
            new UpdateOptions
            {
                RepositoryOwner = "dono",
                RepositoryName = "projeto",
                CurrentVersion = SemanticVersion.Parse(current),
                IsReleaseBuild = release,
                InstallDirectory = _install,
                IncludePrereleases = prereleases,
            },
            _paths.Paths,
            NullLogger<GitHubUpdateService>.Instance,
            _http,
            _started.Add);

    private static object Release(string tag, bool prerelease = false, bool draft = false, bool withChecksum = true, long size = 100)
    {
        var name = $"AccessibleNetworkAnalyzer-{tag.TrimStart('v')}-win-x64.zip";
        var assets = new List<object>
        {
            new { name, browser_download_url = $"https://github.com/dono/projeto/releases/download/{tag}/{name}", size },
        };
        if (withChecksum)
        {
            assets.Add(new { name = name + ".sha256", browser_download_url = $"https://github.com/dono/projeto/releases/download/{tag}/{name}.sha256", size = 90 });
        }

        return new
        {
            tag_name = tag,
            name = $"Accessible Network Analyzer {tag}",
            body = "Notas da versão.",
            html_url = $"https://github.com/dono/projeto/releases/tag/{tag}",
            draft,
            prerelease,
            published_at = "2026-12-18T10:00:00Z",
            assets,
        };
    }

    private void Releases(params object[] releases) => _http.Text[Api] = JsonSerializer.Serialize(releases);

    [Fact]
    public async Task Check_PicksTheNewestReleaseWithPackageAndChecksum()
    {
        Releases(
            Release("v0.4.0-preview.1", prerelease: true),
            Release("v0.5.0-preview.1", prerelease: true),
            Release("v0.6.0", draft: true),
            Release("v0.7.0", withChecksum: false),
            Release("versao-nova"),
            Release("v0.4.0-preview.2", prerelease: true));
        using var service = Create();

        var result = await service.CheckAsync(CancellationToken.None);

        Assert.True(result.IsUpdateAvailable);
        var release = result.Available!;
        Assert.Equal("0.5.0-preview.1", release.Version.ToString());
        Assert.Equal("v0.5.0-preview.1", release.Tag);
        Assert.True(release.IsPrerelease);
        Assert.Equal("AccessibleNetworkAnalyzer-0.5.0-preview.1-win-x64.zip", release.PackageName);
        Assert.EndsWith(".zip.sha256", release.ChecksumUrl.AbsolutePath, StringComparison.Ordinal);
        Assert.Equal("Notas da versão.", release.Notes);
        Assert.Contains(_http.Requests, r => r.Headers.UserAgent.ToString().StartsWith("AccessibleNetworkAnalyzer-Updater/0.4.0-preview.1", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Check_WithoutPrereleases_IgnoresThem()
    {
        Releases(Release("v0.5.0-preview.1", prerelease: true), Release("v0.4.1"));
        using var service = Create(current: "0.4.0", prereleases: false);

        var result = await service.CheckAsync(CancellationToken.None);

        Assert.Equal("0.4.1", result.Available?.Version.ToString());
    }

    [Fact]
    public async Task Check_WhenCurrentIsNewest_ReportsUpToDate()
    {
        Releases(Release("v0.4.0-preview.1", prerelease: true), Release("v0.3.0"));
        using var service = Create();

        var result = await service.CheckAsync(CancellationToken.None);

        Assert.False(result.IsUpdateAvailable);
        Assert.Equal("0.4.0-preview.1", result.CurrentVersion.ToString());
    }

    [Fact]
    public async Task Check_IgnoresPackagesOutsideGitHub()
    {
        _http.Text[Api] = JsonSerializer.Serialize(new[]
        {
            new
            {
                tag_name = "v9.0.0", draft = false, prerelease = false,
                assets = new[]
                {
                    new { name = "x-win-x64.zip", browser_download_url = "https://exemplo.com/x-win-x64.zip", size = 1L },
                    new { name = "x-win-x64.zip.sha256", browser_download_url = "https://exemplo.com/x-win-x64.zip.sha256", size = 1L },
                },
            },
        });
        using var service = Create();

        Assert.False((await service.CheckAsync(CancellationToken.None)).IsUpdateAvailable);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, "limitou")]
    [InlineData(HttpStatusCode.NotFound, "não foram encontradas")]
    [InlineData(HttpStatusCode.InternalServerError, "erro 500")]
    public async Task Check_HttpErrors_BecomeReadableMessages(HttpStatusCode status, string expected)
    {
        _http.Status[Api] = status;
        using var service = Create();

        var error = await Assert.ThrowsAsync<UpdateException>(() => service.CheckAsync(CancellationToken.None));

        Assert.Contains(expected, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Check_NetworkFailureAndGarbage_BecomeReadableMessages()
    {
        using var service = Create();
        _http.Failure = new HttpRequestException("Host desconhecido");
        Assert.Contains("conexão", (await Assert.ThrowsAsync<UpdateException>(() => service.CheckAsync(CancellationToken.None))).Message, StringComparison.Ordinal);

        _http.Failure = null;
        _http.Text[Api] = "<html>não é JSON</html>";
        Assert.Contains("não pôde ser lida", (await Assert.ThrowsAsync<UpdateException>(() => service.CheckAsync(CancellationToken.None))).Message, StringComparison.Ordinal);
    }

    private UpdateRelease PublishPackage(string version, byte[] zip, string? checksum = null)
    {
        var name = $"AccessibleNetworkAnalyzer-{version}-win-x64.zip";
        var url = $"https://github.com/dono/projeto/releases/download/v{version}/{name}";
        _http.Bytes[url] = zip;
        _http.Text[url + ".sha256"] = (checksum ?? Convert.ToHexStringLower(SHA256.HashData(zip))) + "  " + name + "\n";
        return new UpdateRelease(
            SemanticVersion.Parse(version), "v" + version, "t", "", new Uri("https://github.com/dono/projeto/releases"),
            new Uri(url), name, zip.Length, new Uri(url + ".sha256"), true, null);
    }

    private static byte[] Zip(params (string Name, string Content)[] entries)
    {
        using var memory = new MemoryStream();
        using (var archive = new ZipArchive(memory, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, content) in entries)
            {
                using var writer = new StreamWriter(archive.CreateEntry(name).Open());
                writer.Write(content);
            }
        }

        return memory.ToArray();
    }

    [Fact]
    public async Task Download_VerifiesTheChecksum_ExtractsAndReportsProgress()
    {
        var release = PublishPackage("0.5.0", Zip(("NetworkAnalyzer.App.exe", "exe"), ("runtimes/win-x64/native/e_sqlite3.dll", "dll")));
        using var service = Create();
        var progress = new List<OperationProgress>();

        var prepared = await service.DownloadAsync(release, new SyncProgress(progress.Add), CancellationToken.None);

        Assert.Equal("exe", File.ReadAllText(Path.Combine(prepared.StagingDirectory, "NetworkAnalyzer.App.exe")));
        Assert.True(File.Exists(Path.Combine(prepared.StagingDirectory, "runtimes", "win-x64", "native", "e_sqlite3.dll")));
        Assert.StartsWith(service.UpdatesDirectory, prepared.StagingDirectory, StringComparison.Ordinal);
        Assert.Equal(release.PackageSize, progress[^1].Completed);
        Assert.All(progress, p => Assert.Equal(GitHubUpdateService.OperationName, p.Operation));
        Assert.Empty(Directory.GetFiles(Path.GetDirectoryName(prepared.StagingDirectory)!, "*.zip*"));
    }

    [Fact]
    public async Task Download_WithWrongChecksum_FailsAndLeavesNothing()
    {
        var release = PublishPackage("0.5.0", Zip(("NetworkAnalyzer.App.exe", "exe")), checksum: new string('a', 64));
        using var service = Create();

        var error = await Assert.ThrowsAsync<UpdateException>(() => service.DownloadAsync(release, null, CancellationToken.None));

        Assert.Contains("SHA-256 não confere", error.Message, StringComparison.Ordinal);
        Assert.Empty(Directory.GetDirectories(service.UpdatesDirectory));
    }

    [Fact]
    public async Task Download_RejectsInvalidChecksumFiles_AndPackagesWithoutTheApplication()
    {
        using var service = Create();
        var invalid = PublishPackage("0.5.0", Zip(("NetworkAnalyzer.App.exe", "exe")), checksum: "não-é-hash");
        Assert.Contains("SHA-256 da atualização é inválido",
            (await Assert.ThrowsAsync<UpdateException>(() => service.DownloadAsync(invalid, null, CancellationToken.None))).Message, StringComparison.Ordinal);

        var empty = PublishPackage("0.5.1", Zip(("leia-me.txt", "nada")));
        Assert.Contains("não contém a aplicação",
            (await Assert.ThrowsAsync<UpdateException>(() => service.DownloadAsync(empty, null, CancellationToken.None))).Message, StringComparison.Ordinal);

        var notZip = PublishPackage("0.5.2", Encoding.UTF8.GetBytes("isto não é um zip"));
        Assert.Contains("não é um arquivo ZIP válido",
            (await Assert.ThrowsAsync<UpdateException>(() => service.DownloadAsync(notZip, null, CancellationToken.None))).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Download_RemovesPreviousDownloads()
    {
        using var service = Create();
        await service.DownloadAsync(PublishPackage("0.5.0", Zip(("NetworkAnalyzer.App.exe", "a"))), null, CancellationToken.None);

        var second = await service.DownloadAsync(PublishPackage("0.6.0", Zip(("NetworkAnalyzer.App.exe", "b"))), null, CancellationToken.None);

        Assert.Equal([Path.GetDirectoryName(second.StagingDirectory)], Directory.GetDirectories(service.UpdatesDirectory));
    }

    [Fact]
    public async Task LaunchInstaller_WritesTheScript_AndStartsPowerShellHidden()
    {
        using var service = Create();
        var prepared = await service.DownloadAsync(PublishPackage("0.5.0", Zip(("NetworkAnalyzer.App.exe", "exe"))), null, CancellationToken.None);

        service.LaunchInstaller(prepared, 4321);

        var info = Assert.Single(_started);
        Assert.Equal("powershell.exe", info.FileName);
        Assert.False(info.UseShellExecute);
        Assert.True(info.CreateNoWindow);
        Assert.Equal(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File"], info.ArgumentList.Take(7));
        var scriptPath = info.ArgumentList[7];
        var bytes = File.ReadAllBytes(scriptPath);
        Assert.Equal([0xEF, 0xBB, 0xBF], bytes.Take(3)); // UTF-8 com BOM, para o PowerShell 5.1 ler os acentos.
        var script = File.ReadAllText(scriptPath);
        Assert.Contains("$processId = 4321", script, StringComparison.Ordinal);
        Assert.Contains($"$target = '{_install}'", script, StringComparison.Ordinal);
        Assert.Contains("$version = '0.5.0'", script, StringComparison.Ordinal);
        Assert.Contains("robocopy.exe $source $target /E", script, StringComparison.Ordinal);
        Assert.DoesNotContain("/MIR", script, StringComparison.Ordinal); // Nunca apaga arquivos da pasta de destino.
        Assert.DoesNotContain("/PURGE", script, StringComparison.Ordinal);
    }

    [Fact]
    public async Task LaunchInstaller_RefusesDevelopmentBuilds()
    {
        using var service = Create(release: false);
        var prepared = await service.DownloadAsync(PublishPackage("0.5.0", Zip(("NetworkAnalyzer.App.exe", "exe"))), null, CancellationToken.None);

        Assert.Equal(UpdateInstallBlocker.DevelopmentBuild, service.InstallBlocker);
        var error = Assert.Throws<UpdateException>(() => service.LaunchInstaller(prepared, 1));
        Assert.Contains("compilação local", error.Message, StringComparison.Ordinal);
        Assert.Empty(_started);
    }

    [Fact]
    public void InstallBlocker_IsNone_ForAWritableReleaseInstall()
    {
        using var service = Create();
        Assert.Equal(UpdateInstallBlocker.None, service.InstallBlocker);
        Assert.Empty(Directory.GetFiles(_install));
    }

    [Fact]
    public void ScriptQuote_DoublesSingleQuotes_AndRejectsLineBreaks()
    {
        Assert.Equal("'C:\\Usuários\\D''Ávila\\App'", UpdateInstallerScript.Quote("C:\\Usuários\\D'Ávila\\App"));
        Assert.Throws<ArgumentException>(() => UpdateInstallerScript.Quote("a\nb"));
    }

    [Fact]
    public void ConsumeLastInstallResult_ReadsThePowerShellOutputOnce()
    {
        using var service = Create();
        Directory.CreateDirectory(service.UpdatesDirectory);
        var path = Path.Combine(service.UpdatesDirectory, "last-install.json");
        // Como o ConvertTo-Json/Set-Content -Encoding UTF8 do PowerShell 5.1 grava (com BOM).
        File.WriteAllText(path, "{\r\n    \"version\":  \"0.5.0\",\r\n    \"succeeded\":  true,\r\n    \"message\":  null\r\n}", new UTF8Encoding(true));

        Assert.Equal(new UpdateInstallResult("0.5.0", true, null), service.ConsumeLastInstallResult());
        Assert.False(File.Exists(path));
        Assert.Null(service.ConsumeLastInstallResult());

        File.WriteAllText(path, "lixo");
        Assert.Null(service.ConsumeLastInstallResult());
        Assert.False(File.Exists(path));
    }

    private sealed class SyncProgress(Action<OperationProgress> handler) : IProgress<OperationProgress>
    {
        public void Report(OperationProgress value) => handler(value);
    }

    private sealed class FakeHandler : HttpMessageHandler
    {
        public Dictionary<string, string> Text { get; } = [];

        public Dictionary<string, byte[]> Bytes { get; } = [];

        public Dictionary<string, HttpStatusCode> Status { get; } = [];

        public List<HttpRequestMessage> Requests { get; } = [];

        public Exception? Failure { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request);
            if (Failure is not null)
            {
                throw Failure;
            }

            var url = request.RequestUri!.AbsoluteUri;
            if (Status.TryGetValue(url, out var status))
            {
                return Task.FromResult(new HttpResponseMessage(status));
            }

            if (Bytes.TryGetValue(url, out var bytes))
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) });
            }

            return Task.FromResult(Text.TryGetValue(url, out var text)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(text) }
                : new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }
}
