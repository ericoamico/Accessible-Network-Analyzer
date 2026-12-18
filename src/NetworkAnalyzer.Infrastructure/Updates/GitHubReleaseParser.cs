using System.Globalization;
using System.Text.Json;
using NetworkAnalyzer.Core.Updates;

namespace NetworkAnalyzer.Infrastructure.Updates;

/// <summary>Lê a lista de releases da API do GitHub e escolhe a mais nova que tenha pacote e SHA-256.</summary>
internal static class GitHubReleaseParser
{
    public static UpdateRelease? FindNewest(string json, UpdateOptions options)
    {
        using var document = JsonDocument.Parse(json);
        if (document.RootElement.ValueKind != JsonValueKind.Array)
        {
            throw new JsonException("A resposta não é uma lista de releases.");
        }

        UpdateRelease? newest = null;
        foreach (var element in document.RootElement.EnumerateArray())
        {
            var release = TryRead(element, options);
            if (release is not null && (newest is null || release.Version > newest.Version))
            {
                newest = release;
            }
        }

        return newest;
    }

    private static UpdateRelease? TryRead(JsonElement element, UpdateOptions options)
    {
        if (Bool(element, "draft"))
        {
            return null;
        }

        var prerelease = Bool(element, "prerelease");
        if ((prerelease && !options.IncludePrereleases) || !SemanticVersion.TryParse(Text(element, "tag_name"), out var version))
        {
            return null;
        }

        if (version.IsPrerelease && !options.IncludePrereleases)
        {
            return null;
        }

        if (!element.TryGetProperty("assets", out var assets) || assets.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        var files = assets.EnumerateArray()
            .Select(a => (Name: Text(a, "name"), Url: Url(Text(a, "browser_download_url")), Size: Number(a, "size")))
            .Where(a => a.Name is not null && a.Url is not null)
            .ToList();
        var package = files.FirstOrDefault(a => a.Name!.EndsWith(options.PackageSuffix, StringComparison.OrdinalIgnoreCase));
        if (package.Name is null)
        {
            return null;
        }

        var checksum = files.FirstOrDefault(a => string.Equals(a.Name, package.Name + ".sha256", StringComparison.OrdinalIgnoreCase));
        if (checksum.Name is null)
        {
            return null;
        }

        var page = Url(Text(element, "html_url")) ?? package.Url!;
        var title = Text(element, "name");
        var published = DateTimeOffset.TryParse(Text(element, "published_at"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date)
            ? date
            : (DateTimeOffset?)null;
        return new UpdateRelease(
            version,
            Text(element, "tag_name")!,
            string.IsNullOrWhiteSpace(title) ? $"Versão {version}" : title.Trim(),
            Text(element, "body")?.Trim() ?? string.Empty,
            page,
            package.Url!,
            package.Name,
            package.Size,
            checksum.Url!,
            prerelease || version.IsPrerelease,
            published);
    }

    /// <summary>Só endereços HTTPS do GitHub: o pacote nunca é baixado de outro lugar.</summary>
    internal static Uri? Url(string? text) =>
        Uri.TryCreate(text, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps && IsGitHubHost(uri.Host) ? uri : null;

    internal static bool IsGitHubHost(string host) =>
        host.Equals("github.com", StringComparison.OrdinalIgnoreCase)
        || host.EndsWith(".github.com", StringComparison.OrdinalIgnoreCase)
        || host.EndsWith(".githubusercontent.com", StringComparison.OrdinalIgnoreCase);

    private static string? Text(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static bool Bool(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.True;

    private static long Number(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var number) ? number : 0;
}
