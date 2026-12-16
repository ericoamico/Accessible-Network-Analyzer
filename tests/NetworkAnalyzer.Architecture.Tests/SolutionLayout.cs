using System.Xml.Linq;

namespace NetworkAnalyzer.Architecture.Tests;

/// <summary>Leitura dos arquivos de projeto da solução para verificação das regras de dependência.</summary>
internal static class SolutionLayout
{
    private static readonly Lazy<string> Root = new(FindRoot);

    public static string RootDirectory => Root.Value;

    public static IEnumerable<string> SourceProjects =>
        Directory.GetFiles(Path.Combine(RootDirectory, "src"), "*.csproj", SearchOption.AllDirectories);

    public static IEnumerable<string> TestProjects =>
        Directory.GetFiles(Path.Combine(RootDirectory, "tests"), "*.csproj", SearchOption.AllDirectories);

    public static string ProjectPath(string name) =>
        Path.Combine(RootDirectory, "src", name, name + ".csproj");

    public static IReadOnlyList<string> ProjectReferences(string projectPath) =>
        XDocument.Load(projectPath)
            .Descendants("ProjectReference")
            .Select(e => Path.GetFileNameWithoutExtension(e.Attribute("Include")!.Value.Replace('\\', Path.DirectorySeparatorChar)))
            .ToList();

    public static IReadOnlyList<string> PackageReferences(string projectPath) =>
        XDocument.Load(projectPath)
            .Descendants("PackageReference")
            .Select(e => e.Attribute("Include")!.Value)
            .ToList();

    private static string FindRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "AccessibleNetworkAnalyzer.slnx")))
        {
            directory = directory.Parent;
        }

        return directory?.FullName
            ?? throw new InvalidOperationException("Raiz da solução (AccessibleNetworkAnalyzer.slnx) não encontrada.");
    }
}
