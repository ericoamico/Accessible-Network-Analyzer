using System.Reflection;

namespace NetworkAnalyzer.Architecture.Tests;

/// <summary>
/// Regras de dependência descritas em docs/PLANEJAMENTO.md, seção 3.1. Quebrar uma regra deve ser uma
/// decisão arquitetural explícita (com atualização deste teste e do documento), nunca um acidente.
/// </summary>
public class DependencyRulesTests
{
    private const string Core = "NetworkAnalyzer.Core";

    private static readonly string[] Implementations =
    [
        "NetworkAnalyzer.Capture",
        "NetworkAnalyzer.Decoding",
        "NetworkAnalyzer.Filtering",
        "NetworkAnalyzer.Analysis",
        "NetworkAnalyzer.Storage",
        "NetworkAnalyzer.Infrastructure",
    ];

    public static TheoryData<string> ImplementationProjects => new(Implementations);

    private static readonly string[] CaptureLibraries = ["SharpPcap", "PacketDotNet"];

    [Fact]
    public void Core_HasNoDependencies()
    {
        var project = SolutionLayout.ProjectPath(Core);

        Assert.Empty(SolutionLayout.ProjectReferences(project));
        Assert.Empty(SolutionLayout.PackageReferences(project));
    }

    [Theory]
    [MemberData(nameof(ImplementationProjects))]
    public void ImplementationProjects_DependOnlyOnCore(string projectName)
    {
        var references = SolutionLayout.ProjectReferences(SolutionLayout.ProjectPath(projectName));

        Assert.All(references, r => Assert.Equal(Core, r));
    }

    [Fact]
    public void OnlyCapture_ReferencesCaptureLibraries_AmongSourceProjects()
    {
        foreach (var project in SolutionLayout.SourceProjects)
        {
            var name = Path.GetFileNameWithoutExtension(project);
            var packages = SolutionLayout.PackageReferences(project);

            if (name == "NetworkAnalyzer.Capture")
            {
                Assert.DoesNotContain("PacketDotNet", packages);
                continue;
            }

            Assert.DoesNotContain(packages, p => CaptureLibraries.Contains(p, StringComparer.OrdinalIgnoreCase));
        }
    }

    [Fact]
    public void SourceProjects_NeverReferenceTestProjects()
    {
        foreach (var project in SolutionLayout.SourceProjects)
        {
            Assert.DoesNotContain(SolutionLayout.ProjectReferences(project), r => r.EndsWith(".Tests", StringComparison.Ordinal));
        }
    }

    [Fact]
    public void App_IsTheOnlyProjectReferencingImplementations()
    {
        var implementations = Implementations.ToHashSet(StringComparer.Ordinal);

        foreach (var project in SolutionLayout.SourceProjects)
        {
            var name = Path.GetFileNameWithoutExtension(project);
            if (name == "NetworkAnalyzer.App")
            {
                continue;
            }

            Assert.DoesNotContain(SolutionLayout.ProjectReferences(project), implementations.Contains);
        }
    }

    [Fact]
    public void AllSourceAndTestProjects_AreInTheSolution()
    {
        var solution = File.ReadAllText(Path.Combine(SolutionLayout.RootDirectory, "AccessibleNetworkAnalyzer.slnx"));

        foreach (var project in SolutionLayout.SourceProjects.Concat(SolutionLayout.TestProjects))
        {
            var relative = Path.GetRelativePath(SolutionLayout.RootDirectory, project).Replace('\\', '/');
            Assert.Contains(relative, solution.Replace('\\', '/'), StringComparison.Ordinal);
        }
    }

    [Fact]
    public void CompiledLibraries_DoNotLoadCaptureLibraries()
    {
        Assembly[] libraries =
        [
            typeof(Core.Packets.RawFrame).Assembly,
            typeof(Storage.StorageServiceCollectionExtensions).Assembly,
            typeof(Infrastructure.InfrastructureServiceCollectionExtensions).Assembly,
        ];

        foreach (var library in libraries)
        {
            Assert.DoesNotContain(
                library.GetReferencedAssemblies(),
                a => CaptureLibraries.Contains(a.Name, StringComparer.OrdinalIgnoreCase));
        }
    }
}
