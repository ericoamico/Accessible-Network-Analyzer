using System.Reflection;

namespace NetworkAnalyzer.Accessibility.Tests;

internal static class TestEnvironment
{
    public static string RepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "AccessibleNetworkAnalyzer.slnx")))
        {
            directory = directory.Parent;
        }

        return directory?.FullName ?? throw new InvalidOperationException("Raiz do repositório não encontrada.");
    }

    /// <summary>Executável da aplicação compilado na mesma configuração (Debug/Release) dos testes.</summary>
    public static string ApplicationExecutable()
    {
        var configuration = typeof(TestEnvironment).Assembly.GetCustomAttribute<AssemblyConfigurationAttribute>()?.Configuration ?? "Debug";
        var path = Path.Combine(RepositoryRoot(), "src", "NetworkAnalyzer.App", "bin", configuration, "net10.0-windows", "NetworkAnalyzer.App.exe");
        return File.Exists(path)
            ? path
            : throw new FileNotFoundException($"Executável da aplicação não encontrado. Compile a solução antes. Caminho esperado: {path}", path);
    }

    public static string CreateDataDirectory() =>
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "ana-ui-tests", Guid.NewGuid().ToString("N"))).FullName;

    public static void TryDelete(string directory)
    {
        try
        {
            Directory.Delete(directory, recursive: true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}
