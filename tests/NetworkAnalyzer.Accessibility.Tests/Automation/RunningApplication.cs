using System.Diagnostics;
using FlaUI.Core.AutomationElements;
using FlaUI.UIA3;
using NetworkAnalyzer.Infrastructure.Platform;
using FlaUIApplication = FlaUI.Core.Application;

namespace NetworkAnalyzer.Accessibility.Tests.Automation;

/// <summary>
/// Aplicação real em execução, dirigida por UI Automation (o mesmo canal usado por NVDA e Narrador).
/// Cada instância usa um diretório de dados isolado.
/// </summary>
internal sealed class RunningApplication : IDisposable
{
    private readonly string _dataDirectory;

    private RunningApplication(FlaUIApplication application, UIA3Automation automation, Window mainWindow, string dataDirectory)
    {
        Application = application;
        Automation = automation;
        MainWindow = mainWindow;
        _dataDirectory = dataDirectory;
    }

    public FlaUIApplication Application { get; }

    public UIA3Automation Automation { get; }

    public Window MainWindow { get; }

    public static RunningApplication Launch(params string[] arguments)
    {
        var dataDirectory = TestEnvironment.CreateDataDirectory();
        var startInfo = new ProcessStartInfo(TestEnvironment.ApplicationExecutable())
        {
            UseShellExecute = false,
            Environment = { [ApplicationPaths.DataDirectoryEnvironmentVariable] = dataDirectory },
        };
        foreach (var argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        var application = FlaUIApplication.Launch(startInfo);
        var automation = new UIA3Automation();
        try
        {
            var window = application.GetMainWindow(automation, TimeSpan.FromSeconds(30))
                ?? throw new InvalidOperationException("A janela principal não apareceu.");
            window.SetForeground();
            return new RunningApplication(application, automation, window, dataDirectory);
        }
        catch
        {
            automation.Dispose();
            application.Kill();
            application.Dispose();
            TestEnvironment.TryDelete(dataDirectory);
            throw;
        }
    }

    public AutomationElement? FocusedElement() => Automation.FocusedElement();

    /// <summary>Aguarda até que a condição seja verdadeira ou o tempo se esgote.</summary>
    public static bool WaitUntil(Func<bool> condition, TimeSpan? timeout = null)
    {
        var deadline = DateTime.UtcNow + (timeout ?? TimeSpan.FromSeconds(5));
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                if (condition())
                {
                    return true;
                }
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.COMException)
            {
                // Elementos podem ficar momentaneamente indisponíveis durante mudanças de foco.
            }

            Thread.Sleep(100);
        }

        return condition();
    }

    /// <summary>Nome acessível do elemento com foco, ou o nome do seu ancestral mais próximo com nome.</summary>
    public string? FocusedPaneName()
    {
        var element = FocusedElement();
        while (element is not null)
        {
            if (!string.IsNullOrEmpty(element.AutomationId)
                && element.AutomationId is "FilterBox" or "PacketList" or "PacketDetails" or "HexView" or "StatusText")
            {
                return element.Name;
            }

            element = element.Parent;
        }

        return null;
    }

    public void Dispose()
    {
        try
        {
            Application.Close();
            if (!WaitUntil(() => Application.HasExited, TimeSpan.FromSeconds(10)))
            {
                Application.Kill();
            }
        }
        finally
        {
            Automation.Dispose();
            Application.Dispose();
            TestEnvironment.TryDelete(_dataDirectory);
        }
    }
}
