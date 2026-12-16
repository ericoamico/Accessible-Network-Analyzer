using System.Windows;
using Microsoft.Extensions.Logging;
using NetworkAnalyzer.Core.Storage;

namespace NetworkAnalyzer.App.Services;

/// <summary>Posição e tamanho persistidos de uma janela.</summary>
public sealed record WindowPlacement(double Left, double Top, double Width, double Height, bool IsMaximized);

/// <summary>Salva e restaura a posição da janela principal, garantindo que ela permaneça visível.</summary>
public sealed class WindowPlacementService(ISettingsStore settings, ILogger<WindowPlacementService> logger)
{
    public static readonly SettingKey<WindowPlacement?> MainWindowPlacement = new("ui.main-window.placement", null);

    internal const double MinimumWidth = 640;
    internal const double MinimumHeight = 480;

    public void Restore(Window window)
    {
        ArgumentNullException.ThrowIfNull(window);
        var saved = settings.Get(MainWindowPlacement);
        var screen = new Rect(
            SystemParameters.VirtualScreenLeft,
            SystemParameters.VirtualScreenTop,
            SystemParameters.VirtualScreenWidth,
            SystemParameters.VirtualScreenHeight);

        if (saved is null || !IsUsable(saved, screen))
        {
            return;
        }

        window.WindowStartupLocation = WindowStartupLocation.Manual;
        window.Left = saved.Left;
        window.Top = saved.Top;
        window.Width = saved.Width;
        window.Height = saved.Height;
        if (saved.IsMaximized)
        {
            window.WindowState = WindowState.Maximized;
        }
    }

    public void Save(Window window)
    {
        ArgumentNullException.ThrowIfNull(window);
        var bounds = window.WindowState == WindowState.Normal
            ? new Rect(window.Left, window.Top, window.Width, window.Height)
            : window.RestoreBounds;

        if (bounds.IsEmpty)
        {
            return;
        }

        var placement = new WindowPlacement(bounds.Left, bounds.Top, bounds.Width, bounds.Height, window.WindowState == WindowState.Maximized);
        try
        {
            // As escritas do armazenamento usam ConfigureAwait(false); bloquear aqui, no fechamento, não causa deadlock.
            settings.SetAsync(MainWindowPlacement, placement).GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Não foi possível salvar a posição da janela principal.");
        }
    }

    /// <summary>
    /// A posição é usável se tiver tamanho mínimo e se a barra de título (faixa superior) estiver dentro da área
    /// visível, para que a janela possa ser alcançada mesmo após a remoção de um monitor.
    /// </summary>
    internal static bool IsUsable(WindowPlacement placement, Rect virtualScreen)
    {
        if (!double.IsFinite(placement.Left) || !double.IsFinite(placement.Top)
            || !double.IsFinite(placement.Width) || !double.IsFinite(placement.Height)
            || placement.Width < MinimumWidth || placement.Height < MinimumHeight)
        {
            return false;
        }

        var titleBar = new Rect(placement.Left, placement.Top, placement.Width, 32);
        var visible = Rect.Intersect(titleBar, virtualScreen);
        return !visible.IsEmpty && visible.Width >= 100;
    }
}
