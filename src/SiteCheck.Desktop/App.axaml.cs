// CODEMAP FILE: src/SiteCheck.Desktop/App.axaml.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
// Role: Avalonia application host. Creates MainWindow. Applies high contrast (ContrastPalette) at startup and when the platform's contrast preference changes.
// Called by: Program.cs BuildAvaloniaApp.
// Calls: MainWindow.
// Invariants: STAThread is on Program.cs, not here.
// Sisters: Bastion (bastion-hardening) hardens the local Windows PC. bastion-web is the public storefront and hosts /rampart plus the GitHub asset redirect. oli-web-kits client brochures should already 404 the probe paths this checker GETs.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Platform;
using Avalonia.Threading;

namespace SiteCheck.Desktop;

/// <summary>
/// Avalonia application host. Creates MainWindow. See docs/CODEMAP.md.
/// </summary>
public partial class App : Application
{
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            // Keep the window up. The run path already maps unexpected errors to CheckException.
            _ = args.ExceptionObject;
        };
        // High contrast: Avalonia reports the platform's preference (PlatformColorValues.ContrastPreference)
        // and raises ColorValuesChanged when it changes. It does not expose the system colours, so
        // SystemPalette reads them on Windows and uses a fixed high contrast palette elsewhere.
        ApplyContrast(PlatformSettings?.GetColorValues());
        if (PlatformSettings is { } settings)
            settings.ColorValuesChanged += (_, values) => Dispatcher.UIThread.Post(() => ApplyContrast(values));
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
            desktop.MainWindow = new MainWindow();
        base.OnFrameworkInitializationCompleted();
    }

    private void ApplyContrast(PlatformColorValues? values)
    {
        try
        {
            var high = values?.ContrastPreference == ColorContrastPreference.High;
            ContrastPalette.Apply(Resources, high, high ? SystemPalette.Current() : SystemPalette.Fallback);
        }
        catch (Exception)
        {
            // Colours only. The window keeps the colours it has; nothing else depends on this.
        }
    }
}
