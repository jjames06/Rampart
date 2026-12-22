// CODEMAP FILE: src/SiteCheck.App/App.xaml.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
// Role: WPF Application subclass. DispatcherUnhandledException so a failed check does not vanish the window. Applies the Windows contrast theme (ContrastTheme) at startup and whenever it or the system colours change.
// Called by: WPF entry (App.xaml).
// Calls: MainWindow.
// Invariants: Unhandled UI exceptions become a dialog, not a silent close.
// Sisters: Bastion (bastion-hardening) hardens the local Windows PC. bastion-web is the public storefront and hosts /rampart plus the GitHub asset redirect. oli-web-kits client brochures should already 404 the probe paths this checker GETs.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using System.ComponentModel;
using System.Windows;
using System.Windows.Threading;
using Microsoft.Win32;

namespace SiteCheck.App;

/// <summary>
/// WPF Application. Last-chance UI for unhandled exceptions so a failed check
/// does not vanish. See docs/CODEMAP.md.
/// </summary>
public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            if (args.ExceptionObject is Exception ex)
                ShowError(ex);
        };
        ApplyContrastTheme();
        // A contrast theme turned on or off (Left Alt + Left Shift + Print Screen, or Settings).
        SystemParameters.StaticPropertyChanged += OnSystemParameterChanged;
        // A change between contrast themes (for example Aquatic to Desert) or of one colour keeps
        // HighContrast true but changes the system colours. SystemEvents raises this on its own
        // thread; the work is queued after WPF has refreshed its SystemColors cache.
        SystemEvents.UserPreferenceChanged += OnUserPreferenceChanged;
        base.OnStartup(e);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        SystemParameters.StaticPropertyChanged -= OnSystemParameterChanged;
        SystemEvents.UserPreferenceChanged -= OnUserPreferenceChanged;
        base.OnExit(e);
    }

    private void OnSystemParameterChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(SystemParameters.HighContrast)) QueueContrastTheme();
    }

    private void OnUserPreferenceChanged(object? sender, UserPreferenceChangedEventArgs e)
    {
        if (e.Category is UserPreferenceCategory.Color or UserPreferenceCategory.Accessibility or UserPreferenceCategory.General)
            QueueContrastTheme();
    }

    private void QueueContrastTheme() =>
        Dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(ApplyContrastTheme));

    private void ApplyContrastTheme()
    {
        try
        {
            ContrastTheme.Apply(Resources, SystemParameters.HighContrast);
            foreach (Window w in Windows) DarkTitleBar.Refresh(w);
        }
        catch (Exception)
        {
            // Colours only. The window keeps the colours it has; nothing else depends on this.
        }
    }

    private void OnUnhandled(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        ShowError(e.Exception);
        e.Handled = true;
    }

    private static void ShowError(Exception ex)
    {
        MessageBox.Show(
            "Rampart stopped the last action. Nothing was sent off this computer except the check you started, if one had begun.\n\n" +
            ex.GetType().Name + ": " + ex.Message + "\n\nYou can try again. If it keeps happening, email Info@operationlockedin.com with this text.",
            "Rampart",
            MessageBoxButton.OK,
            MessageBoxImage.None);
    }
}
