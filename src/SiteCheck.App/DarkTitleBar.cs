// CODEMAP FILE: src/SiteCheck.App/DarkTitleBar.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.5
// Role: Makes the Windows title bar match the dark app instead of showing a white bar above dark content.
// Called by: MainWindow and the text windows it opens (About, Lawful use, Licence, Saved report).
// Calls: dwmapi DwmSetWindowAttribute only. No registry writes, no settings changed.
// Invariants: Cosmetic only. Every call is best effort: on a Windows build that lacks an attribute the title bar simply stays as Windows draws it.
// Sisters: Bastion (bastion-hardening) hardens the local Windows PC. bastion-web is the public storefront and hosts /rampart plus the GitHub asset redirect. oli-web-kits client brochures should already 404 the probe paths this checker GETs.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace SiteCheck.App;

/// <summary>
/// Asks Windows to draw the title bar dark with the app's navy and light text, so Rampart blends in
/// with dark Windows (Task Manager, Settings) instead of showing a white bar. Windows 10 20H1 and later
/// use the dark flag. Windows 11 also takes an exact caption colour. Older builds ignore both.
/// </summary>
internal static class DarkTitleBar
{
    private const int DwmaUseImmersiveDarkModeBefore20H1 = 19;
    private const int DwmaUseImmersiveDarkMode = 20;
    private const int DwmaBorderColor = 34;
    private const int DwmaCaptionColor = 35;
    private const int DwmaTextColor = 36;

    // COLORREF is 0x00BBGGRR. Navy900 #0C1220, line #243247, text #F8FAFC.
    private const int CaptionNavy900 = 0x20120C;
    private const int BorderLine = 0x473224;
    private const int TextLight = 0xFCFAF8;

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

    /// <summary>Applies the dark title bar when the window gets its handle (or now, if it already has one).</summary>
    public static void Apply(Window window)
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 17763)) return;
        window.SourceInitialized += (_, _) => ApplyNow(window);
        if (new WindowInteropHelper(window).Handle != IntPtr.Zero) ApplyNow(window);
    }

    /// <summary>Applies or clears the custom title bar after a contrast theme change.</summary>
    public static void Refresh(Window window)
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 17763)) return;
        if (new WindowInteropHelper(window).Handle != IntPtr.Zero) ApplyNow(window);
    }

    // DWMWA_COLOR_DEFAULT: Windows draws its own caption, text and border colour.
    private const int ColorDefault = unchecked((int)0xFFFFFFFF);

    private static void ApplyNow(Window window)
    {
        try
        {
            var hwnd = new WindowInteropHelper(window).Handle;
            if (hwnd == IntPtr.Zero) return;
            if (SystemParameters.HighContrast)
            {
                // A contrast theme: let Windows draw the title bar in the user's own colours.
                var off = 0;
                DwmSetWindowAttribute(hwnd, DwmaUseImmersiveDarkMode, ref off, sizeof(int));
                if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000)) return;
                var reset = ColorDefault;
                DwmSetWindowAttribute(hwnd, DwmaCaptionColor, ref reset, sizeof(int));
                reset = ColorDefault;
                DwmSetWindowAttribute(hwnd, DwmaTextColor, ref reset, sizeof(int));
                reset = ColorDefault;
                DwmSetWindowAttribute(hwnd, DwmaBorderColor, ref reset, sizeof(int));
                return;
            }
            var on = 1;
            if (DwmSetWindowAttribute(hwnd, DwmaUseImmersiveDarkMode, ref on, sizeof(int)) != 0)
                DwmSetWindowAttribute(hwnd, DwmaUseImmersiveDarkModeBefore20H1, ref on, sizeof(int));
            if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000)) return;
            var caption = CaptionNavy900;
            var text = TextLight;
            var border = BorderLine;
            DwmSetWindowAttribute(hwnd, DwmaCaptionColor, ref caption, sizeof(int));
            DwmSetWindowAttribute(hwnd, DwmaTextColor, ref text, sizeof(int));
            DwmSetWindowAttribute(hwnd, DwmaBorderColor, ref border, sizeof(int));
        }
        catch (Exception)
        {
            // Cosmetic only. The title bar stays as Windows draws it.
        }
    }
}
