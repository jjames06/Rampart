// CODEMAP FILE: tests/SiteCheck.UiTests/HighContrast.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
// Role: Turns the Windows contrast theme on for the tests that need it and always turns it off again, through SystemParametersInfo (SPI_SETHIGHCONTRAST). The change is not saved to the user profile.
// Called by: ContrastThemeUiTests and AxeScanTests, only under ThemeChangeFact (CI runner or a test VM).
// Calls: user32 SystemParametersInfo.
// Invariants: Never runs on a person's own PC. Always restores the state it found. Fails plainly if Windows did not switch.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using System.Runtime.InteropServices;

namespace SiteCheck.UiTests;

public sealed class HighContrast : IDisposable
{
    private const uint SPI_GETHIGHCONTRAST = 0x0042;
    private const uint SPI_SETHIGHCONTRAST = 0x0043;
    private const uint HCF_HIGHCONTRASTON = 0x0001;
    private const uint SPIF_SENDCHANGE = 0x0002;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct HIGHCONTRAST
    {
        public uint cbSize;
        public uint dwFlags;
        public IntPtr lpszDefaultScheme;
    }

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool SystemParametersInfo(uint action, uint param, ref HIGHCONTRAST value, uint winIni);

    private readonly bool _wasOn;

    public static bool IsOn
    {
        get
        {
            var hc = new HIGHCONTRAST { cbSize = (uint)Marshal.SizeOf<HIGHCONTRAST>() };
            return SystemParametersInfo(SPI_GETHIGHCONTRAST, hc.cbSize, ref hc, 0) && (hc.dwFlags & HCF_HIGHCONTRASTON) != 0;
        }
    }

    private HighContrast()
    {
        _wasOn = IsOn;
        try
        {
            Set(true);
        }
        catch
        {
            // Never leave the machine in a contrast theme because turning it on half worked.
            try { Set(_wasOn); } catch { }
            throw;
        }
    }

    /// <summary>Turns the contrast theme on; dispose to put back what was there.</summary>
    public static HighContrast TurnOn() => new();

    private static void Set(bool on)
    {
        var hc = new HIGHCONTRAST { cbSize = (uint)Marshal.SizeOf<HIGHCONTRAST>() };
        SystemParametersInfo(SPI_GETHIGHCONTRAST, hc.cbSize, ref hc, 0);
        hc.dwFlags = on ? hc.dwFlags | HCF_HIGHCONTRASTON : hc.dwFlags & ~HCF_HIGHCONTRASTON;
        hc.lpszDefaultScheme = IntPtr.Zero;
        // SPIF_SENDCHANGE tells running apps; leaving out SPIF_UPDATEINIFILE keeps it out of the user profile.
        if (!SystemParametersInfo(SPI_SETHIGHCONTRAST, hc.cbSize, ref hc, SPIF_SENDCHANGE))
            throw new InvalidOperationException($"Windows refused to turn the contrast theme {(on ? "on" : "off")} (error {Marshal.GetLastWin32Error()}).");
        RampartApp.WaitUntil(() => IsOn == on, $"Windows to report the contrast theme {(on ? "on" : "off")}", 15000);
        // Let Windows finish repainting with the new system colours.
        Thread.Sleep(2000);
    }

    [DllImport("user32.dll")]
    private static extern uint GetSysColor(int index);

    /// <summary>The Windows "Window" system colour (COLOR_WINDOW), the background a contrast theme gives windows.</summary>
    public static System.Drawing.Color WindowColour
    {
        get
        {
            var c = GetSysColor(5);
            return System.Drawing.Color.FromArgb(255, (int)(c & 0xFF), (int)((c >> 8) & 0xFF), (int)((c >> 16) & 0xFF));
        }
    }

    /// <summary>Puts back the state found at start. Never throws, so a test's own failure message is not replaced.</summary>
    public void Dispose()
    {
        try
        {
            Set(_wasOn);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Could not put the Windows contrast theme back {(_wasOn ? "on" : "off")}: {ex.Message}. " +
                                    "Later tests may run in the wrong theme. Turn it back in Settings, Accessibility, Contrast themes.");
        }
    }
}
