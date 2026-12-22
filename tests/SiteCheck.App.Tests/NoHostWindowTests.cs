// CODEMAP FILE: tests/SiteCheck.App.Tests/NoHostWindowTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
// Role: Proves the WPF tests never put a window on the screen of the PC that runs them: after the shared WPF thread starts and a full MainWindow is built and laid out, no top-level window of this test process is visible and no WPF window reports IsVisible.
// Called by: dotnet test (Windows only).
// Calls: user32 EnumWindows, IsWindowVisible, GetWindowThreadProcessId (read-only); ContrastThemeTests.BuildWindowWithEveryPart.
// Invariants: Sends no input and changes no setting. Only reads which windows this process owns.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using System.Windows.Threading;

namespace SiteCheck.App.Tests;

[Collection("wpf")]
public class NoHostWindowTests
{
    private delegate bool EnumProc(IntPtr hwnd, IntPtr lParam);
    [DllImport("user32.dll")] private static extern bool EnumWindows(EnumProc proc, IntPtr lParam);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowText(IntPtr hwnd, StringBuilder text, int max);

    private static List<string> VisibleWindowsOfThisProcess()
    {
        var me = (uint)Environment.ProcessId;
        var found = new List<string>();
        EnumWindows((h, _) =>
        {
            GetWindowThreadProcessId(h, out var pid);
            if (pid == me && IsWindowVisible(h))
            {
                var sb = new StringBuilder(256);
                GetWindowText(h, sb, sb.Capacity);
                found.Add($"0x{h.ToInt64():X} '{sb}'");
            }
            return true;
        }, IntPtr.Zero);
        return found;
    }

    [Fact]
    public void Building_and_laying_out_the_real_window_shows_nothing_on_screen()
    {
        var wpf = new List<string>();
        Ui.Run(() =>
        {
            var w = ContrastThemeTests.BuildWindowWithEveryPart();
            // Let anything queued on the WPF thread (startup, layout, focus) run before looking.
            for (var i = 0; i < 5; i++)
                Dispatcher.CurrentDispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
            foreach (Window x in Application.Current.Windows)
                if (x.IsVisible) wpf.Add(x.Title);
            w.Close();
        });
        Thread.Sleep(300);
        Ui.Run(() => Dispatcher.CurrentDispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle));
        var visible = VisibleWindowsOfThisProcess();
        Assert.True(wpf.Count == 0, "WPF windows visible: " + string.Join(", ", wpf));
        Assert.True(visible.Count == 0, "Top-level windows visible on this PC: " + string.Join(", ", visible));
    }
}
