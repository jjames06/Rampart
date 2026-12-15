// CODEMAP FILE: tests/SiteCheck.UiTests/RampartApp.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
// Role: Starts one real Rampart.exe for one test, finds its controls through UI Automation, sends real keyboard input, saves a screenshot when a test fails, and always stops the process it started.
// Called by: every test class in tests/SiteCheck.UiTests.
// Calls: FlaUI UIA3, the published Rampart.exe named by RAMPART_EXE.
// Invariants: Stops only the process it started. Types only hostnames that Hostname.Parse refuses (SafeHostname), so a broken consent gate still cannot start a network check.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using FlaUI.Core;
using FlaUI.Core.AutomationElements;
using FlaUI.Core.Capturing;
using FlaUI.Core.Definitions;
using FlaUI.Core.Input;
using FlaUI.Core.WindowsAPI;
using FlaUI.UIA3;
using SiteCheck.Core;

[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace SiteCheck.UiTests;

internal static class Setup
{
    [DllImport("user32.dll")]
    private static extern bool SetProcessDpiAwarenessContext(IntPtr value);

    /// <summary>
    /// Per-monitor DPI aware, so UI Automation bounds and screen captures use the same physical pixels.
    /// Without it, Windows scales the screenshots of this process and the pixel checks look in the wrong place.
    /// </summary>
    [ModuleInitializer]
    internal static void DpiAware() => SetProcessDpiAwarenessContext(new IntPtr(-4));
}

/// <summary>All real-app tests share one collection: they send real keyboard input, so they run one at a time.</summary>
[CollectionDefinition("real app", DisableParallelization = true)]
public sealed class RealAppCollection { }

/// <summary>One running Rampart.exe for one test.</summary>
public sealed class RampartApp : IDisposable
{
    public static readonly TimeSpan StartTimeout = TimeSpan.FromSeconds(90);

    private readonly Application _app;
    public UIA3Automation Automation { get; } = new();
    public Window Window { get; private set; } = null!;
    public int ProcessId => _app.ProcessId;

    private RampartApp(Application app) => _app = app;

    /// <summary>Waits for the main window and the starting focus. Runs after the session is held, so a failure here still stops the process.</summary>
    private void Start()
    {
        Window = _app.GetMainWindow(Automation, StartTimeout)
            ?? throw new InvalidOperationException(
                $"Rampart.exe started but showed no main window within {StartTimeout.TotalSeconds} seconds. " +
                "Check that the exe runs on this PC (start it by hand) and that no error dialog is waiting.");
        Window.SetForeground();
        Wait.UntilInputIsProcessed();
        // Keep the pointer on the logo, away from every control, so no hover colour is mistaken for focus.
        var b = Window.BoundingRectangle;
        Mouse.Position = new System.Drawing.Point(b.Left + b.Width / 2, b.Top + 60);
        WaitUntil(() => FocusedId() == "HostBox", "the hostname box to have focus at start");
    }

    /// <summary>The published Rampart.exe under test. Fails plainly when it is not set.</summary>
    public static string ExePath
    {
        get
        {
            var path = Environment.GetEnvironmentVariable("RAMPART_EXE");
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
                throw new InvalidOperationException(
                    "RAMPART_EXE is not set to a Rampart.exe that exists. Publish it the way tools/publish.ps1 does " +
                    "(dotnet publish src/SiteCheck.App -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true " +
                    "-p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true), then set RAMPART_EXE to the exe. " +
                    $"Current value: '{path}'.");
            return path;
        }
    }

    /// <summary>Starts Rampart.exe, runs the test body, saves a screenshot if it fails, and always stops the process.</summary>
    public static void Run(Action<RampartApp> body, [CallerMemberName] string test = "")
    {
        RampartApp? session = null;
        try
        {
            session = new RampartApp(Application.Launch(ExePath));
            session.Start();
            body(session);
        }
        catch
        {
            SaveScreenshot(test);
            throw;
        }
        finally
        {
            session?.Dispose();
        }
    }

    /// <summary>Folder for failure screenshots and scan files. CI uploads it as an artifact.</summary>
    public static string ArtifactDir
    {
        get
        {
            var dir = Environment.GetEnvironmentVariable("RAMPART_UI_ARTIFACTS");
            if (string.IsNullOrWhiteSpace(dir)) dir = Path.Combine(AppContext.BaseDirectory, "ui-artifacts");
            Directory.CreateDirectory(dir);
            return dir;
        }
    }

    private static void SaveScreenshot(string test)
    {
        try
        {
            using var shot = Capture.Screen();
            shot.ToFile(Path.Combine(ArtifactDir, $"{test}-{DateTime.UtcNow:HHmmss}.png"));
        }
        catch
        {
            // A missing screenshot must not hide the real failure.
        }
    }

    public void Dispose()
    {
        try
        {
            // Close any dialog first (About, Lawful use) so the main window can close.
            foreach (var w in _app.GetAllTopLevelWindows(Automation))
                if (!w.Equals(Window)) w.Close();
            _app.Close();
            using var p = Process.GetProcessById(_app.ProcessId);
            if (!p.WaitForExit(10000)) p.Kill(entireProcessTree: true);
        }
        catch (ArgumentException)
        {
            // Already exited.
        }
        catch
        {
            try { _app.Kill(); } catch { }
        }
        finally
        {
            _app.Dispose();
            Automation.Dispose();
        }
    }

    // ---------- Finding controls ----------

    public AutomationElement ById(string automationId) =>
        Window.FindFirstDescendant(cf => cf.ByAutomationId(automationId))
        ?? throw new InvalidOperationException(
            $"No control with automation id '{automationId}' was found in the main window. " +
            "If it was renamed in src/SiteCheck.App/MainWindow.xaml (x:Name becomes the automation id), update this test too.");

    public AutomationElement ByName(string name, ControlType type) =>
        Window.FindFirstDescendant(cf => cf.ByName(name).And(cf.ByControlType(type)))
        ?? throw new InvalidOperationException($"No {type} named '{name}' was found in the main window.");

    public CheckBox Box(string id) => ById(id).AsCheckBox();

    public AutomationElement? Focused() => Automation.FocusedElement();

    /// <summary>A readable label for the focused control: its automation id, or else its type and name.</summary>
    public string FocusedId() => Describe(Focused());

    public static string Describe(AutomationElement? e)
    {
        if (e is null) return "(nothing)";
        string id = "", name = "";
        try { id = e.Properties.AutomationId.ValueOrDefault ?? ""; } catch { }
        try { name = e.Properties.Name.ValueOrDefault ?? ""; } catch { }
        if (id.Length > 0) return id;
        var type = e.Properties.ControlType.ValueOrDefault;
        return $"{type}:{(name.Length > 60 ? name[..60] : name)}";
    }

    public string Text(string id) => ById(id).Properties.Name.ValueOrDefault ?? "";

    // ---------- Keyboard ----------

    public void Press(VirtualKeyShort key)
    {
        Keyboard.Type(key);
        Wait.UntilInputIsProcessed();
        Thread.Sleep(120);
    }

    public void ShiftTab()
    {
        Keyboard.TypeSimultaneously(VirtualKeyShort.SHIFT, VirtualKeyShort.TAB);
        Wait.UntilInputIsProcessed();
        Thread.Sleep(120);
    }

    /// <summary>
    /// Types a hostname into the hostname box (which must have focus), then reads the box back and checks what really
    /// landed there. Only names Rampart refuses before any lookup are allowed, before and after typing.
    /// </summary>
    public void TypeRefusedHostname(string text)
    {
        SafeHostname.Require(text);
        Keyboard.Type(text);
        Wait.UntilInputIsProcessed();
        Thread.Sleep(120);
        SafeHostname.Require(HostBoxText());
    }

    /// <summary>What the hostname box really holds, read through UI Automation.</summary>
    public string HostBoxText() => ById("HostBox").Patterns.Value.Pattern.Value.Value ?? "";

    /// <summary>Moves keyboard focus with Tab until the control is focused, the way a keyboard user would.</summary>
    public void TabTo(string id, int maxSteps = 40)
    {
        for (var i = 0; i < maxSteps; i++)
        {
            if (FocusedId() == id) return;
            Press(VirtualKeyShort.TAB);
        }
        throw new InvalidOperationException($"Tab did not reach '{id}' within {maxSteps} presses. Last focus: {FocusedId()}.");
    }

    public static void WaitUntil(Func<bool> condition, string what, int ms = 10000)
    {
        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < ms)
        {
            try { if (condition()) return; } catch { }
            Thread.Sleep(100);
        }
        if (!condition()) throw new TimeoutException($"Waited {ms / 1000} seconds for {what}, and it did not happen.");
    }

    public void WaitForFocus(string id, string why) =>
        WaitUntil(() => FocusedId() == id, $"keyboard focus to move to '{id}' ({why}); focus is on '{FocusedId()}'");

    public void WaitForText(string id, string expected, string why) =>
        WaitUntil(() => Text(id) == expected, $"'{id}' to read \"{expected}\" ({why}); it reads \"{Text(id)}\"");
}

/// <summary>
/// The network guard for every offline test. Hostname.Parse refusing a name means Checker.RunAsync throws before
/// DNS. The name has no dot, and Hostname.Parse refuses any text without one, so a dropped or doubled key press
/// cannot turn it into a real public name ("router.lan" missing its last letter would be the public "router.la").
/// The box is also read back after typing (RampartApp.TypeRefusedHostname).
/// </summary>
public static class SafeHostname
{
    public const string Refused = "localhost";

    public static void Require(string text)
    {
        if (Hostname.Parse(text) is not null)
            throw new InvalidOperationException(
                $"Test safety stop: '{text}' is a hostname Rampart would look up in DNS. Offline UI tests may only type names " +
                "Rampart refuses before any lookup (for example localhost).");
    }
}
