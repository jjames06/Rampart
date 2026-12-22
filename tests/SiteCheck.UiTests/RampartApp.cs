// CODEMAP FILE: tests/SiteCheck.UiTests/RampartApp.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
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

    /// <summary>
    /// Controls a test must never activate: they leave Rampart (the mail program) or open a system file dialog
    /// that would block the run. Keyed by RampartApp.Describe.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, string> NeverActivate = new Dictionary<string, string>
    {
        ["Button:Info@operationlockedin.com"] = "it opens the computer's mail program",
        ["OpenButton"] = "it opens a system file dialog",
    };

    /// <summary>Throws, before any key is sent, if Enter or Space would activate a control in NeverActivate (or any mail link).</summary>
    public static void RequireSafeToActivate(string focused, VirtualKeyShort key)
    {
        if (key is not (VirtualKeyShort.RETURN or VirtualKeyShort.SPACE)) return;
        if (NeverActivate.TryGetValue(focused, out var why) || focused.Contains('@'))
            throw new InvalidOperationException(
                $"Test safety stop: the test tried to press {key} while focus was on '{focused}', and {why ?? "it would open an outside program"}. " +
                "Nothing was pressed. Check the Tab steps in the test: focus ended somewhere other than intended.");
    }

    public void Press(VirtualKeyShort key)
    {
        // Enter and Space are checked against where focus has settled, not where it was a moment ago.
        if (key is VirtualKeyShort.RETURN or VirtualKeyShort.SPACE) RequireSafeToActivate(SettledFocus(), key);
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
        var here = SettledFocus();
        if (here != "HostBox")
            throw new InvalidOperationException(
                $"Test safety stop: the test was about to type '{text}' but focus is on '{here}', not the hostname box. Nothing was typed. " +
                "Check the Tab steps before TypeRefusedHostname.");
        Keyboard.Type(text);
        Wait.UntilInputIsProcessed();
        Thread.Sleep(120);
        SafeHostname.Require(HostBoxText());
    }

    /// <summary>What the hostname box really holds, read through UI Automation.</summary>
    public string HostBoxText() => ById("HostBox").Patterns.Value.Pattern.Value.Value ?? "";

    /// <summary>
    /// Moves keyboard focus with Tab until the control is focused, the way a keyboard user would. After each Tab it
    /// waits for focus to move and settle, so the next step never acts on where focus used to be.
    /// </summary>
    public void TabTo(string id, int maxSteps = 40)
    {
        for (var i = 0; i < maxSteps; i++)
        {
            var here = SettledFocus();
            if (here == id) return;
            Press(VirtualKeyShort.TAB);
            try { WaitUntil(() => FocusedId() != here, "focus to move", 2000); } catch (TimeoutException) { }
        }
        throw new InvalidOperationException($"Tab did not reach '{id}' within {maxSteps} presses. Last focus: {FocusedId()}. " +
                                            "Check the Tab order in MainWindow.xaml and that the control is enabled and visible.");
    }

    /// <summary>
    /// A control's screen rectangle once it reads the same twice in a row, 150 ms apart, so a window still scrolling
    /// after a Tab is not photographed in the wrong place. Fails plainly if it is still moving after 3 seconds.
    /// </summary>
    public static System.Drawing.Rectangle SettledBounds(AutomationElement e) =>
        Settle(() => e.BoundingRectangle, $"the position of '{Describe(e)}'");

    /// <summary>The focused control once it reads the same twice in a row, 150 ms apart. Fails plainly if focus is still moving after 3 seconds.</summary>
    public string SettledFocus() => Settle(FocusedId, "keyboard focus");

    private static T Settle<T>(Func<T> read, string what, int ms = 3000)
    {
        var sw = Stopwatch.StartNew();
        var last = read();
        var seen = new List<string> { $"{last}" };
        while (sw.ElapsedMilliseconds < ms)
        {
            Thread.Sleep(150);
            var now = read();
            if (EqualityComparer<T>.Default.Equals(now, last)) return now;
            last = now;
            seen.Add($"{now}");
        }
        throw new TimeoutException(
            $"Waited {ms / 1000} seconds for {what} to stop changing, and it kept moving ({string.Join(" then ", seen.TakeLast(4))}). " +
            "The window may still be scrolling or focus may be jumping. Check the failure screenshot in the ui-artifacts folder.");
    }

    public static void WaitUntil(Func<bool> condition, string what, int ms = 10000) => WaitUntil(condition, () => what, ms);

    /// <summary>
    /// Waits for a condition. The failure message is built after the last check, so any value it quotes (focus,
    /// text, events) is what was there when the wait gave up, not what was there before it started.
    /// </summary>
    public static void WaitUntil(Func<bool> condition, Func<string> what, int ms = 10000)
    {
        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < ms)
        {
            try { if (condition()) return; } catch { }
            Thread.Sleep(100);
        }
        bool ok;
        try { ok = condition(); } catch { ok = false; }
        if (ok) return;
        string text;
        try { text = what(); }
        catch (Exception ex) { text = $"a condition whose description could not be read ({ex.GetType().Name})"; }
        throw new TimeoutException($"Waited {ms / 1000.0:0.#} seconds for {text}, and it did not happen.");
    }

    public void WaitForFocus(string id, string why) =>
        WaitUntil(() => FocusedId() == id, () => $"keyboard focus to move to '{id}' ({why}); focus is on '{FocusedId()}'");

    public void WaitForText(string id, string expected, string why) =>
        WaitUntil(() => Text(id) == expected, () => $"'{id}' to read \"{expected}\" ({why}); it reads \"{Text(id)}\"");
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
        if (string.IsNullOrEmpty(text) || text.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
            throw new InvalidOperationException(
                $"Test safety stop: the hostname text is empty or holds a space, tab, line break or other control character " +
                $"({string.Join(" ", text.Select(c => ((int)c).ToString("X2")))}). Offline UI tests type one plain word only.");
        if (Hostname.Parse(text) is not null)
            throw new InvalidOperationException(
                $"Test safety stop: '{text}' is a hostname Rampart would look up in DNS. Offline UI tests may only type names " +
                "Rampart refuses before any lookup (for example localhost).");
    }
}
