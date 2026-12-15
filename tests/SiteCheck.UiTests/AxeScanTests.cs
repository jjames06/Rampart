// CODEMAP FILE: tests/SiteCheck.UiTests/AxeScanTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
// Role: Scans the real Rampart.exe main window with Microsoft's Axe.Windows rules (the engine behind Accessibility Insights for Windows FastPass), in the normal theme and with a Windows contrast theme on. Fails on any error that is not in axe-known-problems.txt, and on any line in that file the scan no longer finds.
// Called by: dotnet test (ui-tests.yml).
// Calls: Axe.Windows (ScannerFactory), RampartApp, HighContrast.
// Invariants: The known-problems list is exact: theme, rule, control type, automation id and name. A new problem is red; a fixed problem still listed is red. Scan files are written to the ui-artifacts folder.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using Axe.Windows.Automation;
using Axe.Windows.Automation.Data;

namespace SiteCheck.UiTests;

[Collection("real app")]
public class AxeScanTests
{
    /// <summary>One Axe.Windows error as one line: theme | rule | control type | automation id | name.</summary>
    internal static string Key(string theme, ScanResult error)
    {
        string Prop(string name) =>
            error.Element.Properties.TryGetValue(name, out var v) ? Clean(v) : "";
        return string.Join(" | ", theme, error.Rule.ID.ToString(), Prop("ControlType"), Prop("AutomationId"), Prop("Name")).TrimEnd();
    }

    private static string Clean(string? s)
    {
        s = (s ?? "").Replace('\r', ' ').Replace('\n', ' ').Replace('|', '/').Trim();
        return s.Length > 80 ? s[..80] : s;
    }

    internal static List<string> Known(string theme)
    {
        var path = Path.Combine(AppContext.BaseDirectory, "axe-known-problems.txt");
        var lines = File.ReadAllLines(path).Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('#')).ToList();
        var bad = lines.Where(l => !(l.StartsWith("normal | ", StringComparison.Ordinal) || l.StartsWith("contrast | ", StringComparison.Ordinal))
                                   || l.Split(" | ").Length is < 4 or > 5).ToList();
        Assert.True(bad.Count == 0,
            "These lines in tests/SiteCheck.UiTests/axe-known-problems.txt are not in the form " +
            "\"normal | rule | control type | automation id | name\" (or contrast | ...), so they would never be checked:\n  " + string.Join("\n  ", bad));
        return lines.Where(l => l.StartsWith(theme + " | ", StringComparison.Ordinal)).ToList();
    }

    /// <summary>Items in <paramref name="a"/> not matched one for one in <paramref name="b"/> (duplicates count).</summary>
    private static List<string> Minus(IEnumerable<string> a, IEnumerable<string> b)
    {
        var left = b.GroupBy(x => x).ToDictionary(g => g.Key, g => g.Count());
        var rest = new List<string>();
        foreach (var x in a)
        {
            if (left.TryGetValue(x, out var n) && n > 0) left[x] = n - 1;
            else rest.Add(x);
        }
        return rest.OrderBy(x => x, StringComparer.Ordinal).ToList();
    }

    private static void ScanAndCompare(RampartApp app, string theme)
    {
        var config = Config.Builder.ForProcessId(app.ProcessId)
            .WithOutputFileFormat(OutputFileFormat.A11yTest)
            .WithOutputDirectory(Path.Combine(RampartApp.ArtifactDir, "axe-" + theme))
            .Build();
        var output = ScannerFactory.CreateScanner(config).Scan(new ScanOptions(scanId: theme));
        Assert.True(output.WindowScanOutputs.Count > 0, "Axe.Windows found no window to scan in Rampart.exe.");

        var errors = output.WindowScanOutputs.SelectMany(w => w.Errors).ToList();
        var found = errors.Select(e => Key(theme, e)).ToList();
        var known = Known(theme);
        var added = Minus(found, known);
        var fixedNow = Minus(known, found);

        var detail = errors.Where(e => added.Contains(Key(theme, e))).DistinctBy(e => Key(theme, e))
            .Select(e => $"  {Key(theme, e)}\n    rule: {e.Rule.Description}\n    how to fix: {e.Rule.HowToFix}");
        Assert.True(added.Count == 0 && fixedNow.Count == 0,
            $"Axe.Windows scan of the main window ({theme} theme) does not match axe-known-problems.txt.\n" +
            (added.Count == 0 ? "" : "New problems (fix them in the app, or, only if they cannot be fixed now, add the exact line to the list):\n" + string.Join("\n", detail) + "\n") +
            (fixedNow.Count == 0 ? "" : "Listed but no longer found (good: delete these lines from tests/SiteCheck.UiTests/axe-known-problems.txt):\n  " + string.Join("\n  ", fixedNow) + "\n") +
            $"The full scan file is in the ui-artifacts folder under axe-{theme}.");
    }

    [Fact]
    public void Axe_Windows_finds_no_new_problems_in_the_normal_theme() => RampartApp.Run(app => ScanAndCompare(app, "normal"));

    [ThemeChangeFact]
    public void Axe_Windows_finds_no_new_problems_with_a_contrast_theme_on()
    {
        using var theme = HighContrast.TurnOn();
        RampartApp.Run(app => ScanAndCompare(app, "contrast"));
    }
}
