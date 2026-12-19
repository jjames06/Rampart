// CODEMAP FILE: tests/SiteCheck.UiTests/ContrastThemeUiTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.5
// Role: Looks at what the real Rampart.exe draws on screen, in the normal theme and with a Windows contrast theme on, and checks every control at start still shows: a check box or radio button's box or circle stands out from what is around it by at least 3:1 (WCAG 1.4.11, label text not counted); for the hostname box and buttons, some text or border stands out from the control's own background by at least 3:1.
// Called by: dotnet test (ui-tests.yml).
// Calls: RampartApp, Pixels, HighContrast.
// Invariants: The contrast-theme test changes a Windows setting, so it runs only on CI or a test VM (ThemeChangeFact) and always turns it off again.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using FlaUI.Core.AutomationElements;
using FlaUI.Core.Definitions;
using FlaUI.Core.WindowsAPI;

namespace SiteCheck.UiTests;

[Collection("real app")]
public class ContrastThemeUiTests
{
    /// <summary>Every control at start, scrolled into view one at a time by Tab, plus the two that are off.</summary>
    private static List<string> Measure(RampartApp app, string theme)
    {
        var problems = new List<string>();
        var log = new List<string>();
        var scale = Pixels.Scale(app.Window);
        var reach = (int)Math.Ceiling(9 * scale);
        void Check(AutomationElement e)
        {
            var id = RampartApp.Describe(e);
            if (e.Properties.IsOffscreen.ValueOrDefault) { problems.Add($"{id}: not on screen, so it could not be measured"); return; }
            // Read every position only after the window has stopped scrolling.
            var bounds = RampartApp.SettledBounds(e);
            // Leave out the band where the focused control's ring is drawn: a neighbour's ring must not make this control pass.
            var focusedElement = app.Focused();
            System.Drawing.Rectangle? ring = focusedElement is null ? null
                : System.Drawing.Rectangle.Inflate(RampartApp.SettledBounds(focusedElement), reach, reach);
            if (RampartApp.SettledBounds(e) != bounds) { problems.Add($"{id}: moved while it was being measured"); return; }
            var type = e.Properties.ControlType.ValueOrDefault;
            if (type is ControlType.CheckBox or ControlType.RadioButton)
            {
                // WCAG 1.4.11: the box or circle itself must stand out; its label text does not count.
                var square = Pixels.GlyphSquare(bounds, scale);
                var (outside, glyph) = Pixels.GlyphContrast(square, scale, ignore: ring);
                log.Add($"{id}\tglyph {square}\t{glyph:F2}:1 against {outside.Name}");
                if (glyph < 3.0)
                    problems.Add($"{id}: its {(type == ControlType.CheckBox ? "box" : "circle")} is only {glyph:F2}:1 against the colour around it {outside.Name} (needs 3:1, WCAG 1.4.11)");
                return;
            }
            var (background, contrast) = Pixels.DrawnContrast(bounds, ignore: ring);
            log.Add($"{id}\tcontrol {bounds}\t{contrast:F2}:1 against {background.Name}");
            if (contrast < 3.0)
                problems.Add($"{id}: the strongest colour drawn on it is only {contrast:F2}:1 against its background {background.Name} (needs 3:1)");
        }
        // Tab brings each stop into view before it is measured (the window scrolls on small screens).
        foreach (var _ in KeyboardTests.TabOrder)
        {
            var e = app.Focused()!;
            app.Press(VirtualKeyShort.TAB);
            // Measured after focus moved on, so the focus ring is not what makes it pass.
            if (!e.Properties.IsOffscreen.ValueOrDefault) Check(e);
            else problems.Add($"{RampartApp.Describe(e)}: scrolled out of view as soon as focus left it");
        }
        app.TabTo("RunButton");
        foreach (var id in new[] { "CopyButton", "SaveButton" }) Check(app.ById(id));
        // Every measurement, pass or fail, for anyone checking what the test looked at.
        File.WriteAllLines(Path.Combine(RampartApp.ArtifactDir, $"contrast-{theme}.txt"), log);
        return problems;
    }

    [Fact]
    public void In_the_normal_theme_every_control_shows() => RampartApp.Run(app =>
    {
        var problems = Measure(app, "normal");
        Assert.True(problems.Count == 0, "In the normal theme some controls do not stand out:\n" + string.Join("\n", problems) +
            "\nCheck the brushes in src/SiteCheck.App/App.xaml. A screenshot is in the ui-artifacts folder.");
    });

    [ThemeChangeFact]
    public void With_a_Windows_contrast_theme_on_every_control_still_shows()
    {
        using var theme = HighContrast.TurnOn();
        RampartApp.Run(app =>
        {
            // Proof the theme reached the app: the hostname box (on screen at start, even on a 1024 x 768 runner) is
            // filled with the Windows "Window" colour, not Rampart's own navy.
            var (field, _) = Pixels.DrawnContrast(app.ById("HostBox").BoundingRectangle);
            Assert.True(field.ToArgb() == HighContrast.WindowColour.ToArgb(),
                $"Windows reports a contrast theme on, but Rampart still fills the hostname box with {field.Name}, not the theme's Window colour " +
                $"{HighContrast.WindowColour.Name}. Check App.ApplyContrastTheme and ContrastTheme.Apply.");
            var problems = Measure(app, "contrast");
            Assert.True(problems.Count == 0, "With a Windows contrast theme on, some controls do not stand out:\n" + string.Join("\n", problems) +
                "\nCheck src/SiteCheck.App/ContrastTheme.cs (every brush key needs a system colour role). A screenshot is in the ui-artifacts folder.");
        });
    }
}
