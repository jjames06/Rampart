// CODEMAP FILE: tests/SiteCheck.Tests/AvaloniaContrastTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
// Role: High contrast for the Avalonia copy. Loads the real App.axaml resources (the compiled Avalonia App), simulates a high contrast preference with ContrastPalette.Apply and inspects the brushes; checks normal mode keeps the exact App.axaml colours, no colour is written into a style or layout, and the off-Windows fallback palette meets 7:1.
// Called by: dotnet test (Windows and Linux).
// Calls: SiteCheck.Desktop.App, ContrastPalette, SystemPalette.
// Invariants: No network. Never changes the PC theme.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using System.Text.RegularExpressions;
using Avalonia.Controls;
using Avalonia.Media;
using SiteCheck.Desktop;

namespace SiteCheck.Tests;

[Collection("avalonia")]
public class AvaloniaContrastTests
{
    private static string Read(string file)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SiteCheck.sln"))) dir = dir.Parent;
        Assert.NotNull(dir);
        return File.ReadAllText(Path.Combine(dir!.FullName, file));
    }

    private static Dictionary<string, string> AxamlColours() =>
        Regex.Matches(Read("src/SiteCheck.Desktop/App.axaml"), "<SolidColorBrush x:Key=\"(\\w+)\">([^<]+)</SolidColorBrush>")
            .ToDictionary(m => m.Groups[1].Value, m => m.Groups[2].Value.Trim());

    /// <summary>The real compiled App.axaml resources.</summary>
    private static IResourceDictionary LoadAppResources()
    {
        var app = new App();
        app.Initialize();
        return app.Resources;
    }

    private static string Hex(Color c) => c.A == 0 ? "Transparent" : $"#{c.R:X2}{c.G:X2}{c.B:X2}";

    private static readonly SystemPalette Simulated = new(
        Window: Color.Parse("#202020"), WindowText: Color.Parse("#FFFFFF"),
        ButtonFace: Color.Parse("#202020"), ButtonText: Color.Parse("#FFFFFF"),
        Highlight: Color.Parse("#8EE3F0"), HighlightText: Color.Parse("#263B50"),
        GrayText: Color.Parse("#A6A6A6"), Hotlight: Color.Parse("#75E9FC"));

    [Fact]
    public void Every_brush_in_App_axaml_has_a_high_contrast_role()
    {
        var keys = AxamlColours().Keys.ToList();
        Assert.True(keys.Count >= 25, $"only {keys.Count} keys");
        var missing = keys.Where(k => !ContrastPalette.Roles.ContainsKey(k)).ToList();
        var stale = ContrastPalette.Roles.Keys.Where(k => !keys.Contains(k)).ToList();
        Assert.True(missing.Count == 0, "No role: " + string.Join(", ", missing));
        Assert.True(stale.Count == 0, "Role for a key App.axaml does not define: " + string.Join(", ", stale));
    }

    [Theory]
    [InlineData("src/SiteCheck.Desktop/App.axaml")]
    [InlineData("src/SiteCheck.Desktop/MainWindow.axaml")]
    public void No_colour_is_written_into_a_style_or_layout(string file)
    {
        var text = Regex.Replace(Read(file), "<!--.*?-->", "", RegexOptions.Singleline);
        var bad = text.Split('\n').Where(l => Regex.IsMatch(l, "#[0-9A-Fa-f]{6}") && !l.Contains("<SolidColorBrush x:Key=", StringComparison.Ordinal)).Select(l => l.Trim()).ToList();
        bad.AddRange(Regex.Matches(text, "\\{StaticResource (\\w+)\\}").Where(m => ContrastPalette.Roles.ContainsKey(m.Groups[1].Value)).Select(m => m.Value));
        Assert.True(bad.Count == 0, file + ":\n" + string.Join("\n", bad));
        var code = Read("src/SiteCheck.Desktop/MainWindow.axaml.cs");
        Assert.DoesNotContain("Color.Parse(\"#", code, StringComparison.Ordinal);
    }

    [Fact]
    public void Normal_mode_keeps_the_exact_App_axaml_colours_and_high_contrast_uses_the_system_roles()
    {
        AvaloniaHeadless.Run(() =>
        {
            var expected = AxamlColours();
            var res = LoadAppResources();
            void CheckNormal(string when)
            {
                foreach (var (key, value) in expected)
                {
                    Assert.True(res.TryGetValue(key, out var v), key);
                    var brush = Assert.IsAssignableFrom<ISolidColorBrush>(v);
                    Assert.True(string.Equals(value, Hex(brush.Color), StringComparison.OrdinalIgnoreCase), $"{when}: {key} is {Hex(brush.Color)}, App.axaml says {value}");
                }
                foreach (var key in ContrastPalette.FluentRoles.Keys) Assert.False(res.ContainsKey(key), $"{when}: {key} should be left to the Fluent theme");
            }
            CheckNormal("start");
            ContrastPalette.Apply(res, highContrast: false, Simulated);
            CheckNormal("normal apply");

            ContrastPalette.Apply(res, highContrast: true, Simulated);
            foreach (var (key, role) in ContrastPalette.Roles.Concat(ContrastPalette.FluentRoles))
            {
                Assert.True(res.TryGetValue(key, out var v), key);
                Assert.Equal(ContrastPalette.ColorFor(role, Simulated), Assert.IsAssignableFrom<ISolidColorBrush>(v).Color);
            }
            Assert.Equal(Simulated.WindowText, ((ISolidColorBrush)res["FocusRingBrush"]!).Color);
            Assert.Equal(Simulated.Window, ((ISolidColorBrush)res["CardBrush"]!).Color);
            Assert.Equal(Simulated.Highlight, ((ISolidColorBrush)res["CheckBoxCheckBackgroundFillChecked"]!).Color);
            Assert.Equal(Simulated.GrayText, ((ISolidColorBrush)res["GhostDisabledTextBrush"]!).Color);

            ContrastPalette.Apply(res, highContrast: false, Simulated);
            CheckNormal("after high contrast");
        });
    }

    private static double L(Color c)
    {
        static double Ch(byte v) { var x = v / 255.0; return x <= 0.03928 ? x / 12.92 : Math.Pow((x + 0.055) / 1.055, 2.4); }
        return 0.2126 * Ch(c.R) + 0.7152 * Ch(c.G) + 0.0722 * Ch(c.B);
    }

    private static double Ratio(Color a, Color b) => (Math.Max(L(a), L(b)) + 0.05) / (Math.Min(L(a), L(b)) + 0.05);

    [Fact]
    public void The_fallback_palette_used_off_Windows_meets_7_to_1_and_disabled_meets_4_5()
    {
        var p = SystemPalette.Fallback;
        Assert.True(Ratio(p.WindowText, p.Window) >= 7);
        Assert.True(Ratio(p.ButtonText, p.ButtonFace) >= 7);
        Assert.True(Ratio(p.HighlightText, p.Highlight) >= 7);
        Assert.True(Ratio(p.Hotlight, p.Window) >= 7);
        Assert.True(Ratio(p.GrayText, p.Window) >= 4.5);
    }

    [Fact]
    public void The_app_applies_high_contrast_at_start_and_on_change()
    {
        var code = Read("src/SiteCheck.Desktop/App.axaml.cs");
        Assert.Contains("ColorContrastPreference.High", code, StringComparison.Ordinal);
        Assert.Contains("ColorValuesChanged +=", code, StringComparison.Ordinal);
        Assert.Contains("ApplyContrast(PlatformSettings?.GetColorValues())", code, StringComparison.Ordinal);
    }
    /// <summary>The Fluent theme Avalonia ships: template part names a style may target must exist in it.</summary>
    private static string FluentThemeBinary()
    {
        var bytes = File.ReadAllBytes(typeof(Avalonia.Themes.Fluent.FluentTheme).Assembly.Location);
        // Names are stored as UTF-16 at either byte alignment, so read both.
        return System.Text.Encoding.Unicode.GetString(bytes) + "\n" + System.Text.Encoding.Unicode.GetString(bytes, 1, bytes.Length - 1);
    }

    [Fact]
    public void Every_template_part_App_axaml_styles_exists_in_the_Fluent_theme()
    {
        // A style for a part the theme does not have does nothing: the old PART_Watermark style left the
        // placeholder at the theme's 50 percent opacity, about 2.6:1 in the Desert contrast theme.
        var theme = FluentThemeBinary();
        var parts = Regex.Matches(Read("src/SiteCheck.Desktop/App.axaml"), "/template/ [^#\"]*#(PART_\\w+)").Select(m => m.Groups[1].Value).Distinct().ToList();
        Assert.NotEmpty(parts);
        var missing = parts.Where(p => !theme.Contains(p, StringComparison.Ordinal)).ToList();
        Assert.True(missing.Count == 0, "Not in the Fluent theme: " + string.Join(", ", missing));
    }

    [Fact]
    public void The_placeholder_opacity_resource_is_full_strength_only_in_high_contrast()
    {
        AvaloniaHeadless.Run(() =>
        {
            // What is drawn is checked in AvaloniaDrawnTests; this locks the resource the template reads.
            var res = LoadAppResources();
            Assert.False(res.ContainsKey(ContrastPalette.PlaceholderOpacityKey), "normal mode leaves the theme's opacity");
            ContrastPalette.Apply(res, highContrast: true, Simulated);
            Assert.Equal(1.0, Assert.IsType<double>(res[ContrastPalette.PlaceholderOpacityKey]));
            Assert.Equal(Simulated.WindowText, ((ISolidColorBrush)res["TextControlPlaceholderForeground"]!).Color);
            ContrastPalette.Apply(res, highContrast: false, Simulated);
            Assert.False(res.ContainsKey(ContrastPalette.PlaceholderOpacityKey));
        });
    }

    [Fact]
    public void The_progress_bar_moves_in_Highlight_on_a_Window_track_with_a_WindowText_edge_in_high_contrast()
    {
        Assert.Equal(ContrastPalette.Role.Highlight, ContrastPalette.Roles["ProgressFillBrush"]);
        Assert.Equal(ContrastPalette.Role.Window, ContrastPalette.Roles["ProgressTrackBrush"]);
        Assert.Equal(ContrastPalette.Role.WindowText, ContrastPalette.Roles["ProgressLineBrush"]);
        var window = Read("src/SiteCheck.Desktop/MainWindow.axaml");
        Assert.Matches("<Border [^>]*BorderBrush=\"\\{DynamicResource ProgressLineBrush\\}\"[^>]*>\\s*<ProgressBar Name=\"BusyBar\"[^>]*Foreground=\"\\{DynamicResource ProgressFillBrush\\}\" Background=\"\\{DynamicResource ProgressTrackBrush\\}\"", window);
    }

    [Fact]
    public void Check_this_hostname_has_a_ButtonText_border_in_high_contrast()
    {
        Assert.Equal(ContrastPalette.Role.ButtonText, ContrastPalette.Roles["PrimaryLineBrush"]);
        Assert.Matches("<Style Selector=\"Button.primary\">[^§]*?<Setter Property=\"BorderBrush\" Value=\"\\{DynamicResource PrimaryLineBrush\\}\"/>[^§]*?</Style>", Read("src/SiteCheck.Desktop/App.axaml"));
        Assert.Equal("Transparent", AxamlColours()["PrimaryLineBrush"]);
    }

    [Fact]
    public void Scope_choices_wrap_instead_of_running_past_the_window_edge()
    {
        Assert.Matches("<Style Selector=\"RadioButton /template/ ContentPresenter#PART_ContentPresenter\">\\s*<Setter Property=\"TextWrapping\" Value=\"Wrap\"/>", Read("src/SiteCheck.Desktop/App.axaml"));
    }

    [Fact]
    public void The_footer_has_About_Rampart_first_as_in_the_Windows_app()
    {
        var window = Read("src/SiteCheck.Desktop/MainWindow.axaml");
        var footer = window[window.IndexOf("DockPanel.Dock=\"Bottom\"", StringComparison.Ordinal)..window.IndexOf("<ScrollViewer>", StringComparison.Ordinal)];
        var buttons = Regex.Matches(footer, "<Button Content=\"([^\"]+)\" Click=\"(\\w+)\"").Select(m => m.Groups[1].Value + "=" + m.Groups[2].Value).ToList();
        Assert.Equal(new[] { "About Rampart=About_Click", "Lawful use=Lawful_Click", "Licence and warranty=Licence_Click" }, buttons);
        var code = Read("src/SiteCheck.Desktop/MainWindow.axaml.cs");
        Assert.Matches("private void About_Click\\([^)]*\\) =>\\s*ShowText\\(\"About Rampart\", SiteCheck\\.Core\\.AboutInfo\\.Text\\(", code);
    }
}

