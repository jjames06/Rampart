// CODEMAP FILE: tests/SiteCheck.Tests/FocusRingTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
// Role: Locks one app-wide keyboard focus indicator (WCAG 2.2 SC 2.4.7 Focus Visible, 1.4.11 Non-text Contrast, 2.4.13 Focus Appearance): a 2 px #F8FAFC outline drawn 2 px outside the whole control, shown for keyboard focus only, used by every focusable style in the Windows app and set app-wide in the Avalonia app.
// Called by: dotnet test.
// Calls: nothing outside the test project. Reads src/SiteCheck.App/App.xaml, MainWindow.xaml.cs and src/SiteCheck.Desktop/App.axaml, MainWindow.axaml.cs as text.
// Invariants: No network. The default WPF focus rectangle (a dark dotted line, about 1.02:1 on the footer) must never come back.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using System.Globalization;

namespace SiteCheck.Tests;

public class FocusRingTests
{
    private const string Ring = "#F8FAFC";

    private static string Read(string file)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SiteCheck.sln"))) dir = dir.Parent;
        Assert.NotNull(dir);
        return File.ReadAllText(Path.Combine(dir!.FullName, file));
    }

    private static string StyleBody(string xaml, string marker)
    {
        var start = xaml.IndexOf(marker, StringComparison.Ordinal);
        Assert.True(start >= 0, marker + " not found");
        var end = xaml.IndexOf("</Style>", start, StringComparison.Ordinal);
        return xaml[start..end];
    }

    private static double Channel(int v)
    {
        var c = v / 255.0;
        return c <= 0.04045 ? c / 12.92 : Math.Pow((c + 0.055) / 1.055, 2.4);
    }

    private static double Luminance(string hex)
    {
        var h = hex.TrimStart('#');
        return 0.2126 * Channel(int.Parse(h.AsSpan(0, 2), NumberStyles.HexNumber))
             + 0.7152 * Channel(int.Parse(h.AsSpan(2, 2), NumberStyles.HexNumber))
             + 0.0722 * Channel(int.Parse(h.AsSpan(4, 2), NumberStyles.HexNumber));
    }

    private static double Ratio(string a, string b)
    {
        var x = Luminance(a);
        var y = Luminance(b);
        return (Math.Max(x, y) + 0.05) / (Math.Min(x, y) + 0.05);
    }

    [Theory]
    [InlineData("x:Key=\"KeyboardFocusRing\"")]
    [InlineData("x:Key=\"KeyboardFocusRingPill\"")]
    [InlineData("x:Key=\"KeyboardFocusRingField\"")]
    public void Windows_focus_rings_are_a_2px_light_outline_2px_outside_the_control(string marker)
    {
        var xaml = Read("src/SiteCheck.App/App.xaml");
        var body = StyleBody(xaml, marker);
        Assert.Contains("TargetType=\"Control\"", body, StringComparison.Ordinal);
        AssertRingBrush(xaml, body);
        Assert.Contains("BorderThickness=\"2\"", body, StringComparison.Ordinal);
        // -4 = a 2 px gap (offset) plus the 2 px outline, all outside the control.
        Assert.Contains("Margin=\"-4\"", body, StringComparison.Ordinal);
        Assert.Contains("SnapsToDevicePixels=\"True\"", body, StringComparison.Ordinal);
    }

    /// <summary>
    /// The ring reads the FocusRingBrush key live (so a Windows contrast theme can swap it for its own
    /// colour, ContrastTheme.cs), and in normal mode that key is the same #F8FAFC as before.
    /// </summary>
    private static void AssertRingBrush(string xaml, string body)
    {
        Assert.Contains("BorderBrush=\"{DynamicResource FocusRingBrush}\"", body, StringComparison.Ordinal);
        Assert.Contains($"<SolidColorBrush x:Key=\"FocusRingBrush\" Color=\"{Ring}\"/>", xaml, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("x:Key=\"PrimaryButton\"", "KeyboardFocusRingPill")]
    [InlineData("x:Key=\"GhostButton\"", "KeyboardFocusRingPill")]
    [InlineData("x:Key=\"LinkButton\"", "KeyboardFocusRing")]
    [InlineData("x:Key=\"HostBox\"", "KeyboardFocusRingField")]
    [InlineData("<Style TargetType=\"RadioButton\">", "KeyboardFocusRing")]
    [InlineData("<Style TargetType=\"CheckBox\">", "KeyboardFocusRing")]
    [InlineData("<Style TargetType=\"Expander\">", "KeyboardFocusRing")]
    public void Every_focusable_Windows_style_uses_the_one_focus_ring(string marker, string ring)
    {
        var body = StyleBody(Read("src/SiteCheck.App/App.xaml"), marker);
        // A setter on the style, or (Expander) on the header toggle inside its template.
        Assert.True(
            body.Contains($"<Setter Property=\"FocusVisualStyle\" Value=\"{{StaticResource {ring}}}\"/>", StringComparison.Ordinal)
            || body.Contains($"FocusVisualStyle=\"{{StaticResource {ring}}}\"", StringComparison.Ordinal),
            $"{marker} does not use {ring}");
        // FocusVisualStyle is drawn only for keyboard focus. An IsKeyboardFocused trigger also fires
        // after a mouse click, and a second indicator made the look differ per control.
        Assert.DoesNotContain("Property=\"IsKeyboardFocused\"", body, StringComparison.Ordinal);
    }

    [Fact]
    public void Windows_text_windows_use_the_focus_ring_and_show_the_caret()
    {
        var code = Read("src/SiteCheck.App/MainWindow.xaml.cs");
        Assert.Contains("FocusVisualStyle = (Style)FindResource(\"KeyboardFocusRingInset\")", code, StringComparison.Ordinal);
        Assert.Contains("IsReadOnlyCaretVisible = true", code, StringComparison.Ordinal);
        var xaml = Read("src/SiteCheck.App/App.xaml");
        var body = StyleBody(xaml, "x:Key=\"KeyboardFocusRingInset\"");
        AssertRingBrush(xaml, body);
        Assert.Contains("BorderThickness=\"2\"", body, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("#162033")] // card
    [InlineData("#0C1220")] // footer and text windows
    [InlineData("#070B14")] // window and hostname box
    public void Focus_ring_has_at_least_3_to_1_against_every_background_it_sits_on(string background)
    {
        // The outline sits outside the control on the background, so the change from the
        // unfocused state (background) to the focused state (ring) is this same ratio (2.4.13).
        Assert.True(Ratio(Ring, background) >= 3.0, $"{Ring} on {background} is {Ratio(Ring, background):F2}:1");
    }

    [Fact]
    public void Avalonia_sets_the_same_focus_ring_app_wide()
    {
        var axaml = Read("src/SiteCheck.Desktop/App.axaml");
        var at = axaml.IndexOf("<Setter Property=\"FocusAdorner\">", StringComparison.Ordinal);
        Assert.True(at >= 0, "App.axaml sets no FocusAdorner");
        var block = axaml[at..axaml.IndexOf("</Setter>", at, StringComparison.Ordinal)];
        // Read live so high contrast can swap it (ContrastPalette); #F8FAFC in normal mode.
        Assert.Contains("BorderBrush=\"{DynamicResource FocusRingBrush}\"", block, StringComparison.Ordinal);
        Assert.Contains($"<SolidColorBrush x:Key=\"FocusRingBrush\">{Ring}</SolidColorBrush>", axaml, StringComparison.Ordinal);
        Assert.Contains("BorderThickness=\"2\"", block, StringComparison.Ordinal);
        Assert.Contains("Margin=\"-4\"", block, StringComparison.Ordinal);
        // Found when the Avalonia app was run on Windows: the adorner layer clips an adorner to the
        // control's bounds by default, so a ring drawn outside the control did not show at all.
        Assert.Contains("AdornerLayer.IsClipEnabled=\"False\"", block, StringComparison.Ordinal);
    }

    [Fact]
    public void Avalonia_starts_with_focus_in_the_hostname_box()
    {
        // Found in the same run: HostBox.Focus() in the constructor runs before the window is shown
        // and does nothing, so focus started on the window. Focus moves when the window opens.
        var code = Read("src/SiteCheck.Desktop/MainWindow.axaml.cs");
        Assert.Contains("Opened += (_, _) => HostBox.Focus(", code, StringComparison.Ordinal);
    }

    [Fact]
    public void Avalonia_shows_the_ring_after_a_programmatic_move_only_when_the_keyboard_was_used()
    {
        // Avalonia draws the focus adorner only for keyboard navigation. A move made by code after
        // a key press passes NavigationMethod.Tab so the ring shows; after a mouse press it does not.
        var code = Read("src/SiteCheck.Desktop/MainWindow.axaml.cs");
        Assert.Contains("_keyboardLast", code, StringComparison.Ordinal);
        Assert.Contains("NavigationMethod.Tab", code, StringComparison.Ordinal);
        Assert.Contains("NavigationMethod.Pointer", code, StringComparison.Ordinal);
    }
    [Fact]
    public void Lists_in_the_Windows_app_are_not_tab_stops()
    {
        // Found in the real exe: an ItemsControl is focusable by default, so Tab stopped on the
        // empty, invisible findings list (no name, no bounds, no visible focus) before the footer.
        var body = StyleBody(Read("src/SiteCheck.App/App.xaml"), "<Style TargetType=\"ItemsControl\">");
        Assert.Contains("<Setter Property=\"Focusable\" Value=\"False\"/>", body, StringComparison.Ordinal);
        Assert.Contains("<Setter Property=\"IsTabStop\" Value=\"False\"/>", body, StringComparison.Ordinal);
    }
    [Fact]
    public void Windows_scrolls_far_enough_to_show_the_whole_focus_ring()
    {
        // Found in the real exe: Tab to a card header at the bottom of the view scrolled only far
        // enough to show the control, so the ring 4 px outside it was cut off at the edge.
        var xaml = Read("src/SiteCheck.App/MainWindow.xaml");
        Assert.Contains("RequestBringIntoView=\"Content_RequestBringIntoView\"", xaml, StringComparison.Ordinal);
        var code = Read("src/SiteCheck.App/MainWindow.xaml.cs");
        var at = code.IndexOf("private void Content_RequestBringIntoView(", StringComparison.Ordinal);
        Assert.True(at >= 0);
        var body = code[at..code.IndexOf("\n    }", at, StringComparison.Ordinal)];
        Assert.Contains(".Inflate(", body, StringComparison.Ordinal);
        Assert.Contains("e.Handled = true", body, StringComparison.Ordinal);
    }
}
