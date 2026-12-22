// CODEMAP FILE: tests/SiteCheck.Tests/AvaloniaDrawnTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
// Role: Runs the real Avalonia App (App.axaml styles and resources, the Fluent theme) on Avalonia's headless platform and reads what controls actually end up with after their templates are applied, for example the opacity of the hostname box's example text, in normal mode and with high contrast simulated through ContrastPalette.Apply.
// Called by: dotnet test (Windows and Linux).
// Calls: Avalonia.Headless, SiteCheck.Desktop.App, ContrastPalette.
// Invariants: No network. Never changes the PC theme. A style that targets a template part can lose to the value the template itself sets, so only these checks, not the source-text checks in AvaloniaContrastTests, prove what is drawn.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Controls.Presenters;
using Avalonia.Media;
using Avalonia.Threading;
using Avalonia.VisualTree;
using SiteCheck.Desktop;

namespace SiteCheck.Tests;

/// <summary>
/// The real App on the headless platform (no window appears), drawn with the Skia renderer the app itself uses
/// and the Inter font Program.cs registers, so tests can read rendered frames (AvaloniaPixelContrastTests).
/// </summary>
public static class AvaloniaHeadlessEntry
{
    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>()
            .UseSkia()
            .WithInterFont()
            .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false });
}

/// <summary>One headless Avalonia session (one UI thread) for every test that builds Avalonia objects.</summary>
public static class AvaloniaHeadless
{
    private static readonly Lazy<HeadlessUnitTestSession> Session = new(() => HeadlessUnitTestSession.StartNew(typeof(AvaloniaHeadlessEntry)));

    public static void Run(Action action) => Session.Value.Dispatch(action, CancellationToken.None).GetAwaiter().GetResult();
}

[CollectionDefinition("avalonia", DisableParallelization = true)]
public class AvaloniaCollection { }

[Collection("avalonia")]
public class AvaloniaDrawnTests
{
    private static void Run(Action action) => AvaloniaHeadless.Run(action);

    private static readonly SystemPalette Desert = new(
        Window: Color.Parse("#FFFAEF"), WindowText: Color.Parse("#3D3D3D"),
        ButtonFace: Color.Parse("#FFFAEF"), ButtonText: Color.Parse("#202020"),
        Highlight: Color.Parse("#903909"), HighlightText: Color.Parse("#FFF5E3"),
        GrayText: Color.Parse("#676767"), Hotlight: Color.Parse("#1C5E75"));

    [Fact]
    public void The_example_text_is_drawn_at_full_strength_in_high_contrast_and_as_before_in_normal_mode()
    {
        Run(() =>
        {
            var res = Application.Current!.Resources;
            var box = new TextBox { PlaceholderText = "www.example.com" };
            var window = new Window { Width = 600, Height = 200, Content = box };
            window.Show();
            try
            {
                Dispatcher.UIThread.RunJobs();
                var ph = box.GetVisualDescendants().OfType<Control>().FirstOrDefault(c => c.Name == "PART_Placeholder");
                Assert.True(ph is not null, "PART_Placeholder not found in the TextBox template");
                Assert.Equal(0.5, ph!.Opacity, 3);

                ContrastPalette.Apply(res, highContrast: true, Desert);
                Dispatcher.UIThread.RunJobs();
                // WindowText at 50 percent on Window was about 2.6:1 in Desert; at full strength it is 10.4:1.
                Assert.Equal(1.0, ph.Opacity, 3);

                ContrastPalette.Apply(res, highContrast: false, Desert);
                Dispatcher.UIThread.RunJobs();
                Assert.Equal(0.5, ph.Opacity, 3);
            }
            finally
            {
                ContrastPalette.Apply(res, highContrast: false, Desert);
                window.Close();
            }
        });
    }

    private static string Hex(IBrush? b) => b is ISolidColorBrush s ? $"#{s.Color.R:X2}{s.Color.G:X2}{s.Color.B:X2}" : b?.ToString() ?? "none";

    private static double Ratio(string a, string b)
    {
        static double L(string h)
        {
            double C(int i) { var v = Convert.ToInt32(h.Substring(i, 2), 16) / 255.0; return v <= 0.04045 ? v / 12.92 : Math.Pow((v + 0.055) / 1.055, 2.4); }
            return 0.2126 * C(1) + 0.7152 * C(3) + 0.0722 * C(5);
        }
        double x = L(a), y = L(b);
        return (Math.Max(x, y) + 0.05) / (Math.Min(x, y) + 0.05);
    }

    /// <summary>
    /// Moves the headless pointer over each button and presses it, then reads the Background and Foreground the
    /// template's ContentPresenter (which draws the fill and the label) really has in that state.
    /// </summary>
    private static Dictionary<string, (string Back, string Text)> States(bool highContrast)
    {
        var result = new Dictionary<string, (string, string)>();
        var res = Application.Current!.Resources;
        var primary = new Button { Content = "Check this hostname", Classes = { "primary" } };
        var ghost = new Button { Content = "Open report", Classes = { "ghost" } };
        var panel = new StackPanel { Spacing = 40, Margin = new Thickness(20), Children = { primary, ghost } };
        var window = new Window { Width = 400, Height = 300, Content = panel };
        window.Show();
        try
        {
            ContrastPalette.Apply(res, highContrast, Desert);
            Dispatcher.UIThread.RunJobs();
            foreach (var (name, b) in new[] { ("primary", primary), ("ghost", ghost) })
            {
                var cp = b.GetVisualDescendants().OfType<ContentPresenter>().First(c => c.Name == "PART_ContentPresenter");
                var centre = b.TranslatePoint(new Point(b.Bounds.Width / 2, b.Bounds.Height / 2), window)!.Value;
                result[name + " normal"] = (Hex(cp.Background), Hex(cp.Foreground));
                window.MouseMove(centre, RawInputModifiers.None);
                Dispatcher.UIThread.RunJobs();
                Assert.True(b.IsPointerOver, name + " is not under the pointer");
                result[name + " hover"] = (Hex(cp.Background), Hex(cp.Foreground));
                window.MouseDown(centre, MouseButton.Left, RawInputModifiers.None);
                Dispatcher.UIThread.RunJobs();
                Assert.True(b.IsPressed, name + " is not pressed");
                result[name + " pressed"] = (Hex(cp.Background), Hex(cp.Foreground));
                window.MouseUp(new Point(390, 290), MouseButton.Left, RawInputModifiers.None);
                window.MouseMove(new Point(390, 290), RawInputModifiers.None);
                Dispatcher.UIThread.RunJobs();
            }
        }
        finally
        {
            ContrastPalette.Apply(res, highContrast: false, Desert);
            window.Close();
        }
        return result;
    }

    [Fact]
    public void Buttons_keep_the_Windows_app_colours_when_hovered_and_pressed_in_normal_mode()
    {
        // The Windows app: Check this hostname turns lighter teal on hover and darker teal when pressed, with
        // navy text; the outlined buttons get a dark teal fill with teal text. The Avalonia copy fell back to the
        // Fluent theme's grey (#FFFFFF on #737985 when pressed, 4.37:1).
        Run(() =>
        {
            var s = States(highContrast: false);
            var expected = new Dictionary<string, (string, string)>
            {
                ["primary normal"] = ("#2DD4BF", "#070B14"),
                ["primary hover"] = ("#5EEAD4", "#070B14"),
                ["primary pressed"] = ("#14B8A6", "#070B14"),
                ["ghost hover"] = ("#1A2A3A", "#5EEAD4"),
                ["ghost pressed"] = ("#1A2A3A", "#5EEAD4"),
            };
            var wrong = expected.Where(e => s[e.Key] != e.Value).Select(e => $"{e.Key}: drawn {s[e.Key].Text} on {s[e.Key].Back}, intended {e.Value.Item2} on {e.Value.Item1}").ToList();
            Assert.True(wrong.Count == 0, string.Join("; ", wrong));
            foreach (var e in expected)
                Assert.True(Ratio(e.Value.Item1, e.Value.Item2) >= 4.5, e.Key);
        });
    }

    /// <summary>
    /// Regression guard, not a test of 180f54e. High contrast hover and press were already right before that
    /// commit: ContrastPalette.FluentRoles (18643a5) maps the Fluent theme's ButtonBackgroundPointerOver,
    /// ButtonBackgroundPressed, ButtonForegroundPointerOver and ButtonForegroundPressed to Highlight and
    /// HighlightText. With 180f54e's App.axaml and ContrastPalette.cs changes reverted this test still passes
    /// (checked December 14, 2026); the normal-mode test above is the one that fails. This one keeps the
    /// ContentPresenter styles that 180f54e added from breaking the high contrast colours.
    /// </summary>
    [Fact]
    public void High_contrast_hover_and_press_stay_Highlight_and_HighlightText_regression_guard()
    {
        Run(() =>
        {
            var s = States(highContrast: true);
            foreach (var key in new[] { "primary hover", "primary pressed", "ghost hover", "ghost pressed" })
                Assert.True(s[key] == ("#903909", "#FFF5E3"), $"{key}: drawn {s[key].Text} on {s[key].Back}, intended HighlightText #FFF5E3 on Highlight #903909");
            Assert.Equal(("#FFFAEF", "#202020"), s["primary normal"]);
        });
    }
}
