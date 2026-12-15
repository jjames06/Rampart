// CODEMAP FILE: tests/SiteCheck.App.Tests/DrawnButtonTextTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
// Role: Checks what the buttons and the progress bar actually DRAW, not only which brushes the resources hold: the effective Foreground of the TextBlock inside each button after layout (normal, pressed, disabled, and whatever a hover trigger sets), rendered pixels of the buttons with their WCAG contrast, the contrast-theme border of Check this hostname, and the progress bar colours.
// Called by: dotnet test (Windows only).
// Calls: SiteCheck.App.App, MainWindow, ContrastTheme (through ContrastThemeTests.BuildWindowWithEveryPart).
// Invariants: Never changes the PC theme. Contrast themes are simulated in the app's own resources (ContrastTheme.Apply). On a PC in the normal theme WindowText and ButtonText are both black, so contrast-mode checks compare brush instances as well as colours.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Documents;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using SiteCheck.App;

namespace SiteCheck.App.Tests;

[Collection("wpf")]
public class DrawnButtonTextTests
{
    private static string Hex(Color c) => c.A == 0 ? "Transparent" : $"#{c.R:X2}{c.G:X2}{c.B:X2}";

    private static double L(Color c)
    {
        static double Ch(byte v) { var x = v / 255.0; return x <= 0.03928 ? x / 12.92 : Math.Pow((x + 0.055) / 1.055, 2.4); }
        return 0.2126 * Ch(c.R) + 0.7152 * Ch(c.G) + 0.0722 * Ch(c.B);
    }

    private static double Ratio(Color a, Color b) => (Math.Max(L(a), L(b)) + 0.05) / (Math.Min(L(a), L(b)) + 0.05);

    private static Color ColourOf(object? brush) => Assert.IsAssignableFrom<SolidColorBrush>(brush).Color;

    private static T? Find<T>(DependencyObject root) where T : DependencyObject
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var c = VisualTreeHelper.GetChild(root, i);
            if (c is T t) return t;
            if (Find<T>(c) is { } found) return found;
        }
        return null;
    }

    private static IEnumerable<T> All<T>(DependencyObject root) where T : DependencyObject
    {
        if (root is FrameworkElement fe) fe.ApplyTemplate();
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var c = VisualTreeHelper.GetChild(root, i);
            if (c is T t) yield return t;
            foreach (var x in All<T>(c)) yield return x;
        }
    }

    /// <summary>The TextBlock WPF made for the button's text, after layout: this is what is drawn.</summary>
    private static TextBlock DrawnText(Button b)
    {
        b.ApplyTemplate();
        b.UpdateLayout();
        var tb = Find<TextBlock>(b);
        Assert.True(tb is not null, $"no TextBlock inside {b.Name} '{b.Content}'");
        return tb!;
    }

    private static void Press(Button b, bool down)
    {
        typeof(ButtonBase).GetMethod("SetIsPressed", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(b, new object[] { down });
        b.UpdateLayout();
    }

    private static Border Bd(Button b) => (Border)b.Template.FindName("bd", b);

    private static Button FixLineCopy(MainWindow w) =>
        All<Button>(w).First(b => b.Content as string == "Copy");

    /// <summary>The surface a button sits on: the card, or the dark fix-line box for the Copy button.</summary>
    private static Color Surface(Button b) =>
        ColourOf(Application.Current.Resources[b.Content as string == "Copy" ? "Navy900Brush" : "CardBrush"]);

    /// <summary>The fill drawn behind the text: the template border's fill over the surface.</summary>
    private static Color Fill(Button b)
    {
        var fill = ColourOf(Bd(b).Background);
        return fill.A == 0 ? Surface(b) : fill;
    }

    [Fact]
    public void Normal_mode_button_text_is_drawn_in_the_intended_colour_in_every_state()
    {
        Ui.Run(() =>
        {
            var res = Ui.Resources;
            ContrastTheme.Apply(res, false);
            var w = ContrastThemeTests.BuildWindowWithEveryPart();
            try
            {
                w.SaveButton.IsEnabled = false;
                var expected = new (Button Button, string Hex)[]
                {
                    (w.RunButton, "#070B14"),
                    (w.CancelButton, "#5EEAD4"),
                    (w.OpenButton, "#5EEAD4"),
                    (w.CopyButton, "#B4C0D0"),
                    (w.SaveButton, "#B4C0D0"),
                    (FixLineCopy(w), "#5EEAD4"),
                };
                var wrong = new List<string>();
                foreach (var (b, hex) in expected)
                {
                    var tb = DrawnText(b);
                    var drawn = ColourOf(tb.Foreground);
                    if (Hex(drawn) != hex) wrong.Add($"{b.Name}{b.Content}: text drawn {Hex(drawn)}, intended {hex}");
                    var ratio = Ratio(drawn, Fill(b));
                    if (ratio < 4.5) wrong.Add($"{b.Name}{b.Content}: {Hex(drawn)} on {Hex(Fill(b))} is {ratio:F2}:1");
                }
                // Pressed: the template's pressed colours reach the text.
                Press(w.RunButton, true);
                var pressed = ColourOf(DrawnText(w.RunButton).Foreground);
                if (Hex(pressed) != "#070B14") wrong.Add($"RunButton pressed: text drawn {Hex(pressed)}, intended #070B14");
                if (Ratio(pressed, Fill(w.RunButton)) < 4.5) wrong.Add($"RunButton pressed: {Ratio(pressed, Fill(w.RunButton)):F2}:1");
                Press(w.RunButton, false);
                // Disabled primary button.
                w.RunButton.IsEnabled = false;
                var off = ColourOf(DrawnText(w.RunButton).Foreground);
                if (Hex(off) != "#C5D0DE") wrong.Add($"RunButton disabled: text drawn {Hex(off)}, intended #C5D0DE");
                if (Ratio(off, Fill(w.RunButton)) < 4.5) wrong.Add($"RunButton disabled: {Ratio(off, Fill(w.RunButton)):F2}:1");
                w.RunButton.IsEnabled = true;
                Assert.True(wrong.Count == 0, string.Join("\n", wrong));
            }
            finally
            {
                w.Close();
            }
        });
    }

    [Fact]
    public void Whatever_a_button_template_trigger_sets_on_the_presenter_is_what_the_text_draws()
    {
        // The hover, pressed and disabled triggers all set TextElement.Foreground on the presenter "cp".
        // A pointer cannot be moved in a unit test, so this sets that same property and reads the drawn text.
        Ui.Run(() =>
        {
            ContrastTheme.Apply(Ui.Resources, false);
            var w = ContrastThemeTests.BuildWindowWithEveryPart();
            try
            {
                var sentinel = new SolidColorBrush(Color.FromRgb(0x12, 0x34, 0x56));
                var wrong = new List<string>();
                foreach (var b in new[] { w.RunButton, w.CancelButton, w.OpenButton, w.CopyButton, FixLineCopy(w) })
                {
                    b.ApplyTemplate();
                    var cp = (ContentPresenter)b.Template.FindName("cp", b);
                    cp.SetValue(TextElement.ForegroundProperty, sentinel);
                    b.UpdateLayout();
                    var tb = DrawnText(b);
                    if (!ReferenceEquals(tb.Foreground, sentinel)) wrong.Add($"{b.Name}{b.Content}: presenter says #123456, text draws {Hex(ColourOf(tb.Foreground))} (set by {DependencyPropertyHelper.GetValueSource(tb, TextBlock.ForegroundProperty).BaseValueSource})");
                    cp.ClearValue(TextElement.ForegroundProperty);
                }
                Assert.True(wrong.Count == 0, string.Join("\n", wrong));
            }
            finally
            {
                w.Close();
            }
        });
    }

    [Fact]
    public void In_a_contrast_theme_button_text_is_drawn_in_ButtonText_HighlightText_or_GrayText()
    {
        Ui.Run(() =>
        {
            var res = Ui.Resources;
            ContrastTheme.Apply(res, true);
            var w = ContrastThemeTests.BuildWindowWithEveryPart();
            try
            {
                w.SaveButton.IsEnabled = false;
                var wrong = new List<string>();
                void Expect(Button b, Brush system, string state)
                {
                    var tb = DrawnText(b);
                    var same = ReferenceEquals(tb.Foreground, system) || ColourOf(tb.Foreground) == ((SolidColorBrush)system).Color && !ReferenceEquals(tb.Foreground, SystemColors.WindowTextBrush);
                    if (!same) wrong.Add($"{b.Name}{b.Content} {state}: text drawn {Hex(ColourOf(tb.Foreground))} from {(ReferenceEquals(tb.Foreground, SystemColors.WindowTextBrush) ? "WindowText" : "another brush")}, intended {Hex(((SolidColorBrush)system).Color)}");
                }
                foreach (var b in new[] { w.RunButton, w.CancelButton, w.OpenButton, FixLineCopy(w) }) Expect(b, SystemColors.ControlTextBrush, "normal");
                Expect(w.CopyButton, SystemColors.GrayTextBrush, "disabled");
                Expect(w.SaveButton, SystemColors.GrayTextBrush, "disabled");
                Press(w.RunButton, true);
                Expect(w.RunButton, SystemColors.HighlightTextBrush, "pressed");
                Press(w.RunButton, false);
                w.RunButton.IsEnabled = false;
                Expect(w.RunButton, SystemColors.GrayTextBrush, "disabled");
                w.RunButton.IsEnabled = true;
                Assert.True(wrong.Count == 0, string.Join("\n", wrong));
            }
            finally
            {
                ContrastTheme.Apply(res, false);
                w.Close();
            }
        });
    }

    /// <summary>Renders a button over its surface and returns the text pixel with the most contrast against the fill.</summary>
    private static (Color Text, Color Fill, double Ratio) RenderedText(Button b)
    {
        b.UpdateLayout();
        var w = (int)Math.Ceiling(b.ActualWidth);
        var h = (int)Math.Ceiling(b.ActualHeight);
        Assert.True(w > 20 && h > 20, $"{b.Name} has no size ({w} x {h})");
        var dv = new DrawingVisual();
        using (var ctx = dv.RenderOpen())
        {
            var rect = new Rect(0, 0, w, h);
            ctx.DrawRectangle(new SolidColorBrush(Surface(b)), null, rect);
            ctx.DrawRectangle(new VisualBrush(b) { Stretch = Stretch.None, AlignmentX = AlignmentX.Left, AlignmentY = AlignmentY.Top }, null, rect);
        }
        var bmp = new RenderTargetBitmap(w, h, 96, 96, PixelFormats.Pbgra32);
        bmp.Render(dv);
        var px = new byte[w * h * 4];
        bmp.CopyPixels(px, w * 4, 0);
        Color At(int x, int y) { var i = (y * w + x) * 4; return Color.FromRgb(px[i + 2], px[i + 1], px[i]); }
        var fill = At(8, h / 2);
        var pad = b.Padding;
        var best = (Text: fill, Ratio: 1.0);
        for (var y = (int)(h * 0.25); y < (int)(h * 0.75); y++)
        {
            for (var x = (int)pad.Left; x < w - (int)pad.Right; x++)
            {
                var r = Ratio(At(x, y), fill);
                if (r > best.Ratio) best = (At(x, y), r);
            }
        }
        return (best.Text, fill, best.Ratio);
    }

    [Fact]
    public void Rendered_button_pixels_show_the_intended_text_colour_at_4_5_to_1_or_more()
    {
        Ui.Run(() =>
        {
            ContrastTheme.Apply(Ui.Resources, false);
            var w = ContrastThemeTests.BuildWindowWithEveryPart();
            try
            {
                var wrong = new List<string>();
                foreach (var (b, hex) in new (Button, string)[] { (w.RunButton, "#070B14"), (w.OpenButton, "#5EEAD4"), (w.CopyButton, "#B4C0D0") })
                {
                    var (text, fill, ratio) = RenderedText(b);
                    var want = (Color)ColorConverter.ConvertFromString(hex);
                    var off = Math.Max(Math.Abs(text.R - want.R), Math.Max(Math.Abs(text.G - want.G), Math.Abs(text.B - want.B)));
                    if (off > 40) wrong.Add($"{b.Name}: strongest text pixel {Hex(text)} on {Hex(fill)}, intended {hex}");
                    if (ratio < 4.5) wrong.Add($"{b.Name}: strongest text pixel {Hex(text)} on {Hex(fill)} is {ratio:F2}:1");
                }
                Assert.True(wrong.Count == 0, string.Join("\n", wrong));
            }
            finally
            {
                w.Close();
            }
        });
    }

    [Fact]
    public void Check_this_hostname_has_a_ButtonText_border_in_a_contrast_theme_and_none_in_normal_mode()
    {
        Ui.Run(() =>
        {
            var res = Ui.Resources;
            var w = ContrastThemeTests.BuildWindowWithEveryPart();
            try
            {
                ContrastTheme.Apply(res, false);
                w.RunButton.ApplyTemplate();
                Assert.Equal("Transparent", Hex(ColourOf(Bd(w.RunButton).BorderBrush)));
                ContrastTheme.Apply(res, true);
                w.UpdateLayout();
                Assert.Same(SystemColors.ControlTextBrush, Bd(w.RunButton).BorderBrush);
                Assert.True(Bd(w.RunButton).BorderThickness.Left >= 1);
                ContrastTheme.Apply(res, false);
                w.UpdateLayout();
                Assert.Equal("Transparent", Hex(ColourOf(Bd(w.RunButton).BorderBrush)));
            }
            finally
            {
                ContrastTheme.Apply(res, false);
                w.Close();
            }
        });
    }

    [Fact]
    public void The_progress_bar_moves_in_Highlight_on_a_Window_track_with_a_WindowText_edge_in_a_contrast_theme()
    {
        // Microsoft's WinUI ProgressBar HighContrast dictionary: ProgressBarForeground SystemColorHighlightColor,
        // ProgressBarBackground SystemColorWindowColor, ProgressBarBorderBrush SystemColorWindowTextColor, border 1.
        Ui.Run(() =>
        {
            var res = Ui.Resources;
            var w = ContrastThemeTests.BuildWindowWithEveryPart();
            try
            {
                var edge = (Border)VisualTreeHelper.GetParent(w.BusyBar);
                ContrastTheme.Apply(res, false);
                w.UpdateLayout();
                Assert.Equal("#2DD4BF", Hex(ColourOf(w.BusyBar.Foreground)));
                Assert.Equal("#243247", Hex(ColourOf(w.BusyBar.Background)));
                Assert.Equal("Transparent", Hex(ColourOf(edge.BorderBrush)));
                ContrastTheme.Apply(res, true);
                w.UpdateLayout();
                Assert.Same(SystemColors.HighlightBrush, w.BusyBar.Foreground);
                Assert.Same(SystemColors.WindowBrush, w.BusyBar.Background);
                Assert.Same(SystemColors.WindowTextBrush, edge.BorderBrush);
                Assert.True(edge.BorderThickness.Left >= 1);
            }
            finally
            {
                ContrastTheme.Apply(res, false);
                w.Close();
            }
        });
    }
}
