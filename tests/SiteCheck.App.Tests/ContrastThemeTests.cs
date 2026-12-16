// CODEMAP FILE: tests/SiteCheck.App.Tests/ContrastThemeTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.5
// Role: Loads the real App.xaml resources and the real MainWindow, simulates a Windows contrast theme with ContrastTheme.Apply, and inspects the brushes every element actually ends up with. Also checks normal mode keeps the exact App.xaml colours and that a switch reaches elements already built (live).
// Called by: dotnet test (Windows only).
// Calls: SiteCheck.App.App, MainWindow, ContrastTheme; SiteCheck.Core models for sample findings.
// Invariants: Never changes the PC theme. The simulation swaps the app's own resources only, so WPF's built-in parts (scroll bars, the progress bar) keep the normal Windows theme here; under a real contrast theme WPF swaps those itself.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using System.IO;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Documents;
using System.Windows.Media;
using System.Windows.Media.Effects;
using System.Windows.Shapes;
using System.Windows.Threading;
using SiteCheck.App;
using SiteCheck.Core;

namespace SiteCheck.App.Tests;

/// <summary>One STA thread that owns the single WPF Application for the whole test run.</summary>
internal static class Ui
{
    private static readonly Lazy<Dispatcher> Thread = new(() =>
    {
        Dispatcher? dispatcher = null;
        using var ready = new ManualResetEventSlim();
        var t = new System.Threading.Thread(() =>
        {
            var app = new SiteCheck.App.App();
            app.InitializeComponent();
            // App.xaml names MainWindow as StartupUri, and WPF opens it once this thread's dispatcher runs,
            // which put a real Rampart window on the screen of the PC running the tests. The public setter
            // refuses null, so the test clears WPF's own field. NoHostWindowTests proves nothing is shown.
            typeof(Application).GetField("_startupUri", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!.SetValue(app, null);
            // Closing a test window must not shut the shared WPF Application down.
            app.ShutdownMode = ShutdownMode.OnExplicitShutdown;
            dispatcher = Dispatcher.CurrentDispatcher;
            ready.Set();
            Dispatcher.Run();
        });
        t.SetApartmentState(ApartmentState.STA);
        t.IsBackground = true;
        t.Start();
        ready.Wait();
        return dispatcher!;
    });

    public static void Run(Action action) => Thread.Value.Invoke(action);

    public static ResourceDictionary Resources => Application.Current.Resources;
}

[CollectionDefinition("wpf", DisableParallelization = true)]
public class WpfCollection { }

[Collection("wpf")]
public class ContrastThemeTests
{
    private static string Read(string file)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(System.IO.Path.Combine(dir.FullName, "SiteCheck.sln"))) dir = dir.Parent;
        Assert.NotNull(dir);
        return File.ReadAllText(System.IO.Path.Combine(dir!.FullName, file));
    }

    /// <summary>The colours App.xaml writes for each brush key, read from the file itself.</summary>
    private static Dictionary<string, string> AppXamlColours()
    {
        var xaml = Read("src/SiteCheck.App/App.xaml");
        var colours = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (Match m in Regex.Matches(xaml, "<Color x:Key=\"(\\w+)\">(#[0-9A-Fa-f]{6})</Color>"))
            colours["color:" + m.Groups[1].Value] = m.Groups[2].Value;
        foreach (Match m in Regex.Matches(xaml, "<SolidColorBrush x:Key=\"(\\w+)\" Color=\"([^\"]+)\"/>"))
        {
            var v = m.Groups[2].Value;
            var r = Regex.Match(v, "\\{StaticResource (\\w+)\\}");
            colours[m.Groups[1].Value] = r.Success ? colours["color:" + r.Groups[1].Value] : v;
        }
        return colours.Where(kv => !kv.Key.StartsWith("color:", StringComparison.Ordinal)).ToDictionary(kv => kv.Key, kv => kv.Value);
    }

    private static string Hex(Color c) => c.A == 0 ? "Transparent" : $"#{c.R:X2}{c.G:X2}{c.B:X2}";

    private static readonly ContrastTheme.Role[] ColourRoles =
        Enum.GetValues<ContrastTheme.Role>().Where(r => r != ContrastTheme.Role.NoEffect).ToArray();

    private static HashSet<Color> SystemPalette() =>
        ColourRoles.Select(r => ((SolidColorBrush)ContrastTheme.SystemBrush(r)!).Color).ToHashSet();

    [Fact]
    public void Every_brush_and_effect_in_App_xaml_has_a_contrast_theme_role()
    {
        var xaml = Read("src/SiteCheck.App/App.xaml");
        var keys = Regex.Matches(xaml, "<(SolidColorBrush|DropShadowEffect) x:Key=\"(\\w+)\"").Select(m => m.Groups[2].Value).ToList();
        Assert.True(keys.Count >= 40, $"only {keys.Count} keys found");
        var missing = keys.Where(k => !ContrastTheme.Roles.ContainsKey(k)).ToList();
        var stale = ContrastTheme.Roles.Keys.Where(k => !keys.Contains(k)).ToList();
        Assert.True(missing.Count == 0, "No contrast role: " + string.Join(", ", missing));
        Assert.True(stale.Count == 0, "Role for a key App.xaml does not define: " + string.Join(", ", stale));
    }

    [Theory]
    [InlineData("src/SiteCheck.App/App.xaml")]
    [InlineData("src/SiteCheck.App/MainWindow.xaml")]
    public void No_colour_is_written_into_a_style_or_layout_and_palette_keys_are_read_live(string file)
    {
        var text = Regex.Replace(Read(file), "<!--.*?-->", "", RegexOptions.Singleline);
        var bad = new List<string>();
        foreach (var line in text.Split('\n'))
        {
            var defines = line.Contains("x:Key=", StringComparison.Ordinal) && (line.Contains("<SolidColorBrush", StringComparison.Ordinal) || line.Contains("<Color ", StringComparison.Ordinal) || line.Contains("<DropShadowEffect", StringComparison.Ordinal));
            if (!defines && Regex.IsMatch(line, "#[0-9A-Fa-f]{6}")) bad.Add(line.Trim());
        }
        foreach (Match m in Regex.Matches(text, "\\{StaticResource (\\w+)\\}"))
        {
            if (ContrastTheme.Roles.ContainsKey(m.Groups[1].Value)) bad.Add(m.Value);
        }
        Assert.True(bad.Count == 0, file + ":\n" + string.Join("\n", bad));
    }

    [Fact]
    public void Code_built_windows_read_palette_brushes_live()
    {
        var code = Read("src/SiteCheck.App/MainWindow.xaml.cs");
        Assert.DoesNotContain("(Brush)FindResource(", code, StringComparison.Ordinal);
        Assert.DoesNotContain("Application.Current.Resources[\"", code, StringComparison.Ordinal);
        Assert.Contains("SetResourceReference(BackgroundProperty, \"NavyBrush\")", code, StringComparison.Ordinal);
    }

    [Fact]
    public void Normal_mode_keeps_the_exact_App_xaml_colours_and_comes_back_after_a_contrast_theme()
    {
        var expected = AppXamlColours();
        Ui.Run(() =>
        {
            var res = Ui.Resources;
            ContrastTheme.Apply(res, highContrast: false);
            void Check(string when)
            {
                foreach (var (key, hex) in expected)
                {
                    var brush = Assert.IsType<SolidColorBrush>(res[key]);
                    Assert.True(string.Equals(hex, Hex(brush.Color), StringComparison.OrdinalIgnoreCase), $"{when}: {key} is {Hex(brush.Color)}, App.xaml says {hex}");
                }
                Assert.IsType<DropShadowEffect>(res["CardShadow"]);
                Assert.IsType<DropShadowEffect>(res["LogoGlow"]);
            }
            Check("start");
            ContrastTheme.Apply(res, highContrast: true);
            ContrastTheme.Apply(res, highContrast: false);
            Check("after a contrast theme");
        });
    }

    [Fact]
    public void A_contrast_theme_swaps_every_brush_for_its_system_colour_and_removes_glows()
    {
        Ui.Run(() =>
        {
            var res = Ui.Resources;
            try
            {
                ContrastTheme.Apply(res, highContrast: true);
                foreach (var (key, role) in ContrastTheme.Roles)
                {
                    if (role == ContrastTheme.Role.NoEffect)
                    {
                        Assert.Null(res[key]);
                        continue;
                    }
                    var brush = Assert.IsType<SolidColorBrush>(res[key]);
                    Assert.Equal(((SolidColorBrush)ContrastTheme.SystemBrush(role)!).Color, brush.Color);
                }
                Assert.Same(SystemColors.WindowBrush, res["CardBrush"]);
                Assert.Same(SystemColors.WindowTextBrush, res["TextBrush"]);
                Assert.Same(SystemColors.WindowTextBrush, res["FocusRingBrush"]);
                Assert.Same(SystemColors.HotTrackBrush, res["LinkBrush"]);
                Assert.Same(SystemColors.HighlightBrush, res["ChoiceCheckedBackBrush"]);
                Assert.Same(SystemColors.HighlightTextBrush, res["ChoiceGlyphBrush"]);
                Assert.Same(SystemColors.GrayTextBrush, res["GhostDisabledTextBrush"]);
                Assert.Same(SystemColors.ControlBrush, res["PrimaryBackBrush"]);
                Assert.Same(SystemColors.ControlTextBrush, res["PrimaryTextBrush"]);
            }
            finally
            {
                ContrastTheme.Apply(res, highContrast: false);
            }
        });
    }

    [Theory]
    [InlineData("KeyboardFocusRing")]
    [InlineData("KeyboardFocusRingPill")]
    [InlineData("KeyboardFocusRingField")]
    [InlineData("KeyboardFocusRingInset")]
    public void The_focus_ring_follows_the_contrast_theme_live(string ringKey)
    {
        Ui.Run(() =>
        {
            var res = Ui.Resources;
            var host = new StackPanel();
            var ring = new Control { Style = (Style)res[ringKey] };
            host.Children.Add(ring);
            var window = new Window { Content = host };
            ring.ApplyTemplate();
            var border = (Border)VisualTreeHelper.GetChild(ring, 0);
            try
            {
                ContrastTheme.Apply(res, false);
                Assert.Equal("#F8FAFC", Hex(((SolidColorBrush)border.BorderBrush).Color));
                ContrastTheme.Apply(res, true);
                Assert.Equal(SystemColors.WindowTextColor, ((SolidColorBrush)border.BorderBrush).Color);
                ContrastTheme.Apply(res, false);
                Assert.Equal("#F8FAFC", Hex(((SolidColorBrush)border.BorderBrush).Color));
            }
            finally
            {
                ContrastTheme.Apply(res, false);
                window.Close();
            }
        });
    }

    internal static MainWindow BuildWindowWithEveryPart()
    {
        var w = new MainWindow();
        var step = new NextStep("Add a header", "Add this header to the site.", "HSTS", Lines: new[] { new FixLine("Add this line.", "Strict-Transport-Security: max-age=31536000") }, WhenTo: "Now.", WhenNot: "Never.");
        var sections = new List<FindingSectionView>();
        foreach (var (state, kind) in new[] { (FindingState.Present, "Present"), (FindingState.Attention, "Attention"), (FindingState.Incomplete, "Incomplete") })
        {
            sections.Add(new FindingSectionView
            {
                Title = kind,
                Cards =
                {
                    new FindingView
                    {
                        Title = "Card " + kind, State = kind, StateKind = MainWindow.StateKindOf(state),
                        Observation = "Seen.", Method = "How.", Caveat = "Limits.",
                        HasFix = true, FixVisibility = Visibility.Visible, FixTitle = step.Title, FixBody = step.Body,
                        FixLines = { new FixLineView { Text = "Add this line.", Copy = "x", CopyVisibility = Visibility.Visible } },
                        WhenTo = "Now.", WhenNot = "Never.", WhenVisibility = Visibility.Visible
                    }
                }
            });
        }
        w.SectionList.ItemsSource = sections;
        // Hidden until a report arrives since 1.9.5; ShowReport makes it visible in the app.
        w.SectionList.Visibility = Visibility.Visible;
        w.StackList.ItemsSource = new[] { "Cloudflare" };
        w.NextList.ItemsSource = new[] { step };
        w.LimitsList.ItemsSource = new[] { "A limit." };
        w.SummaryBox.Visibility = Visibility.Visible;
        w.NextBox.Visibility = Visibility.Visible;
        w.LimitsBox.Visibility = Visibility.Visible;
        w.BusyPanel.Visibility = Visibility.Visible;
        w.CancelButton.Visibility = Visibility.Visible;
        w.PermissionBox.IsChecked = true;
        w.CopyButton.IsEnabled = false;
        w.Width = 1280;
        w.Height = 900;
        // Lay the window out without showing it: no window appears and no focus changes.
        var content = (FrameworkElement)w.Content;
        for (var pass = 0; pass < 3; pass++)
        {
            content.Measure(new Size(1280, 6000));
            content.Arrange(new Rect(0, 0, 1280, 6000));
            content.UpdateLayout();
            Dispatcher.CurrentDispatcher.Invoke(() => { }, DispatcherPriority.Background);
        }
        return w;
    }

    /// <summary>Every brush and effect actually set on every element of the built window.</summary>
    private static List<(string Where, object? Value)> Paints(DependencyObject root)
    {
        var found = new List<(string, object?)>();
        void Walk(DependencyObject d, bool insideWpfPart)
        {
            // WPF's own scroll bar and progress bar parts: under a real contrast theme WPF swaps in its
            // high contrast theme for these itself; this simulation cannot, so they are skipped.
            var part = insideWpfPart || d is ScrollBar || d is ProgressBar;
            if (!part)
            {
                var name = d.GetType().Name + ((d as FrameworkElement)?.Name is { Length: > 0 } n ? "#" + n : "");
                void Add(string prop, object? v) { if (v is not null) found.Add((name + "." + prop, v)); }
                switch (d)
                {
                    // A control's own Background and BorderBrush show only through its template, whose
                    // Borders and shapes are walked below; the app's templates draw named brushes, so the
                    // unused WPF defaults on the control itself (for example #707070) are not on screen.
                    case Control c: Add("Foreground", c.Foreground); break;
                    case Border b: Add("Background", b.Background); Add("BorderBrush", b.BorderBrush); break;
                    case TextBlock t: Add("Foreground", t.Foreground); Add("Background", t.Background); break;
                    case Panel p: Add("Background", p.Background); break;
                    case Shape s: Add("Fill", s.Fill); Add("Stroke", s.Stroke); break;
                }
                if (d is TextBoxBase tb) Add("CaretBrush", tb.CaretBrush);
                if (d is UIElement u && u.Effect is not null) found.Add((name + ".Effect", u.Effect));
            }
            if (d is FrameworkElement fe) fe.ApplyTemplate();
            for (var i = 0; i < VisualTreeHelper.GetChildrenCount(d); i++) Walk(VisualTreeHelper.GetChild(d, i), part);
        }
        Walk(root, false);
        return found;
    }

    [Fact]
    public void In_a_simulated_contrast_theme_every_colour_in_the_real_window_is_a_system_colour_and_normal_mode_comes_back_live()
    {
        Ui.Run(() =>
        {
            var res = Ui.Resources;
            ContrastTheme.Apply(res, false);
            var w = BuildWindowWithEveryPart();
            try
            {
                var normal = Paints(w);
                // The window really built every part, including generated cards, chips and fix lines.
                var texts = Texts(w);
                Assert.True(texts.Contains("Present"), "Section titles missing: " + string.Join(" | ", texts.Take(60)));
                foreach (var t in new[] { "Card Present", "Card Attention", "Card Incomplete", "Cloudflare", "Add this line.", "A limit.", "Check this hostname" })
                    Assert.Contains(t, texts);
                Assert.True(normal.Count > 100, $"only {normal.Count} painted properties found");

                ContrastTheme.Apply(res, true);
                w.UpdateLayout();
                var system = SystemPalette();
                var contrast = Paints(w);
                var wrong = new List<string>();
                foreach (var (where, value) in contrast)
                {
                    if (value is SolidColorBrush b)
                    {
                        if (b.Color.A == 0 || system.Contains(b.Color)) continue;
                        wrong.Add($"{where} = {Hex(b.Color)}");
                    }
                    else if (value is Effect) wrong.Add($"{where} = {value.GetType().Name}");
                    else if (value is Brush) wrong.Add($"{where} = {value.GetType().Name}");
                }
                Assert.True(wrong.Count == 0, "Not a system colour in the contrast theme:\n" + string.Join("\n", wrong.Distinct()));

                // The same element instances change back: the switch is live, nothing is rebuilt.
                ContrastTheme.Apply(res, false);
                w.UpdateLayout();
                var back = Paints(w);
                Assert.Equal(normal.Select(p => p.Where + "=" + Describe(p.Value)), back.Select(p => p.Where + "=" + Describe(p.Value)));
            }
            finally
            {
                ContrastTheme.Apply(res, false);
                w.Close();
            }
        });
    }

    [Fact]
    public void In_a_contrast_theme_the_open_finding_sections_draw_window_text_on_the_window_colour()
    {
        // The Linux and macOS copies once drew these panels with a fixed dark fill. Here every Details, When to do
        // this and How to fix this section of every card is opened, and each text in it must be WindowText on Window.
        Ui.Run(() =>
        {
            var res = Ui.Resources;
            var w = BuildWindowWithEveryPart();
            try
            {
                ContrastTheme.Apply(res, true);
                LayOut(w);
                var expanders = Below<Expander>((DependencyObject)w.Content).ToList();
                Assert.True(expanders.Count >= 9, $"Only {expanders.Count} finding sections were built; expected three on each of three cards. Texts: " + string.Join(" | ", Texts(w).Take(40)));
                foreach (var e in expanders) e.IsExpanded = true;
                LayOut(w);
                var wrong = new List<string>();
                var seen = new List<string>();
                foreach (var e in expanders)
                {
                    Assert.True(e.Content is DependencyObject, $"{AutomationProperties.GetName(e)} has no content.");
                    foreach (var t in Below<TextBlock>((DependencyObject)e.Content).Where(t => !InsideButton(t, e)))
                    {
                        seen.Add(t.Text);
                        var fg = (t.Foreground as SolidColorBrush)?.Color;
                        var bg = ColourBehind(t);
                        if (fg != SystemColors.WindowTextColor || bg != SystemColors.WindowColor)
                            wrong.Add($"{AutomationProperties.GetName(e)}: \"{t.Text}\" is {(fg is { } f ? Hex(f) : "not a plain colour")} on {(bg is { } b ? Hex(b) : "nothing")}");
                    }
                }
                // The Details text ("How.", "Limits.") is only drawn once the section is open: prove it was checked.
                foreach (var text in new[] { "How.", "Limits.", "Now.", "Never.", "Add this line." }) Assert.Contains(text, seen);
                Assert.True(wrong.Count == 0, "Open finding sections that are not WindowText on Window in a contrast theme:\n" + string.Join("\n", wrong.Distinct()));
            }
            finally
            {
                ContrastTheme.Apply(res, false);
                w.Close();
            }
        });
    }

    private static void LayOut(Window w)
    {
        var content = (FrameworkElement)w.Content;
        for (var pass = 0; pass < 3; pass++)
        {
            content.Measure(new Size(1280, 9000));
            content.Arrange(new Rect(0, 0, 1280, 9000));
            content.UpdateLayout();
            Dispatcher.CurrentDispatcher.Invoke(() => { }, DispatcherPriority.Background);
        }
    }

    private static IEnumerable<T> Below<T>(DependencyObject root) where T : DependencyObject
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is T t) yield return t;
            foreach (var d in Below<T>(child)) yield return d;
        }
    }

    private static bool InsideButton(DependencyObject d, DependencyObject stop)
    {
        for (var p = VisualTreeHelper.GetParent(d); p is not null && p != stop; p = VisualTreeHelper.GetParent(p))
            if (p is ButtonBase) return true;
        return false;
    }

    /// <summary>The first solid, visible background behind an element, walking up the visual tree.</summary>
    private static Color? ColourBehind(DependencyObject d)
    {
        for (var p = VisualTreeHelper.GetParent(d); p is not null; p = VisualTreeHelper.GetParent(p))
        {
            var brush = p switch
            {
                Border b => b.Background,
                Panel panel => panel.Background,
                Control c => c.Background,
                _ => null,
            };
            if (brush is SolidColorBrush s && s.Color.A > 0) return s.Color;
            if (brush is not null && brush is not SolidColorBrush) return null;
        }
        return null;
    }

    private static HashSet<string> Texts(DependencyObject root)
    {
        var all = new HashSet<string>(StringComparer.Ordinal);
        void Walk(DependencyObject d)
        {
            if (d is TextBlock t && !string.IsNullOrEmpty(t.Text)) all.Add(t.Text);
            if (d is ContentPresenter { Content: string s }) all.Add(s);
            for (var i = 0; i < VisualTreeHelper.GetChildrenCount(d); i++) Walk(VisualTreeHelper.GetChild(d, i));
        }
        Walk(root);
        return all;
    }

    private static string Describe(object? v) => v switch
    {
        SolidColorBrush b => Hex(b.Color),
        DropShadowEffect e => $"shadow {Hex(e.Color)} {e.BlurRadius} {e.Opacity}",
        null => "null",
        _ => v.GetType().Name,
    };

    [Fact]
    public void Contrast_theme_states_use_the_documented_pairs()
    {
        Ui.Run(() =>
        {
            var res = Ui.Resources;
            ContrastTheme.Apply(res, true);
            var w = BuildWindowWithEveryPart();
            try
            {
                // A ticked permission box: Highlight fill with a HighlightText tick.
                w.PermissionBox.ApplyTemplate();
                var box = (Border)w.PermissionBox.Template.FindName("box", w.PermissionBox);
                var tick = (System.Windows.Shapes.Path)w.PermissionBox.Template.FindName("chk", w.PermissionBox);
                Assert.Equal(SystemColors.HighlightColor, ((SolidColorBrush)box.Background).Color);
                Assert.Equal(SystemColors.HighlightTextColor, ((SolidColorBrush)tick.Stroke).Color);
                // A greyed-out ghost button: GrayText outline and label.
                w.CopyButton.ApplyTemplate();
                var bd = (Border)w.CopyButton.Template.FindName("bd", w.CopyButton);
                var cp = (ContentPresenter)w.CopyButton.Template.FindName("cp", w.CopyButton);
                Assert.Equal(SystemColors.GrayTextColor, ((SolidColorBrush)bd.BorderBrush).Color);
                Assert.Equal(SystemColors.GrayTextColor, ((SolidColorBrush)TextElement.GetForeground(cp)).Color);
                // The primary button: ButtonFace with ButtonText.
                Assert.Equal(SystemColors.ControlColor, ((SolidColorBrush)w.RunButton.Background).Color);
                Assert.Equal(SystemColors.ControlTextColor, ((SolidColorBrush)w.RunButton.Foreground).Color);
            }
            finally
            {
                ContrastTheme.Apply(res, false);
                w.Close();
            }
        });
    }
}
