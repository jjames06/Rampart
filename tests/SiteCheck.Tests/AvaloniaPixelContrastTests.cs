// CODEMAP FILE: tests/SiteCheck.Tests/AvaloniaPixelContrastTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
// Role: The drawn-contrast gate (WCAG 2.2 AA, SC 1.4.3 and 1.4.11). Renders the real Avalonia main window (first open, a check running, results with every panel open) and the About Rampart, Lawful use and Licence and warranty windows with the Skia renderer on Avalonia's headless platform, in the shipped dark look, the Fluent light variant (reported only while App.axaml pins Dark), the four Windows 11 contrast themes and the off-Windows high contrast palette. Text: the resolved foreground brush of every visible text element (with opacity) against the background read from the drawn frame, at 4.5:1, or 3:1 for large text; text of a control that is turned off is reported, not gated. Non-text parts, read from the drawn pixels at 3:1: the keyboard focus ring on every focusable control (or, for a control that fills its window, its own focused edge), the progress bar fill against its track and the card, the hostname box border, and the tick box and scope choice outlines and marks. Set RAMPART_CONTRAST_FRAMES to a folder to save each measured view as a PNG.
// Called by: dotnet test (Windows and Linux).
// Calls: Avalonia.Headless with Avalonia.Skia, SiteCheck.Desktop.MainWindow, ContrastPalette, SystemPalette.
// Invariants: No network. Never changes the PC theme: high contrast is simulated in the app's own resources with ContrastPalette.Apply, and every test puts the dark look back. A known failure stays listed here with its reason and the number of parts it covers until the product colour is fixed in its own release; if that number changes either way, the test fails, so the list stays true and cannot hide a new fault.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using System.Reflection;
using System.Runtime.InteropServices;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Presenters;
using Avalonia.Controls.Shapes;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Avalonia.Styling;
using Avalonia.Threading;
using Avalonia.VisualTree;
using SiteCheck.Core;
using SiteCheck.Desktop;
using Xunit.Abstractions;

namespace SiteCheck.Tests;

[Collection("avalonia")]
public class AvaloniaPixelContrastTests
{
    private readonly ITestOutputHelper _out;

    public AvaloniaPixelContrastTests(ITestOutputHelper output) => _out = output;

    // ---------------------------------------------------------------- themes

    /// <summary>
    /// The Windows 11 contrast themes as shipped (C:\Windows\Resources\Ease of Access Themes: hcblack.theme is
    /// Aquatic, hcwhite.theme Desert, hc1.theme Dusk, hc2.theme Night sky; read December 15, 2026).
    /// </summary>
    private static SystemPalette Palette(string window, string windowText, string buttonFace, string buttonText,
        string highlight, string highlightText, string grayText, string hotlight) => new(
        Color.Parse(window), Color.Parse(windowText), Color.Parse(buttonFace), Color.Parse(buttonText),
        Color.Parse(highlight), Color.Parse(highlightText), Color.Parse(grayText), Color.Parse(hotlight));

    private static readonly Dictionary<string, (ThemeVariant Variant, SystemPalette? HighContrast)> Themes = new()
    {
        ["Dark (as shipped)"] = (ThemeVariant.Dark, null),
        ["Light"] = (ThemeVariant.Light, null),
        ["Aquatic contrast theme"] = (ThemeVariant.Dark, Palette("#202020", "#FFFFFF", "#202020", "#FFFFFF", "#8EE3F0", "#263B50", "#A6A6A6", "#75E9FC")),
        ["Desert contrast theme"] = (ThemeVariant.Dark, Palette("#FFFAEF", "#3D3D3D", "#FFFAEF", "#202020", "#903909", "#FFF5E3", "#676767", "#1C5E75")),
        ["Dusk contrast theme"] = (ThemeVariant.Dark, Palette("#2D3236", "#FFFFFF", "#2D3236", "#B6F6F0", "#A1BFDE", "#212D3B", "#A6A6A6", "#70EBDE")),
        ["Night sky contrast theme"] = (ThemeVariant.Dark, Palette("#000000", "#FFFFFF", "#000000", "#FFEE32", "#D6B4FD", "#2B2B2B", "#A6A6A6", "#8080FF")),
        ["High contrast off Windows (fallback palette)"] = (ThemeVariant.Dark, SystemPalette.Fallback),
    };

    private static readonly string[] Views =
    {
        "Main window, first open",
        "Main window, check running",
        "Main window, results",
        "About Rampart window",
        "Lawful use window",
        "Licence and warranty window",
    };

    public static IEnumerable<object[]> ThemeAndView() =>
        from t in Themes.Keys from v in Views select new object[] { t, v };

    public static IEnumerable<object[]> ThemeOnly() => Themes.Keys.Select(t => new object[] { t });

    /// <summary>
    /// Real failures found when this gate was added (December 15, 2026). The product colours are not changed in a
    /// test pull request: each fix needs its own release with a changelog. Key: check | theme | view | a piece of
    /// the failure message. Count: how many failures contain the piece today. A different number fails the test
    /// either way: more means a new part has the same fault and must not hide behind this entry; fewer (or none)
    /// means something changed, so the entry is updated or removed in the release that fixes it.
    /// </summary>
    private static readonly Dictionary<string, (int Count, string Reason)> KnownFailures = new(StringComparer.Ordinal)
    {
        ["text | Desert contrast theme | Main window, results | panel: text #3D3D3D on #2B2B2B"] = (20,
            "The open Details, When to do this / when to skip and How to fix this panels keep the Fluent dark theme's panel fill #2B2B2B in high contrast " +
            "(ExpanderContentBackground is not in ContrastPalette.FluentRoles), so Desert's dark WindowText #3D3D3D on it is 1.30:1. " +
            "Fix in a product release: give the panel fill the Window role."),
    };

    // ---------------------------------------------------------------- tests

    [Theory]
    [MemberData(nameof(ThemeAndView))]
    public void Text_meets_WCAG_AA_contrast_as_drawn(string theme, string view)
    {
        var failures = new List<string>();
        var info = new List<string>();
        var checkedCount = 0;
        WithView(theme, view, (window, frame) =>
        {
            foreach (var t in TextElements(window))
            {
                var where = Describe(t.Element);
                // The background is read from the frame: the most common colour under the text is what the text
                // is drawn on, whatever template part painted it. The text colour is the resolved brush, blended
                // with its own and its parents' opacity over that background.
                var bg = frame.DominantColour(Bounds(t.Element, window)) ?? throw new InvalidOperationException(where + " has no area in the frame");
                var fg = Blend(t.Brush, t.Alpha, bg);
                var ratio = Wcag.Ratio(fg, bg);
                var large = t.FontSize >= 24 || (t.FontSize >= 18.66 && t.Weight >= FontWeight.Bold);
                var need = large ? 3.0 : 4.5;
                var line = $"{where}: text {Hex(fg)} on {Hex(bg)} is {ratio:F2}:1, needs {need:F1}:1 ({(large ? "large" : "normal")} text, {t.FontSize:0.#} px {t.Weight})";
                if (!t.Enabled)
                {
                    // WCAG 1.4.3 does not cover text of a control that is turned off. Shown for information only.
                    info.Add("turned off, not gated: " + line);
                    continue;
                }
                checkedCount++;
                if (ratio < need) failures.Add(line);
            }
        });
        Assert.True(checkedCount >= 1, $"only {checkedCount} text elements were found in {view}; the view did not render");
        Report("text", theme, view, checkedCount, failures, info);
    }

    [Theory]
    [MemberData(nameof(ThemeAndView))]
    public void Keyboard_focus_ring_meets_3_to_1_on_every_focusable_control(string theme, string view)
    {
        var failures = new List<string>();
        var checkedCount = 0;
        WithView(theme, view, (window, _) =>
        {
            // A frame with nothing focused shows what each ring is drawn on, and how each control looks unfocused.
            window.FocusManager?.Focus(null!, NavigationMethod.Unspecified, KeyModifiers.None);
            Assert.True(window.FocusManager?.GetFocusedElement() is null or Window, "could not clear focus: " + window.FocusManager?.GetFocusedElement());
            Settle();
            var before = Frame.Capture(window);
            var controls = window.GetVisualDescendants().OfType<InputElement>()
                .Where(c => c.Focusable && c.IsTabStop && c.IsEffectivelyVisible && c.IsEffectivelyEnabled && c.Bounds.Width > 0 && c.Bounds.Height > 0)
                .ToList();
            foreach (var c in controls)
            {
                var where = Describe(c);
                if (!c.Focus(NavigationMethod.Tab))
                {
                    failures.Add($"{where}: could not take keyboard focus");
                    continue;
                }
                Settle(60);
                var frame = Frame.Capture(window);
                var r = Bounds(c, window);
                var y = (int)(r.Top + r.Height / 2);
                // The ring is a 2 px line 2 px outside the control (App.axaml FocusAdorner, Margin -4). Sample the
                // middle of the ring on whichever side has room, and compare it with the colour the control sits on.
                int ringX;
                if (r.Left - 4 >= 0) ringX = (int)r.Left - 3;
                else if (r.Right + 4 <= frame.Width) ringX = (int)Math.Ceiling(r.Right) + 2;
                else
                {
                    // The control fills its window (the read-only text in the About, Lawful use and Licence
                    // windows), so a ring outside it cannot show. Then the control's own focused look must be the
                    // indicator: some edge of it must change by 3:1 between unfocused and focused.
                    var edges = new (int X, int Y, string Side)[]
                    {
                        ((int)r.Left, y, "left"), ((int)r.Left + 1, y, "left"),
                        ((int)Math.Ceiling(r.Right) - 1, y, "right"), ((int)Math.Ceiling(r.Right) - 2, y, "right"),
                        ((int)(r.Left + r.Width / 2), (int)r.Top, "top"), ((int)(r.Left + r.Width / 2), (int)r.Top + 1, "top"),
                        ((int)(r.Left + r.Width / 2), (int)Math.Ceiling(r.Bottom) - 1, "bottom"), ((int)(r.Left + r.Width / 2), (int)Math.Ceiling(r.Bottom) - 2, "bottom"),
                    };
                    var best = edges.Select(e => (e.Side, Now: frame.At(e.X, e.Y), Was: before.At(e.X, e.Y)))
                        .MaxBy(e => Wcag.Ratio(e.Now, e.Was));
                    var change = Wcag.Ratio(best.Now, best.Was);
                    checkedCount++;
                    if (change < 3) failures.Add($"{where}: fills its window, so the ring cannot show, and its own edge changes only from {Hex(best.Was)} to {Hex(best.Now)} ({change:F2}:1, {best.Side} edge) when it takes focus, needs 3:1");
                    continue;
                }
                var ring = frame.At(ringX, y);
                var around = before.At(ringX, y);
                var ratio = Wcag.Ratio(ring, around);
                checkedCount++;
                if (ratio < 3) failures.Add($"{where}: focus ring drawn {Hex(ring)} on {Hex(around)} is {ratio:F2}:1, needs 3:1");
            }
        });
        Assert.True(checkedCount >= 1, $"no focusable control was found in {view}: " + string.Join("; ", failures));
        Report("focus", theme, view, checkedCount, failures, new List<string>());
    }

    [Theory]
    [MemberData(nameof(ThemeOnly))]
    public void Progress_bar_fill_stands_out_from_its_track_and_the_card(string theme)
    {
        var failures = new List<string>();
        WithView(theme, "Main window, check running", (window, _) =>
        {
            var bar = window.FindControl<ProgressBar>("BusyBar")!;
            Assert.True(bar.IsIndeterminate, "the busy bar is expected to sweep (IsIndeterminate)");
            // The sweeping pieces and the fixed fill are painted with the same brush; read it from both.
            IBrush? Paint(string part) => Part<Border>(bar, part).Background;
            var sweep = new[] { "IndeterminateProgressBarIndicator", "IndeterminateProgressBarIndicator2" }.Select(Paint).ToList();
            // The sweep cannot be sampled reliably here: the headless animation clock does not move it while frames
            // are captured. A fixed 50 percent puts the same fill brush at a known place, so the frame is read there.
            bar.IsIndeterminate = false;
            bar.Minimum = 0;
            bar.Maximum = 100;
            bar.Value = 50;
            Settle(500);
            var fixedFill = Paint("PART_Indicator");
            foreach (var piece in sweep)
                Assert.True(piece is ISolidColorBrush s1 && fixedFill is ISolidColorBrush s2 && s1.Color == s2.Color,
                    $"the sweeping bar is painted {piece} but the fixed fill {fixedFill}; the sampled colour would not be the one people see");
            var frame = Frame.Capture(window);
            var r = Bounds(bar, window);
            Assert.True(r.Width > 100 && r.Height >= 4, $"progress bar is {r.Width}x{r.Height}");
            var y = (int)(r.Top + r.Height / 2);
            var fill = frame.At((int)(r.Left + r.Width * 0.25), y);
            var track = frame.At((int)(r.Left + r.Width * 0.75), y);
            var card = frame.At((int)(r.Left + r.Width * 0.25), (int)r.Top - 4);
            var a = Wcag.Ratio(fill, track);
            var b = Wcag.Ratio(fill, card);
            _out.WriteLine($"{theme}: progress fill {Hex(fill)}, track {Hex(track)}, card {Hex(card)}: fill to track {a:F2}:1, fill to card {b:F2}:1");
            if (a < 3) failures.Add($"progress bar: fill {Hex(fill)} on its track {Hex(track)} is {a:F2}:1, needs 3:1");
            if (b < 3) failures.Add($"progress bar: fill {Hex(fill)} next to the card {Hex(card)} is {b:F2}:1, needs 3:1");
        });
        Report("progress", theme, "Main window, check running", 2, failures, new List<string>());
    }

    [Theory]
    [MemberData(nameof(ThemeOnly))]
    public void Input_borders_and_tick_box_and_scope_choice_outlines_meet_3_to_1(string theme)
    {
        var failures = new List<string>();
        var checkedCount = 0;
        WithView(theme, "Main window, first open", (window, _) =>
        {
            var host = window.FindControl<TextBox>("HostBox")!;
            var run = window.FindControl<Button>("RunButton")!;
            var boxes = new[] { "PermissionBox", "LawBox", "ProtectFileBox" }.Select(n => window.FindControl<CheckBox>(n)!).ToList();
            var scopes = new[] { "StandardScope", "AssessmentScope" }.Select(n => window.FindControl<RadioButton>(n)!).ToList();

            void Edge(string what, Control part, Control owner)
            {
                // The outline is the pixel column at the part's left edge (1 or 2 px wide); take the strongest.
                var frame = Frame.Capture(window);
                var r = Bounds(part, window);
                var y = (int)(r.Top + r.Height / 2);
                var around = frame.At((int)r.Left - 2, y);
                var drawn = Enumerable.Range(0, 2).Select(i => frame.At((int)r.Left + i, y)).MaxBy(c => Wcag.Ratio(c, around));
                var ratio = Wcag.Ratio(drawn, around);
                checkedCount++;
                if (ratio < 3) failures.Add($"{what}: outline {Hex(drawn)} on {Hex(around)} is {ratio:F2}:1, needs 3:1");
            }

            void Mark(string what, Control part)
            {
                // A ticked box or chosen scope: the mark must stand out from the filled shape it sits in.
                var frame = Frame.Capture(window);
                var r = Bounds(part, window).Deflate(3);
                var fill = frame.DominantColour(r) ?? throw new InvalidOperationException(what + " has no area");
                var mark = frame.Pixels(r).MaxBy(c => Wcag.Ratio(c, fill));
                var ratio = Wcag.Ratio(mark, fill);
                checkedCount++;
                if (ratio < 3) failures.Add($"{what}: mark {Hex(mark)} on its fill {Hex(fill)} is {ratio:F2}:1, needs 3:1");
            }

            // Focus moved by a pointer press shows no ring, so the outline is read on its own.
            run.Focus(NavigationMethod.Pointer);
            Settle();
            Edge("hostname box, not focused", Part<Border>(host, "PART_BorderElement"), host);
            host.Focus(NavigationMethod.Pointer);
            Settle();
            Edge("hostname box, focused", Part<Border>(host, "PART_BorderElement"), host);
            run.Focus(NavigationMethod.Pointer);

            foreach (var box in boxes)
            {
                var name = Describe(box);
                box.IsChecked = false;
                Settle();
                Edge(name + ", not ticked", Part<Border>(box, "NormalRectangle"), box);
                box.IsChecked = true;
                Settle();
                Edge(name + ", ticked", Part<Border>(box, "NormalRectangle"), box);
                Mark(name + ", ticked", Part<Border>(box, "NormalRectangle"));
                box.IsChecked = false;
            }
            foreach (var scope in scopes)
            {
                var name = Describe(scope);
                var was = scope.IsChecked;
                scope.IsChecked = false;
                Settle();
                Edge(name + ", not chosen", Part<Ellipse>(scope, "OuterEllipse"), scope);
                scope.IsChecked = true;
                Settle();
                Edge(name + ", chosen", Part<Ellipse>(scope, "CheckOuterEllipse"), scope);
                Mark(name + ", chosen", Part<Ellipse>(scope, "CheckOuterEllipse"));
                scope.IsChecked = was;
            }
        });
        Report("outlines", theme, "Main window, first open", checkedCount, failures, new List<string>());
    }

    [Fact]
    public void The_app_pins_the_dark_look_so_Light_is_reached_only_if_that_pin_is_removed()
    {
        // The Light rows above guard a future change. Today App.axaml asks for Dark whatever the system says.
        AvaloniaHeadless.Run(() =>
        {
            var app = new App();
            app.Initialize();
            Assert.Equal(ThemeVariant.Dark, app.RequestedThemeVariant);
        });
    }

    [Fact]
    public void The_known_failure_list_only_names_themes_and_views_that_exist()
    {
        foreach (var key in KnownFailures.Keys)
        {
            Assert.True(KnownFailures[key].Count > 0, "a known failure needs a count above 0: " + key);
            var parts = key.Split(" | ");
            Assert.True(parts.Length == 4, key);
            Assert.Contains(parts[0], new[] { "text", "focus", "progress", "outlines" });
            Assert.True(Themes.ContainsKey(parts[1]), "unknown theme in " + key);
            Assert.True(Views.Contains(parts[2]), "unknown view in " + key);
        }
    }

    // ---------------------------------------------------------------- reporting

    private void Report(string check, string theme, string view, int checkedCount, List<string> failures, List<string> info)
    {
        var prefix = $"{check} | {theme} | {view} | ";
        var mine = KnownFailures.Where(k => k.Key.StartsWith(prefix, StringComparison.Ordinal))
            .Select(k => (Piece: k.Key[prefix.Length..], k.Value.Count, k.Value.Reason)).ToList();
        foreach (var i in info) _out.WriteLine(i);
        var known = new List<string>();
        var fresh = new List<string>();
        foreach (var f in failures)
        {
            var hit = mine.FirstOrDefault(k => f.Contains(k.Piece, StringComparison.Ordinal));
            if (hit.Piece is null) fresh.Add(f);
            else known.Add($"{f}\n    known failure: {hit.Reason}");
        }
        var changed = mine
            .Select(k => (k.Piece, k.Count, Seen: failures.Count(f => f.Contains(k.Piece, StringComparison.Ordinal))))
            .Where(k => k.Seen != k.Count)
            .Select(k => k.Seen == 0
                ? $"{prefix}{k.Piece}: listed for {k.Count} part(s), none fails any more. Remove it from KnownFailures."
                : $"{prefix}{k.Piece}: listed for {k.Count} part(s), {k.Seen} fail now. " +
                  (k.Seen > k.Count ? "A new part has the same fault; fix it or decide on it, do not just raise the count." : "Update the count to what still fails."))
            .ToList();
        _out.WriteLine($"{theme}, {view}: {checkedCount} checked, {fresh.Count} new failures, {known.Count} known failures.");
        foreach (var k in known) _out.WriteLine(k);
        if (theme == "Light" && AppPinsDark.Value)
        {
            // Nobody sees the light look today: App.axaml asks for Dark whatever the system says. Report what it
            // would show, and gate it as soon as that pin is removed.
            foreach (var f in fresh) _out.WriteLine("not reachable while the app pins the dark look, not gated: " + f);
            return;
        }
        var message = new List<string>();
        if (fresh.Count > 0) message.Add($"In the {theme}, {view}, {fresh.Count} part(s) are below WCAG 2.2 AA:\n  " + string.Join("\n  ", fresh));
        if (changed.Count > 0)
            message.Add("The known failures changed:\n  " + string.Join("\n  ", changed) + "\n  The parts that match now:\n  " +
                string.Join("\n  ", failures.Where(f => mine.Any(k => f.Contains(k.Piece, StringComparison.Ordinal)))));
        Assert.True(message.Count == 0, string.Join("\n", message));
    }

    private static readonly Lazy<bool> AppPinsDark = new(() =>
    {
        var pinned = false;
        AvaloniaHeadless.Run(() =>
        {
            var app = new App();
            app.Initialize();
            pinned = app.RequestedThemeVariant == ThemeVariant.Dark;
        });
        return pinned;
    });

    // ---------------------------------------------------------------- building the views

    private static void WithView(string theme, string view, Action<Window, Frame> check)
    {
        AvaloniaHeadless.Run(() =>
        {
            var app = Application.Current!;
            var (variant, high) = Themes[theme];
            var main = new MainWindow { Width = 1280, Height = 4400, WindowState = WindowState.Normal };
            Window? dialog = null;
            try
            {
                app.RequestedThemeVariant = variant;
                ContrastPalette.Apply(app.Resources, high is not null, high ?? SystemPalette.Fallback);
                main.Show();
                Dispatcher.UIThread.RunJobs();
                switch (view)
                {
                    case "Main window, first open":
                        break;
                    case "Main window, check running":
                        typeof(MainWindow).GetMethod("SetBusy", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(main, new object[] { true });
                        main.FindControl<TextBlock>("StatusText")!.Text = "Resolving public Internet addresses.";
                        break;
                    case "Main window, results":
                        ShowResults(main);
                        break;
                    default:
                        var label = view[..view.LastIndexOf(" window", StringComparison.Ordinal)];
                        var opener = main.GetVisualDescendants().OfType<Button>().Single(b => b.Content as string == label);
                        opener.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                        Dispatcher.UIThread.RunJobs();
                        dialog = Assert.Single(main.OwnedWindows);
                        break;
                }
                Settle();
                // Every part must be on screen: content scrolled out of the window would be measured against the footer.
                var scroller = main.GetVisualDescendants().OfType<ScrollViewer>().First();
                Assert.True(scroller.Extent.Height <= scroller.Viewport.Height + 0.5, $"{view} is {scroller.Extent.Height} px tall and does not fit the {scroller.Viewport.Height} px test window");
                var target = dialog ?? main;
                // To look at what was measured, set RAMPART_CONTRAST_FRAMES to a folder: each view is saved there as a PNG.
                var dir = Environment.GetEnvironmentVariable("RAMPART_CONTRAST_FRAMES");
                if (!string.IsNullOrEmpty(dir))
                {
                    Directory.CreateDirectory(dir);
                    using var png = target.CaptureRenderedFrame();
                    png?.Save(System.IO.Path.Combine(dir, $"{theme} - {view}.png".Replace(',', ' ')), new PngBitmapEncoderOptions());
                }
                check(target, Frame.Capture(target));
            }
            finally
            {
                dialog?.Close();
                main.Close();
                app.RequestedThemeVariant = ThemeVariant.Dark;
                ContrastPalette.Apply(app.Resources, highContrast: false, SystemPalette.Fallback);
                Dispatcher.UIThread.RunJobs();
            }
        });
    }

    /// <summary>A finished check with one card in every state, a How to fix this panel with copy lines, and every Details panel open.</summary>
    private static void ShowResults(MainWindow main)
    {
        var findings = new[]
        {
            new Finding("Admin pages", FindingState.Attention, "The admin page answered without a sign-in wall.", "GET /wp-admin/ once.", "This is not proof of a weakness."),
            new Finding("Mail policy", FindingState.NotFound, "No DMARC record was found.", "DNS TXT lookup.", "A missing record is not always a fault."),
            new Finding("TLS", FindingState.Incomplete, "The TLS step did not finish.", "One TLS handshake.", "Do not read this as all-clear."),
            new Finding("HTTPS", FindingState.Present, "HTTPS answered with a valid certificate.", "One HTTPS request.", "Covers this hostname only."),
        };
        var steps = new[]
        {
            new NextStep("Put a login wall in front of the admin URL", "Body text for the fix.", "Admin pages", Lines: new[]
            {
                new FixLine("Confirm /wp-admin/ in a private window while signed out.", "https://example.com/wp-admin/"),
                new FixLine("This line has nothing to copy."),
            }, WhenTo: "Do this when the site is live.", WhenNot: "Skip this on a test copy."),
        };
        main.FindControl<ItemsControl>("SectionList")!.ItemsSource = MainWindow.ToSections(findings, steps);
        main.FindControl<TextBlock>("SummaryTitle")!.Text = "www.example.com";
        main.FindControl<TextBlock>("SummaryScope")!.Text = "Standard public-surface check";
        main.FindControl<TextBlock>("SummaryBody")!.Text = "Checked 2026-12-15 12:00 UTC. 1 need attention, 1 not found, 1 could not complete, 1 present.";
        main.FindControl<Border>("SummaryBox")!.IsVisible = true;
        main.FindControl<Button>("CopyButton")!.IsEnabled = true;
        main.FindControl<Button>("SaveButton")!.IsEnabled = true;
        main.FindControl<TextBlock>("StatusText")!.Text = "Checked 2026-12-15 12:00 UTC.";
        Dispatcher.UIThread.RunJobs();
        foreach (var e in main.GetVisualDescendants().OfType<Expander>()) e.IsExpanded = true;
        Dispatcher.UIThread.RunJobs();
    }

    // ---------------------------------------------------------------- reading the tree

    private sealed record TextElement(Visual Element, Color Brush, double Alpha, double FontSize, FontWeight Weight, bool Enabled);

    private static IEnumerable<TextElement> TextElements(Window window)
    {
        foreach (var v in window.GetVisualDescendants())
        {
            string? text;
            IBrush? brush;
            double size;
            FontWeight weight;
            switch (v)
            {
                case TextBlock tb:
                    (text, brush, size, weight) = (tb.Text, tb.Foreground, tb.FontSize, tb.FontWeight);
                    break;
                case TextPresenter tp:
                    (text, brush, size, weight) = (tp.Text, tp.Foreground, tp.FontSize, tp.FontWeight);
                    break;
                default:
                    continue;
            }
            if (string.IsNullOrWhiteSpace(text) || !v.IsEffectivelyVisible || v.Bounds.Width <= 0 || v.Bounds.Height <= 0) continue;
            if (brush is not ISolidColorBrush solid)
                throw new InvalidOperationException($"{Describe(v)}: foreground is {brush?.GetType().Name ?? "not set"}, which this test cannot measure");
            var alpha = solid.Color.A / 255.0 * solid.Opacity * EffectiveOpacity(v);
            var enabled = v.GetSelfAndVisualAncestors().OfType<InputElement>().All(e => e.IsEffectivelyEnabled);
            yield return new TextElement(v, solid.Color, alpha, size, weight, enabled);
        }
    }

    private static double EffectiveOpacity(Visual v) => v.GetSelfAndVisualAncestors().Aggregate(1.0, (o, x) => o * x.Opacity);

    private static T Part<T>(Control owner, string name) where T : Control =>
        owner.GetVisualDescendants().OfType<T>().FirstOrDefault(c => c.Name == name)
        ?? throw new InvalidOperationException($"{name} not found in the {owner.GetType().Name} template");

    private static Rect Bounds(Visual v, Visual root)
    {
        var m = v.TransformToVisual(root) ?? throw new InvalidOperationException(Describe(v) + " is not in the window");
        return new Rect(v.Bounds.Size).TransformToAABB(m);
    }

    /// <summary>Plain words for a control: what it is, its text, and the named control it belongs to.</summary>
    private static string Describe(Visual v)
    {
        static string Short(string? s) => s is null ? "" : s.Length > 48 ? s[..48] + "..." : s;
        string What(Visual x) => x switch
        {
            CheckBox c => $"tick box \"{Short(c.Content as string)}\"",
            RadioButton r => $"scope choice \"{Short(r.Content as string)}\"",
            Button b => $"button \"{Short(b.Content as string)}\"",
            TextBox t => $"text box \"{Short(AutomationName(t) ?? t.Name)}\"",
            Expander e => $"the \"{Short(e.Header as string)}\" panel",
            TextPresenter tp => $"text \"{Short(tp.Text)}\"",
            TextBlock tb => $"text \"{Short(tb.Text)}\"",
            Control c => $"{c.GetType().Name}{(string.IsNullOrEmpty(c.Name) ? "" : " " + c.Name)}",
            _ => x.GetType().Name,
        };
        var owner = v.GetVisualAncestors().FirstOrDefault(a => a is Button or CheckBox or RadioButton or TextBox or Expander);
        var head = What(v);
        return owner is null || ReferenceEquals(owner, v) ? head : $"{head} in {What(owner)}";
    }

    private static string? AutomationName(Control c) => Avalonia.Automation.AutomationProperties.GetName(c);

    // ---------------------------------------------------------------- colour

    private static Color Blend(Color top, double alpha, Color under) => Color.FromRgb(
        (byte)Math.Round(top.R * alpha + under.R * (1 - alpha)),
        (byte)Math.Round(top.G * alpha + under.G * (1 - alpha)),
        (byte)Math.Round(top.B * alpha + under.B * (1 - alpha)));

    /// <summary>
    /// Lets Fluent's brush and opacity transitions finish. The headless animation clock follows real time but
    /// only moves when the render timer ticks, so tick while the time passes.
    /// </summary>
    private static void Settle(int milliseconds = 300)
    {
        var clock = System.Diagnostics.Stopwatch.StartNew();
        do
        {
            AvaloniaHeadlessPlatform.ForceRenderTimerTick(1);
            Dispatcher.UIThread.RunJobs();
            Thread.Sleep(15);
        }
        while (clock.ElapsedMilliseconds < milliseconds);
    }

    private static string Hex(Color c) => $"#{c.R:X2}{c.G:X2}{c.B:X2}";

    /// <summary>A copy of one rendered frame, read pixel by pixel.</summary>
    private sealed class Frame
    {
        private readonly byte[] _bytes;
        private readonly int _stride;
        private readonly bool _bgra;

        public int Width { get; }
        public int Height { get; }

        private Frame(byte[] bytes, int stride, int width, int height, bool bgra) =>
            (_bytes, _stride, Width, Height, _bgra) = (bytes, stride, width, height, bgra);

        public static Frame Capture(TopLevel top)
        {
            Dispatcher.UIThread.RunJobs();
            AvaloniaHeadlessPlatform.ForceRenderTimerTick(1);
            Dispatcher.UIThread.RunJobs();
            using var bitmap = top.CaptureRenderedFrame() ?? throw new InvalidOperationException("no frame was rendered; the Skia renderer is needed (UseHeadlessDrawing = false)");
            using var fb = bitmap.Lock();
            var format = fb.Format;
            Assert.True(format == PixelFormat.Rgba8888 || format == PixelFormat.Bgra8888, "unexpected pixel format " + format);
            var bytes = new byte[fb.RowBytes * fb.Size.Height];
            Marshal.Copy(fb.Address, bytes, 0, bytes.Length);
            return new Frame(bytes, fb.RowBytes, fb.Size.Width, fb.Size.Height, format == PixelFormat.Bgra8888);
        }

        public Color At(int x, int y)
        {
            Assert.True(x >= 0 && y >= 0 && x < Width && y < Height, $"pixel {x},{y} is outside the {Width}x{Height} frame");
            var i = y * _stride + x * 4;
            return _bgra ? Color.FromRgb(_bytes[i + 2], _bytes[i + 1], _bytes[i]) : Color.FromRgb(_bytes[i], _bytes[i + 1], _bytes[i + 2]);
        }

        public IEnumerable<Color> Pixels(Rect r)
        {
            var x0 = Math.Max(0, (int)Math.Ceiling(r.Left));
            var y0 = Math.Max(0, (int)Math.Ceiling(r.Top));
            var x1 = Math.Min(Width, (int)Math.Floor(r.Right));
            var y1 = Math.Min(Height, (int)Math.Floor(r.Bottom));
            for (var y = y0; y < y1; y++)
                for (var x = x0; x < x1; x++)
                    yield return At(x, y);
        }

        /// <summary>The most common colour in an area: for text, the background it is drawn on.</summary>
        public Color? DominantColour(Rect r)
        {
            var counts = new Dictionary<uint, int>();
            foreach (var c in Pixels(r)) counts[c.ToUInt32()] = counts.GetValueOrDefault(c.ToUInt32()) + 1;
            return counts.Count == 0 ? null : Color.FromUInt32(counts.MaxBy(kv => kv.Value).Key);
        }
    }
}

/// <summary>WCAG 2.2 relative luminance and contrast ratio (sRGB, 0.04045 threshold).</summary>
public static class Wcag
{
    private static double Channel(byte v)
    {
        var c = v / 255.0;
        return c <= 0.04045 ? c / 12.92 : Math.Pow((c + 0.055) / 1.055, 2.4);
    }

    public static double Luminance(Color c) => 0.2126 * Channel(c.R) + 0.7152 * Channel(c.G) + 0.0722 * Channel(c.B);

    public static double Ratio(Color a, Color b)
    {
        double x = Luminance(a), y = Luminance(b);
        return (Math.Max(x, y) + 0.05) / (Math.Min(x, y) + 0.05);
    }
}
