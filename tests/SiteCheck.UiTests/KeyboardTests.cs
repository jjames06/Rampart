// CODEMAP FILE: tests/SiteCheck.UiTests/KeyboardTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.5
// Role: Keyboard-only use of the real Rampart.exe: the window's accessible name, Tab and Shift+Tab order over every control, a visible focus ring on each stop, and Enter and Space on boxes, buttons and the footer links.
// Called by: dotnet test (ui-tests.yml).
// Calls: RampartApp (real exe, real key presses), Pixels (focus ring on screen).
// Invariants: Never presses the email link (it would open a mail program) or Open report (a file dialog). Types only refused hostnames.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using FlaUI.Core.AutomationElements;
using FlaUI.Core.Definitions;
using FlaUI.Core.WindowsAPI;
using SiteCheck.Core;

namespace SiteCheck.UiTests;

[Collection("real app")]
public class KeyboardTests
{
    /// <summary>
    /// The Tab stops at start, from the hostname box, in the order a person reads the window: the form top to
    /// bottom, then the footer links, then back to the hostname box. Copy report and Save report are off until a
    /// check finishes and Stop this check is hidden, so they are not stops yet. The two scope choices are one Tab
    /// stop, as in a Windows dialog: Tab lands on the chosen one, and the arrow keys move between them (since 1.9.5;
    /// before, each choice was its own Tab stop).
    /// </summary>
    internal static readonly string[] TabOrder =
    {
        "HostBox",
        "StandardScope",
        "PermissionBox",
        "LawBox",
        "RunButton",
        "OpenButton",
        "ProtectFileBox",
        "Button:About Rampart",
        "Button:Lawful use",
        "Button:Licence and warranty",
        "Button:Info@operationlockedin.com",
    };

    private static List<string> Walk(RampartApp app, bool backwards)
    {
        var seen = new List<string>();
        for (var i = 0; i < 40; i++)
        {
            var here = app.FocusedId();
            seen.Add(here);
            if (backwards) app.ShiftTab(); else app.Press(VirtualKeyShort.TAB);
            // On a slow machine focus can move a little after the key press; wait for it rather than read a stale value.
            try { RampartApp.WaitUntil(() => app.FocusedId() != here, "focus to move", 2000); } catch (TimeoutException) { }
            if (app.FocusedId() == "HostBox") return seen;
        }
        seen.Add("(Tab never came back to the hostname box)");
        return seen;
    }

    [Fact]
    public void The_app_starts_and_its_main_window_has_an_accessible_name() => RampartApp.Run(app =>
    {
        var name = app.Window.Properties.Name.ValueOrDefault ?? "";
        Assert.True(name.StartsWith("Rampart", StringComparison.Ordinal),
            $"The main window's accessible name is \"{name}\". A screen reader says this name when the window opens, " +
            "so it must start with Rampart. Check Title in src/SiteCheck.App/MainWindow.xaml.");
        Assert.Equal(ControlType.Window, app.Window.Properties.ControlType.ValueOrDefault);
        Assert.Equal("HostBox", app.FocusedId());
    });

    [Fact]
    public void Tab_reaches_every_control_in_reading_order_and_comes_back_around() => RampartApp.Run(app =>
    {
        var order = Walk(app, backwards: false);
        Assert.True(order.SequenceEqual(TabOrder),
            "Tab order changed.\nExpected: " + string.Join(" > ", TabOrder) + "\nActual:   " + string.Join(" > ", order) +
            "\nIf a control was added or moved on purpose, update KeyboardTests.TabOrder. If not, check KeyboardNavigation, " +
            "IsTabStop, Focusable and IsEnabled in src/SiteCheck.App/MainWindow.xaml.");
    });

    [Fact]
    public void Shift_Tab_visits_the_same_stops_in_reverse() => RampartApp.Run(app =>
    {
        var back = Walk(app, backwards: true);
        var expected = new[] { TabOrder[0] }.Concat(TabOrder.Skip(1).Reverse()).ToArray();
        Assert.True(back.SequenceEqual(expected),
            "Shift+Tab order is not the Tab order reversed.\nExpected: " + string.Join(" < ", expected) +
            "\nActual:   " + string.Join(" < ", back) + "\nCheck KeyboardNavigation settings in src/SiteCheck.App/MainWindow.xaml.");
    });

    /// <summary>Controls a keyboard reaches with the arrow keys from a Tab stop, not with Tab: the second scope choice.</summary>
    internal static readonly IReadOnlyDictionary<string, string> ArrowStops = new Dictionary<string, string>
    {
        ["AssessmentScope"] = "StandardScope",
    };

    [Fact]
    public void Every_enabled_control_a_keyboard_can_use_is_a_Tab_stop() => RampartApp.Run(app =>
    {
        var stops = Walk(app, backwards: false).ToHashSet();
        foreach (var (arrow, from) in ArrowStops)
            if (stops.Contains(from)) stops.Add(arrow);
        // Minimize, Maximize and Close belong to the window frame. Windows reaches them with Alt+Space, not Tab.
        var titleBar = app.Window.FindFirstChild(cf => cf.ByControlType(ControlType.TitleBar));
        var frame = titleBar is null ? new HashSet<string>() : titleBar.FindAllDescendants().Select(RampartApp.Describe).ToHashSet();
        var usable = new[] { ControlType.Edit, ControlType.Button, ControlType.CheckBox, ControlType.RadioButton, ControlType.Hyperlink, ControlType.ComboBox };
        var missing = app.Window.FindAllDescendants()
            .Where(e => usable.Contains(e.Properties.ControlType.ValueOrDefault)
                        && e.Properties.IsEnabled.ValueOrDefault)
            .Select(RampartApp.Describe)
            .Where(d => !stops.Contains(d) && !frame.Contains(d))
            .ToList();
        Assert.True(missing.Count == 0,
            "These controls are on and can be used, but Tab never reaches them, so a keyboard user cannot: " +
            string.Join(", ", missing) + ". Check IsTabStop and Focusable on them in src/SiteCheck.App/MainWindow.xaml.");
    });

    [Fact]
    public void Each_Tab_stop_shows_a_focus_ring_that_goes_away_when_focus_moves_on() => RampartApp.Run(app =>
    {
        var scale = Pixels.Scale(app.Window);
        var problems = new List<string>();
        // At start the app gives the hostname box focus from code, and WPF draws focus rings only after keyboard
        // input (the box still shows its own focus border). Press Tab first, so every stop, the hostname box
        // last, is reached by keyboard the way a person would reach it.
        app.Press(VirtualKeyShort.TAB);
        for (var i = 0; i < TabOrder.Length; i++)
        {
            var element = app.Focused()!;
            var id = RampartApp.Describe(element);
            var focused = Pixels.RingCoverage(element, scale);
            app.Press(VirtualKeyShort.TAB);
            var after = element.Properties.IsOffscreen.ValueOrDefault ? double.NaN : Pixels.RingCoverage(element, scale);
            if (focused < 0.8) problems.Add($"{id}: ring drawn on {focused:P0} of its edges while focused (needs 80 percent)");
            if (!double.IsNaN(after) && focused - after < 0.5)
                problems.Add($"{id}: the edges look the same with and without focus ({focused:P0} then {after:P0}), so focus is not visible");
        }
        Assert.True(problems.Count == 0,
            "Keyboard focus is not clearly visible (WCAG 2.4.7):\n" + string.Join("\n", problems) +
            "\nCheck FocusVisualStyle and FocusRingBrush in src/SiteCheck.App/App.xaml. A failure screenshot is in the ui-artifacts folder.");
    });

    [Fact]
    public void The_scope_choices_are_one_Tab_stop_and_the_arrow_keys_move_between_them() => RampartApp.Run(app =>
    {
        var standard = ById(app, "StandardScope");
        var assessment = ById(app, "AssessmentScope");
        Assert.True(standard.IsChecked == true, "Standard public-surface check should be chosen at start.");
        app.TabTo("StandardScope");
        app.Press(VirtualKeyShort.DOWN);
        RampartApp.WaitUntil(() => app.FocusedId() == "AssessmentScope",
            () => $"Down arrow should move focus from the standard scope to the authorized assessment, but focus is on {app.FocusedId()}. Check KeyboardNavigation.DirectionalNavigation on ScopeGroup in src/SiteCheck.App/MainWindow.xaml.");
        // Contained, not Cycle: Down on the last choice stays there.
        app.Press(VirtualKeyShort.DOWN);
        Assert.Equal("AssessmentScope", app.SettledFocus());
        // WPF moves focus with the arrows and does not change the choice; Space chooses (a scope choice is safe to press).
        Assert.True(standard.IsChecked == true, "The arrow keys changed the scope choice. In WPF they only move focus; Space chooses.");
        app.Press(VirtualKeyShort.SPACE);
        RampartApp.WaitUntil(() => assessment.IsChecked == true, "Space to choose the authorized assessment");
        app.Press(VirtualKeyShort.UP);
        RampartApp.WaitUntil(() => app.FocusedId() == "StandardScope", "Up arrow to move focus back to the standard scope");
        // One Tab from the group goes to the first permission box, not to the other choice.
        app.Press(VirtualKeyShort.TAB);
        RampartApp.WaitUntil(() => app.FocusedId() == "PermissionBox",
            () => $"Tab from the scope choices should go to the first permission box, but focus is on {app.FocusedId()}. Check KeyboardNavigation.TabNavigation=\"Once\" on ScopeGroup.");
        // Coming back with Shift+Tab lands on the chosen scope (the authorized assessment), as in a radio group,
        // not on the standard scope the Up arrow last visited.
        app.ShiftTab();
        RampartApp.WaitUntil(() => app.FocusedId() == "AssessmentScope",
            () => $"Shift+Tab from the first permission box should land on the chosen scope choice (the authorized assessment), but focus is on {app.FocusedId()}. Check ScopeGroup_PreviewGotKeyboardFocus in src/SiteCheck.App/MainWindow.xaml.cs.");
        Assert.Equal("AssessmentScope", app.SettledFocus());
        Assert.True(assessment.IsChecked == true, "Entering the group with Shift+Tab changed the scope choice.");
    });

    [Fact]
    public void A_focus_move_that_is_not_a_Tab_press_goes_where_it_was_sent() => RampartApp.Run(app =>
    {
        // A screen reader moves focus through UI Automation, not with Tab. Rampart must not redirect that move to
        // the chosen scope: the reader asked for the standard scope, so focus stays there.
        var standard = ById(app, "StandardScope");
        var assessment = ById(app, "AssessmentScope");
        app.TabTo("StandardScope");
        app.Press(VirtualKeyShort.DOWN);
        RampartApp.WaitUntil(() => app.FocusedId() == "AssessmentScope", "Down arrow to the authorized assessment");
        app.Press(VirtualKeyShort.SPACE);
        RampartApp.WaitUntil(() => assessment.IsChecked == true, "Space to choose the authorized assessment");
        app.Press(VirtualKeyShort.TAB);
        RampartApp.WaitUntil(() => app.FocusedId() == "PermissionBox", "Tab to the first permission box");
        standard.Focus();
        RampartApp.WaitUntil(() => app.FocusedId() == "StandardScope",
            () => $"A UI Automation focus move to the standard scope should stay there, but focus is on {app.FocusedId()}. Check that ScopeGroup_PreviewGotKeyboardFocus only redirects a Tab press.");
        Assert.Equal("StandardScope", app.SettledFocus());
        Assert.True(assessment.IsChecked == true, "Moving focus changed the scope choice.");
    });

    private static FlaUI.Core.AutomationElements.RadioButton ById(RampartApp app, string id) => app.ById(id).AsRadioButton();

    [Fact]
    public void Space_ticks_and_unticks_a_permission_box() => RampartApp.Run(app =>
    {
        app.TabTo("PermissionBox");
        var box = app.Box("PermissionBox");
        Assert.Equal(ToggleState.Off, box.ToggleState);
        app.Press(VirtualKeyShort.SPACE);
        RampartApp.WaitUntil(() => box.ToggleState == ToggleState.On, "Space to tick the first permission box");
        app.Press(VirtualKeyShort.SPACE);
        RampartApp.WaitUntil(() => box.ToggleState == ToggleState.Off, "a second Space to untick the first permission box");
    });

    [Fact]
    public void The_tests_refuse_to_press_Enter_or_Space_on_the_email_link() => RampartApp.Run(app =>
    {
        // Proves the safety stop matches the real control. No key is ever sent to the email link.
        app.TabTo("Button:Info@operationlockedin.com");
        var here = app.SettledFocus();
        Assert.True(RampartApp.NeverActivate.ContainsKey(here),
            $"Focus is on the email link, which reads '{here}', but that is not in RampartApp.NeverActivate, so the safety stop " +
            "would not recognise it. Update NeverActivate to match.");
        foreach (var key in new[] { VirtualKeyShort.RETURN, VirtualKeyShort.SPACE })
            Assert.Throws<InvalidOperationException>(() => RampartApp.RequireSafeToActivate(here, key));
        RampartApp.RequireSafeToActivate(here, VirtualKeyShort.TAB);
    });

    [Theory]
    [InlineData(VirtualKeyShort.RETURN)]
    [InlineData(VirtualKeyShort.SPACE)]
    public void Enter_and_Space_on_Check_this_hostname_press_it(VirtualKeyShort key) => RampartApp.Run(app =>
    {
        app.TypeRefusedHostname(SafeHostname.Refused);
        app.TabTo("RunButton");
        app.Press(key);
        // With no box ticked, a press names both boxes and moves focus to the first one (ConsentFlow).
        app.WaitForText("ConsentNote", ConsentFlow.MissingConsentMessage(false, false), $"{key} on Check this hostname");
        app.WaitForFocus("PermissionBox", "a press with no box ticked moves to the first box");
    }, $"Enter_and_Space_on_Check_this_hostname_press_it_{key}");

    [Theory]
    [InlineData("About Rampart", "About Rampart", VirtualKeyShort.RETURN)]
    [InlineData("Lawful use", "Lawful use  ·  Rampart", VirtualKeyShort.SPACE)]
    [InlineData("Licence and warranty", "Licence and warranty  ·  Rampart", VirtualKeyShort.RETURN)]
    public void A_footer_link_opens_its_window_by_keyboard_and_Escape_returns_focus_to_it(string link, string title, VirtualKeyShort key) => RampartApp.Run(app =>
    {
        app.TabTo("Button:" + link);
        app.Press(key);
        Window? dialog = null;
        RampartApp.WaitUntil(() => (dialog = app.Window.ModalWindows.FirstOrDefault()) is not null, $"{key} on {link} to open its window");
        Assert.True(dialog!.Name == title,
            $"The window that {link} opens is named \"{dialog.Name}\" for screen readers, expected \"{title}\". Check ShowTextWindow in MainWindow.xaml.cs.");
        app.Press(VirtualKeyShort.ESCAPE);
        RampartApp.WaitUntil(() => app.Window.ModalWindows.Length == 0, $"Escape to close the {link} window");
        app.WaitForFocus("Button:" + link, "focus goes back to the link that opened the window (WCAG 2.4.3)");
    }, $"A_footer_link_opens_its_window_{link.Replace(' ', '_')}");
}
