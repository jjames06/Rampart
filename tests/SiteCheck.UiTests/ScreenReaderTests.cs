// CODEMAP FILE: tests/SiteCheck.UiTests/ScreenReaderTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.5
// Role: What a screen reader gets from the real Rampart.exe: names on the hostname box and the status line, the live-region settings on the status line and the permission note, and the UI Automation LiveRegionChanged events the app raises when a press ends.
// Called by: dotnet test (ui-tests.yml).
// Calls: RampartApp, FlaUI UIA3 events.
// Invariants: Offline only (refused hostname text). Proves the events are raised; it does not prove what Narrator or NVDA speaks.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using System.Collections.Concurrent;
using FlaUI.Core.Definitions;
using FlaUI.Core.WindowsAPI;
using SiteCheck.Core;

namespace SiteCheck.UiTests;

[Collection("real app")]
public class ScreenReaderTests
{
    [Fact]
    public void The_hostname_box_is_named_after_its_label() => RampartApp.Run(app =>
    {
        var name = app.ById("HostBox").Properties.Name.ValueOrDefault;
        Assert.True(name == "Hostname",
            $"The hostname box is named \"{name}\" for screen readers, expected \"Hostname\" (its visible label). " +
            "Check AutomationProperties.Name on HostBox in src/SiteCheck.App/MainWindow.xaml.");
    });

    [Fact]
    public void The_scope_choices_are_a_group_named_Scope_with_short_names_and_help_text() => RampartApp.Run(app =>
    {
        var standard = app.ById("StandardScope");
        var group = standard.Parent;
        while (group is not null && group.Properties.ControlType.ValueOrDefault != ControlType.Group) group = group.Parent;
        Assert.True(group is not null && group.Properties.Name.ValueOrDefault == "Scope",
            $"The scope choices should sit in a UI Automation group named \"Scope\", so a screen reader says the label when it enters them. Found: {(group is null ? "no group" : "a group named \"" + group.Properties.Name.ValueOrDefault + "\"")}. Check ScopeGroup in src/SiteCheck.App/MainWindow.xaml.");
        Assert.Equal("ScopeGroup", group!.Properties.AutomationId.ValueOrDefault);
        var expected = new Dictionary<string, string>
        {
            ["StandardScope"] = "Standard public-surface check",
            ["AssessmentScope"] = "Authorized public-surface assessment",
        };
        foreach (var (id, name) in expected)
        {
            var choice = app.ById(id);
            Assert.Equal(name, choice.Properties.Name.ValueOrDefault);
            var help = choice.Properties.HelpText.ValueOrDefault ?? "";
            Assert.True(help.Length > 40, $"{id} has help text \"{help}\"; the paragraph under the short name should be its help text.");
        }
    });

    [Fact]
    public void The_empty_findings_list_is_not_offered_before_a_report_arrives() => RampartApp.Run(app =>
    {
        // Positive control: the same search finds the status line just above the list, so a broken search cannot pass.
        Assert.NotNull(app.Window.FindFirstDescendant(cf => cf.ByAutomationId("StatusText")));
        var list = app.Window.FindFirstDescendant(cf => cf.ByAutomationId("SectionList"));
        Assert.True(list is null,
            "Before any check, UI Automation still offers the findings list (SectionList), which is empty and has no screen position. " +
            "It should be collapsed until a report arrives (ShowReport in src/SiteCheck.App/MainWindow.xaml.cs).");
    });

    [Fact]
    public void Every_button_a_screen_reader_can_reach_has_a_name() => RampartApp.Run(app =>
    {
        // NVDA's object navigation past the status line met three objects it read as just "button, unavailable"
        // (NVDA run 49695316370). This lists every button UI Automation offers, with what it is, so the cause is named.
        var buttons = app.Window.FindAllDescendants(cf => cf.ByControlType(ControlType.Button));
        Assert.Contains(buttons, b => b.Properties.AutomationId.ValueOrDefault == "RunButton");
        var unnamed = buttons.Where(b => string.IsNullOrWhiteSpace(b.Properties.Name.ValueOrDefault)).Select(b =>
        {
            var chain = new List<string>();
            for (var p = b.Parent; p is not null && chain.Count < 4; p = p.Parent)
                chain.Add($"{p.Properties.ClassName.ValueOrDefault}#{p.Properties.AutomationId.ValueOrDefault}({p.Properties.ControlType.ValueOrDefault})");
            return $"class {b.Properties.ClassName.ValueOrDefault}, id \"{b.Properties.AutomationId.ValueOrDefault}\", enabled {b.Properties.IsEnabled.ValueOrDefault}, " +
                $"offscreen {b.Properties.IsOffscreen.ValueOrDefault}, bounds {b.Properties.BoundingRectangle.ValueOrDefault}, inside {string.Join(" < ", chain)}";
        }).ToList();
        Assert.True(unnamed.Count == 0, $"{unnamed.Count} button(s) have no name for screen readers:\n" + string.Join("\n", unnamed));
    });

    [Fact]
    public void The_status_line_is_a_polite_live_region_named_with_its_text() => RampartApp.Run(app =>
    {
        var status = app.ById("StatusText");
        var name = status.Properties.Name.ValueOrDefault ?? "";
        Assert.True(name.StartsWith("No check has been run yet.", StringComparison.Ordinal),
            $"The status line under the buttons is where results are summed up, and its screen-reader name is \"{name}\".");
        Assert.True(status.Properties.LiveSetting.ValueOrDefault == LiveSetting.Polite,
            $"The status line's live setting is {status.Properties.LiveSetting.ValueOrDefault}, expected Polite, so a screen reader " +
            "reads each new status without cutting off what it is saying. Check AutomationProperties.LiveSetting on StatusText.");
        var note = app.ById("ConsentNote");
        Assert.True(note.Properties.LiveSetting.ValueOrDefault != LiveSetting.Off,
            "The note beside the permission boxes is not a live region, so a screen reader would not hear which box is missing.");
    });

    [Fact]
    public void A_finished_press_announces_the_status_line_and_the_note() => RampartApp.Run(app =>
    {
        var raised = new ConcurrentBag<string>();
        var liveRegionChanged = app.Automation.EventLibrary.Element.LiveRegionChangedEvent;
        using var handler = app.Window.RegisterAutomationEvent(liveRegionChanged, TreeScope.Subtree,
            (sender, _) => raised.Add(RampartApp.Describe(sender)));

        app.TypeRefusedHostname(SafeHostname.Refused);
        app.TabTo("PermissionBox");
        app.Press(VirtualKeyShort.SPACE);
        app.TabTo("LawBox");
        app.Press(VirtualKeyShort.SPACE);
        app.TabTo("RunButton");
        app.Press(VirtualKeyShort.SPACE);
        app.WaitForText("StatusText", ConsentTests.RefusedHostnameMessage, "the refused hostname answer");

        RampartApp.WaitUntil(() => raised.Contains("StatusText") && raised.Contains("ConsentNote"),
            () => "LiveRegionChanged from both the status line and the permission note (Run_Click announces both when a press ends). " +
                  $"Raised so far: {string.Join(", ", raised.Distinct())}. Without them a screen reader says nothing when the check ends", 5000);

        // After a finished press the note is polite, so it does not cut off the name of the field that took focus.
        var after = app.ById("ConsentNote").Properties.LiveSetting.ValueOrDefault;
        Assert.True(after == LiveSetting.Polite,
            $"After a finished press the permission note's live setting is {after}, expected Polite (Announce(ConsentNote, Polite) at the end of Run_Click). " +
            "Assertive here would interrupt the screen reader reading the field that just took focus.");

        // Then a press with a box missing switches it to assertive, because it answers the press just made.
        app.TabTo("LawBox");
        app.Press(VirtualKeyShort.SPACE);
        RampartApp.WaitUntil(() => app.Box("LawBox").ToggleState == ToggleState.Off, "Space to untick the second permission box");
        app.TabTo("RunButton");
        app.Press(VirtualKeyShort.SPACE);
        app.WaitForText("ConsentNote", ConsentFlow.MissingConsentMessage(true, false), "a press with the second box unticked");
        var missing = app.ById("ConsentNote").Properties.LiveSetting.ValueOrDefault;
        Assert.True(missing == LiveSetting.Assertive,
            $"After a press with a box missing the permission note's live setting is {missing}, expected Assertive, so the missing box is heard at once. " +
            "Check the NeedConsent case in Run_Click.");
    });

    [Fact]
    public void A_press_with_a_box_missing_is_announced_at_once() => RampartApp.Run(app =>
    {
        var raised = new ConcurrentBag<string>();
        using var handler = app.Window.RegisterAutomationEvent(app.Automation.EventLibrary.Element.LiveRegionChangedEvent, TreeScope.Subtree,
            (sender, _) => raised.Add(RampartApp.Describe(sender)));
        app.TabTo("RunButton");
        app.Press(VirtualKeyShort.SPACE);
        app.WaitForText("ConsentNote", ConsentFlow.MissingConsentMessage(false, false), "the missing-box answer");
        RampartApp.WaitUntil(() => raised.Contains("ConsentNote"),
            () => $"LiveRegionChanged from the permission note after a press with no box ticked. Raised so far: {string.Join(", ", raised.Distinct())}", 5000);
        Assert.True(app.ById("ConsentNote").Properties.LiveSetting.ValueOrDefault == LiveSetting.Assertive,
            "The answer to a press with a box missing must be assertive, so it is heard before the long name of the box that takes focus.");
    });
}
