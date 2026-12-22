// CODEMAP FILE: tests/SiteCheck.App.Tests/AccessibleStructureTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
// Role: What UI Automation gets from the Windows app's results and scope choices, read through each element's automation peer as a screen reader sees it (P17): the findings list is hidden until a report arrives and is then a List named Findings; the window, section and card titles are headings; each card's Details, When to do this and How to fix this expanders and their header toggles are named after the card; the Scope choices are one Group named Scope with short choice names and the paragraph as help text, and one Tab stop.
// Called by: dotnet test (Windows only, ci.yml).
// Calls: SiteCheck.App.MainWindow (ShowReport and the real XAML templates), WPF automation peers.
// Invariants: No network. Never shows a window: it is laid out off screen only. The real-app tests (tests/SiteCheck.UiTests) cover what can be seen before a check; a finished report needs the network, so its structure is checked here.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using SiteCheck.App;
using SiteCheck.Core;

namespace SiteCheck.App.Tests;

[Collection("wpf")]
public class AccessibleStructureTests
{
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

    private static void Layout(MainWindow w)
    {
        var content = (FrameworkElement)w.Content;
        for (var pass = 0; pass < 3; pass++)
        {
            content.Measure(new Size(1280, 12000));
            content.Arrange(new Rect(0, 0, 1280, 12000));
            content.UpdateLayout();
            Dispatcher.CurrentDispatcher.Invoke(() => { }, DispatcherPriority.Background);
        }
    }

    private static AutomationPeer Peer(UIElement e) => UIElementAutomationPeer.CreatePeerForElement(e);

    internal static CheckReport Report(params Finding[] findings) => new(
        "example.com",
        DateTimeOffset.UtcNow,
        new[] { "93.184.215.14" },
        findings,
        new[] { new NextStep("Turn on HSTS", "Body.", "HTTPS", Lines: new[] { new FixLine("Add the header.", "Strict-Transport-Security: max-age=31536000") }) },
        Array.Empty<StackHint>(),
        new[] { "A limit." },
        LawfulUse.Record(CheckScope.Standard, DateTimeOffset.UtcNow));

    private static readonly Finding[] Findings =
    {
        new("HTTPS", FindingState.Attention, "Seen.", "How.", "Limits."),
        new("Sign-in redirect", FindingState.Attention, "/login sent Location to http://.", "How.", "Limits."),
        new("Sign-in redirect", FindingState.Attention, "/signin sent Location to http://.", "How.", "Limits."),
        new("Cookie flags", FindingState.Present, "Seen.", "How.", "Limits."),
    };

    [Fact]
    public void The_findings_list_is_hidden_until_a_report_arrives_then_is_a_list_named_Findings()
    {
        Ui.Run(() =>
        {
            var w = new MainWindow();
            Layout(w);
            Assert.True(w.SectionList.Visibility == Visibility.Collapsed,
                $"Before any check the findings list is {w.SectionList.Visibility}. An empty list on screen tells a screen reader it is there with no position (Axe.Windows BoundingRectangleNotNull).");
            w.ShowReport(Report(Findings));
            Layout(w);
            Assert.Equal(Visibility.Visible, w.SectionList.Visibility);
            var peer = Peer(w.SectionList);
            Assert.Equal(AutomationControlType.List, peer.GetAutomationControlType());
            Assert.Equal("Findings", peer.GetName());
            w.Close();
        });
    }

    [Fact]
    public void The_window_section_and_card_titles_are_headings()
    {
        Ui.Run(() =>
        {
            var w = new MainWindow();
            w.ShowReport(Report(Findings));
            Layout(w);
            var texts = All<TextBlock>(w).ToList();
            AutomationHeadingLevel LevelOf(string text, Func<TextBlock, bool>? where = null)
            {
                var t = texts.Where(x => x.Text == text && (where?.Invoke(x) ?? true)).ToList();
                Assert.True(t.Count > 0, $"No text \"{text}\" was found in the window.");
                var levels = t.Select(x => Peer(x).GetHeadingLevel()).Distinct().ToList();
                Assert.True(levels.Count == 1, $"\"{text}\" appears with different heading levels: {string.Join(", ", levels)}");
                return levels[0];
            }
            Assert.Equal(AutomationHeadingLevel.Level1, LevelOf("Rampart"));
            Assert.Equal(AutomationHeadingLevel.Level2, LevelOf("THIS RUN"));
            Assert.Equal(AutomationHeadingLevel.Level2, LevelOf("WHAT TO DO NEXT"));
            Assert.Equal(AutomationHeadingLevel.Level2, LevelOf("Limits of this check"));
            // The section title (22 px) is a heading; the same words on each card's state label are not.
            Assert.Equal(AutomationHeadingLevel.Level2, LevelOf(ReportText.SectionName(FindingState.Attention), x => x.FontSize == 22));
            Assert.Equal(AutomationHeadingLevel.Level2, LevelOf(ReportText.SectionName(FindingState.Present), x => x.FontSize == 22));
            Assert.Equal(AutomationHeadingLevel.Level3, LevelOf("HTTPS", x => x.FontSize == 18));
            Assert.Equal(AutomationHeadingLevel.Level3, LevelOf("Cookie flags", x => x.FontSize == 18));
            // Body text is not a heading.
            Assert.Equal(AutomationHeadingLevel.None, LevelOf("Seen."));
            w.Close();
        });
    }

    [Fact]
    public void Each_card_expander_and_its_header_toggle_are_named_after_the_card()
    {
        Ui.Run(() =>
        {
            var w = new MainWindow();
            w.ShowReport(Report(Findings));
            Layout(w);
            var expanders = All<Expander>(w).Where(e => e.Visibility == Visibility.Visible).ToList();
            var names = expanders.Select(e => Peer(e).GetName()).ToList();
            var toggles = expanders.Select(e => (ToggleButton)e.Template.FindName("HeaderSite", e)).Select(t => Peer(t).GetName()).ToList();
            Assert.Equal(names, toggles);
            Assert.Contains("Details for HTTPS", names);
            Assert.Contains("Details for Sign-in redirect, card 1", names);
            Assert.Contains("Details for Sign-in redirect, card 2", names);
            Assert.Contains("Details for Cookie flags", names);
            Assert.Contains("How to fix this for HTTPS", names);
            Assert.DoesNotContain("Details", names);
            Assert.Equal(names.Count, names.Distinct().Count());
            // The visible header still says just "Details" or "How to fix this", and the name starts with it (WCAG 2.5.3).
            foreach (var e in expanders)
            {
                var header = ((TextBlock)e.Header).Text;
                Assert.StartsWith(header + " for ", Peer(e).GetName(), StringComparison.Ordinal);
            }
            w.Close();
        });
    }

    [Fact]
    public void The_scope_choices_are_one_group_named_Scope_with_short_names_and_one_Tab_stop()
    {
        Ui.Run(() =>
        {
            var w = new MainWindow();
            Layout(w);
            var group = w.FindName("ScopeGroup") as GroupBox;
            Assert.True(group is not null,
                "There is no GroupBox named ScopeGroup around the scope choices, so nothing ties the Scope label to them. Add it in src/SiteCheck.App/MainWindow.xaml.");
            var gp = Peer(group);
            Assert.Equal(AutomationControlType.Group, gp.GetAutomationControlType());
            Assert.Equal("Scope", gp.GetName());
            var radios = All<RadioButton>(group).ToList();
            Assert.Equal(new[] { "StandardScope", "AssessmentScope" }, radios.Select(r => r.Name));
            Assert.Equal(new[] { "Standard public-surface check", "Authorized public-surface assessment" }, radios.Select(r => Peer(r).GetName()));
            foreach (var r in radios)
            {
                var help = Peer(r).GetHelpText();
                var shown = ((TextBlock)r.Content).Text;
                Assert.True(help.Length > 40 && shown.EndsWith(help, StringComparison.Ordinal),
                    $"{r.Name}: the help text should be the paragraph after the short name. Help: \"{help}\". Shown: \"{shown}\".");
                Assert.StartsWith(Peer(r).GetName() + ". ", shown, StringComparison.Ordinal);
            }
            Assert.Equal(KeyboardNavigationMode.Once, KeyboardNavigation.GetTabNavigation(group));
            Assert.Equal(KeyboardNavigationMode.Contained, KeyboardNavigation.GetDirectionalNavigation(group));
            w.Close();
        });
    }

    [Fact]
    public void Entering_the_scope_group_from_the_keyboard_goes_to_the_chosen_choice_and_a_click_is_left_alone()
    {
        Ui.Run(() =>
        {
            var w = new MainWindow();
            try
            {
                Layout(w);
                w.AssessmentScope.IsChecked = true;
                Assert.True(w.StandardScope.IsChecked == false);
                // Tab or Shift+Tab from the permission box onto the unchosen standard scope: go to the chosen one.
                Assert.Same(w.AssessmentScope, MainWindow.KeyboardEntryTarget(w.StandardScope, w.AssessmentScope, w.StandardScope, w.PermissionBox, w.ScopeGroup, fromTab: true));
                // Already on the chosen one, an arrow key inside the group, or a focus move that is not a Tab press
                // (a click or a screen reader): nothing changes.
                Assert.Null(MainWindow.KeyboardEntryTarget(w.StandardScope, w.AssessmentScope, w.AssessmentScope, w.PermissionBox, w.ScopeGroup, fromTab: true));
                Assert.Null(MainWindow.KeyboardEntryTarget(w.StandardScope, w.AssessmentScope, w.StandardScope, w.AssessmentScope, w.ScopeGroup, fromTab: true));
                Assert.Null(MainWindow.KeyboardEntryTarget(w.StandardScope, w.AssessmentScope, w.StandardScope, w.PermissionBox, w.ScopeGroup, fromTab: false));
                // While a check runs the choices are disabled; focus is not sent to a disabled one.
                w.AssessmentScope.IsEnabled = false;
                Assert.Null(MainWindow.KeyboardEntryTarget(w.StandardScope, w.AssessmentScope, w.StandardScope, w.PermissionBox, w.ScopeGroup, fromTab: true));
            }
            finally
            {
                w.Close();
            }
        });
    }

    [Fact]
    public void Every_arrow_and_page_button_in_the_window_scroll_bar_has_a_name()
    {
        Ui.Run(() =>
        {
            var w = new MainWindow();
            try
            {
                Layout(w);
                var content = (DependencyObject)w.Content;
                var bars = Below<System.Windows.Controls.Primitives.ScrollBar>(content).ToList();
                Assert.True(bars.Count > 0, "The window built no scroll bar, so this test proves nothing.");
                var vertical = bars.First(b => b.Orientation == System.Windows.Controls.Orientation.Vertical);
                // With nothing to scroll the bar is collapsed and its parts are not built; build them as when it shows.
                vertical.Visibility = Visibility.Visible;
                vertical.ApplyTemplate();
                vertical.Measure(new Size(10, 600));
                vertical.Arrange(new Rect(0, 0, 10, 600));
                vertical.UpdateLayout();
                Assert.True(ScrollBarNames.RepeatButtons(vertical).Count() == 4, "The scroll bar parts were not built: " + ScrollBarNames.Describe(vertical));
                ScrollBarNames.NameAll(content);
                var names = ScrollBarNames.RepeatButtons(vertical).Select(b => System.Windows.Automation.AutomationProperties.GetName(b)).OrderBy(x => x).ToList();
                Assert.True(names.SequenceEqual(new[] { "Line down", "Line up", "Page down", "Page up" }),
                    "The window's vertical scroll bar buttons are not all named: " + ScrollBarNames.Describe(vertical));
            }
            finally
            {
                w.Close();
            }
        });
    }

    private static IEnumerable<T> Below<T>(DependencyObject root) where T : DependencyObject
    {
        for (var i = 0; i < System.Windows.Media.VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = System.Windows.Media.VisualTreeHelper.GetChild(root, i);
            if (child is T t) yield return t;
            foreach (var d in Below<T>(child)) yield return d;
        }
    }
}
