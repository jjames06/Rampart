// CODEMAP FILE: tests/SiteCheck.App.Tests/CopyButtonNameTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
// Role: Reads the UI Automation name and help text that WPF gives each fix-line Copy button (through its automation peer, as a screen reader sees it) and checks every one is unique and says which line it copies, while the visible label stays "Copy" (WCAG 2.2 SC 2.4.6, 2.5.3, 4.1.2).
// Called by: dotnet test (Windows only).
// Calls: SiteCheck.App.MainWindow.ToSections, the real ItemTemplate in MainWindow.xaml, FindingGuide.CopyName and CopyHelp.
// Invariants: No network. Never shows a window: the window is laid out off screen only.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using SiteCheck.App;
using SiteCheck.Core;

namespace SiteCheck.App.Tests;

[Collection("wpf")]
public class CopyButtonNameTests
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

    internal static readonly Finding[] Findings =
    {
        new("Admin pages", FindingState.Attention, "Seen.", "How.", "Limits."),
        new("Private files", FindingState.Attention, "Seen.", "How.", "Limits.")
    };

    internal static readonly NextStep[] Steps =
    {
        new("Put a login wall in front of the admin URL", "Body.", "Admin pages", Lines: new[]
        {
            new FixLine("Confirm /wp-admin/ in a private browser window while signed out.", "https://example.com/wp-admin/"),
            new FixLine("Confirm /admin the same way.", "https://example.com/admin"),
            new FixLine("This line has nothing to copy."),
            new FixLine("Copyable Next.js guard:", "if (path === \"/admin\") {\n  return new NextResponse(null, { status: 404 });\n}")
        }),
        new("Remove the file", "Body.", "Private files", Lines: new[]
        {
            new FixLine("Confirm /.env in a private window.", "https://example.com/.env")
        })
    };

    [Fact]
    public void Each_fix_line_copy_button_has_a_unique_name_that_says_what_it_copies()
    {
        Ui.Run(() =>
        {
            var w = new MainWindow();
            w.SectionList.ItemsSource = MainWindow.ToSections(Findings, Steps);
            w.SectionList.Visibility = Visibility.Visible; // hidden until a report arrives since 1.9.5
            var content = (FrameworkElement)w.Content;
            for (var pass = 0; pass < 3; pass++)
            {
                content.Measure(new Size(1280, 8000));
                content.Arrange(new Rect(0, 0, 1280, 8000));
                content.UpdateLayout();
                Dispatcher.CurrentDispatcher.Invoke(() => { }, DispatcherPriority.Background);
            }

            var copies = All<Button>(w)
                .Where(b => b.Content as string == "Copy" && b.Visibility == Visibility.Visible)
                .ToArray();
            Assert.Equal(4, copies.Length);

            var seen = copies.Select(b =>
            {
                var peer = UIElementAutomationPeer.CreatePeerForElement(b);
                return (Name: peer.GetName(), Help: peer.GetHelpText(), Label: b.Content as string);
            }).ToArray();

            Assert.All(seen, s => Assert.Equal("Copy", s.Label));
            Assert.All(seen, s => Assert.StartsWith("Copy fix line ", s.Name));
            Assert.All(seen, s => Assert.StartsWith("Puts this on the clipboard: ", s.Help));
            Assert.Equal(seen.Length, seen.Select(s => s.Name).Distinct().Count());

            Assert.Contains(seen, s => s.Name == "Copy fix line 1 for Admin pages: Confirm /wp-admin/ in a private browser window while signed out."
                && s.Help == "Puts this on the clipboard: https://example.com/wp-admin/");
            Assert.Contains(seen, s => s.Name == "Copy fix line 2 for Admin pages: Confirm /admin the same way.");
            Assert.Contains(seen, s => s.Name == "Copy fix line 4 for Admin pages: Copyable Next.js guard"
                && s.Help.StartsWith("Puts this on the clipboard: if (path === \"/admin\") { return new NextResponse", StringComparison.Ordinal));
            Assert.Contains(seen, s => s.Name == "Copy fix line 1 for Private files: Confirm /.env in a private window."
                && s.Help == "Puts this on the clipboard: https://example.com/.env");
        });
    }
    [Fact]
    public void Two_cards_with_the_same_title_still_give_every_copy_button_a_unique_name()
    {
        Ui.Run(() =>
        {
            var findings = new[]
            {
                new Finding("Sign-in redirect", FindingState.Attention, "/login sent Location to http://.", "How.", "Limits."),
                new Finding("Sign-in redirect", FindingState.Attention, "/signin sent Location to http://.", "How.", "Limits.")
            };
            var steps = new[]
            {
                new NextStep("Send sign-in redirects to https://", "Body.", "Sign-in redirect", Lines: new[]
                {
                    new FixLine("Change that Location to https://.", "https://example.com/login")
                })
            };
            var w = new MainWindow();
            w.SectionList.ItemsSource = MainWindow.ToSections(findings, steps);
            w.SectionList.Visibility = Visibility.Visible; // hidden until a report arrives since 1.9.5
            var content = (FrameworkElement)w.Content;
            for (var pass = 0; pass < 3; pass++)
            {
                content.Measure(new Size(1280, 8000));
                content.Arrange(new Rect(0, 0, 1280, 8000));
                content.UpdateLayout();
                Dispatcher.CurrentDispatcher.Invoke(() => { }, DispatcherPriority.Background);
            }
            var names = All<Button>(w)
                .Where(b => b.Content as string == "Copy" && b.Visibility == Visibility.Visible)
                .Select(b => UIElementAutomationPeer.CreatePeerForElement(b).GetName())
                .ToArray();
            w.Close();
            Assert.Equal(2, names.Length);
            Assert.Equal(new[]
            {
                "Copy fix line 1 for Sign-in redirect, card 1: Change that Location to https://.",
                "Copy fix line 1 for Sign-in redirect, card 2: Change that Location to https://."
            }, names);
        });
    }
}