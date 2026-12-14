// CODEMAP FILE: tests/SiteCheck.Tests/AvaloniaCopyNameTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
// Role: Builds the real Avalonia MainWindow on the headless platform, fills it with two fix panels and reads the automation name and help text of each fix-line Copy button through its automation peer. Every name must be unique and say which line it copies; the visible label stays "Copy".
// Called by: dotnet test (Windows and Linux).
// Calls: Avalonia.Headless, SiteCheck.Desktop.MainWindow.ToSections, FindingGuide.CopyName and CopyHelp.
// Invariants: No network. Never changes the PC theme. No window appears on screen.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using Avalonia.Automation.Peers;
using Avalonia.Controls;
using Avalonia.Threading;
using Avalonia.VisualTree;
using SiteCheck.Core;

namespace SiteCheck.Tests;

[Collection("avalonia")]
public class AvaloniaCopyNameTests
{
    private static readonly Finding[] Findings =
    {
        new("Admin pages", FindingState.Attention, "Seen.", "How.", "Limits."),
        new("Private files", FindingState.Attention, "Seen.", "How.", "Limits.")
    };

    private static readonly NextStep[] Steps =
    {
        new("Put a login wall in front of the admin URL", "Body.", "Admin pages", Lines: new[]
        {
            new FixLine("Confirm /wp-admin/ in a private browser window while signed out.", "https://example.com/wp-admin/"),
            new FixLine("Confirm /admin the same way.", "https://example.com/admin"),
            new FixLine("This line has nothing to copy."),
        }),
        new("Remove the file", "Body.", "Private files", Lines: new[]
        {
            new FixLine("Confirm /.env in a private window.", "https://example.com/.env")
        })
    };

    [Fact]
    public void Each_fix_line_copy_button_has_a_unique_name_that_says_what_it_copies()
    {
        AvaloniaHeadless.Run(() =>
        {
            var w = new SiteCheck.Desktop.MainWindow { Width = 1280, Height = 4000 };
            w.Show();
            try
            {
                w.FindControl<ItemsControl>("SectionList")!.ItemsSource = SiteCheck.Desktop.MainWindow.ToSections(Findings, Steps);
                Dispatcher.UIThread.RunJobs();

                var copies = w.GetVisualDescendants().OfType<Button>()
                    .Where(b => b.Content as string == "Copy" && b.IsVisible)
                    .ToArray();
                Assert.Equal(3, copies.Length);

                var seen = copies.Select(b =>
                {
                    var peer = ControlAutomationPeer.CreatePeerForElement(b);
                    return (Name: peer.GetName(), Help: peer.GetHelpText(), Label: b.Content as string);
                }).ToArray();

                Assert.All(seen, s => Assert.Equal("Copy", s.Label));
                Assert.Equal(seen.Length, seen.Select(s => s.Name).Distinct().Count());
                Assert.Contains(seen, s => s.Name == "Copy fix line 1 for Admin pages: Confirm /wp-admin/ in a private browser window while signed out."
                    && s.Help == "Puts this on the clipboard: https://example.com/wp-admin/");
                Assert.Contains(seen, s => s.Name == "Copy fix line 2 for Admin pages: Confirm /admin the same way."
                    && s.Help == "Puts this on the clipboard: https://example.com/admin");
                Assert.Contains(seen, s => s.Name == "Copy fix line 1 for Private files: Confirm /.env in a private window."
                    && s.Help == "Puts this on the clipboard: https://example.com/.env");
            }
            finally
            {
                w.Close();
            }
        });
    }
    [Fact]
    public void Two_cards_with_the_same_title_still_give_every_copy_button_a_unique_name()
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
        AvaloniaHeadless.Run(() =>
        {
            var w = new SiteCheck.Desktop.MainWindow { Width = 1280, Height = 4000 };
            w.Show();
            try
            {
                w.FindControl<ItemsControl>("SectionList")!.ItemsSource = SiteCheck.Desktop.MainWindow.ToSections(findings, steps);
                Dispatcher.UIThread.RunJobs();
                var names = w.GetVisualDescendants().OfType<Button>()
                    .Where(b => b.Content as string == "Copy" && b.IsVisible)
                    .Select(b => ControlAutomationPeer.CreatePeerForElement(b).GetName())
                    .ToArray();
                Assert.Equal(new[]
                {
                    "Copy fix line 1 for Sign-in redirect, card 1: Change that Location to https://.",
                    "Copy fix line 1 for Sign-in redirect, card 2: Change that Location to https://."
                }, names);
            }
            finally
            {
                w.Close();
            }
        });
    }
}