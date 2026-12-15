// CODEMAP FILE: tests/SiteCheck.UiTests/ConsentTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.5
// Role: The two "I operate this hostname" boxes and Check this hostname in the real Rampart.exe: a press names the missing box and moves to it, a refused hostname keeps the boxes, Enter in the hostname box does what its help line says, and after a check that started the boxes clear so a second check needs a fresh tick.
// Called by: dotnet test (ui-tests.yml).
// Calls: RampartApp (real exe, real key presses); ConsentFlow and Checker for the exact words the app shows.
// Invariants: No test reaches the Internet. Offline tests type only names Hostname.Parse refuses. The cleared-boxes test uses a name that the CI hosts file maps to private addresses only, so Rampart's own private-address rule stops it before any connection.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using System.Net;
using FlaUI.Core.Definitions;
using FlaUI.Core.WindowsAPI;
using SiteCheck.Core;

namespace SiteCheck.UiTests;

[Collection("real app")]
public class ConsentTests
{
    /// <summary>Checker's answer to hostname text it refuses before any lookup.</summary>
    internal const string RefusedHostnameMessage =
        "Use a public hostname such as example.com. Do not enter an IP address, localhost, or a home network name.";

    private static void Tick(RampartApp app, string id)
    {
        app.TabTo(id);
        app.Press(VirtualKeyShort.SPACE);
        RampartApp.WaitUntil(() => app.Box(id).ToggleState == ToggleState.On, $"Space to tick {id}");
    }

    private static void AssertTicked(RampartApp app, bool owner, bool law, string when)
    {
        var (o, l) = (app.Box("PermissionBox").ToggleState, app.Box("LawBox").ToggleState);
        Assert.True(o == (owner ? ToggleState.On : ToggleState.Off) && l == (law ? ToggleState.On : ToggleState.Off),
            $"{when}: the first box is {o} and the second is {l}; expected {(owner ? "On" : "Off")} and {(law ? "On" : "Off")}. " +
            "Check ConsentFlow.ClearsConsent and Run_Click in MainWindow.xaml.cs.");
    }

    [Fact]
    public void Both_boxes_start_unticked_and_the_note_says_they_clear_after_every_check() => RampartApp.Run(app =>
    {
        AssertTicked(app, false, false, "At start");
        Assert.True(app.ById("PermissionBox").Properties.IsEnabled.ValueOrDefault && app.ById("LawBox").Properties.IsEnabled.ValueOrDefault,
            "A permission box is turned off at start, so nobody can tick it and no check can ever run. Check IsEnabled in MainWindow.xaml.");
        Assert.Equal(ConsentFlow.FirstUseNote, app.Text("ConsentNote"));
        Assert.True(app.ById("RunButton").Properties.IsEnabled.ValueOrDefault,
            "Check this hostname is turned off at start. It must stay pressable so a press can say what is missing.");
    });

    [Fact]
    public void A_press_with_no_box_ticked_names_both_boxes_and_moves_to_the_first() => RampartApp.Run(app =>
    {
        app.TypeRefusedHostname(SafeHostname.Refused);
        app.TabTo("RunButton");
        app.Press(VirtualKeyShort.SPACE);
        app.WaitForText("ConsentNote", ConsentFlow.MissingConsentMessage(false, false), "a press with no box ticked");
        app.WaitForFocus("PermissionBox", "the first unticked box takes focus");
        AssertTicked(app, false, false, "After the press");
    });

    [Fact]
    public void A_press_with_only_the_first_box_ticked_names_the_second_and_moves_to_it() => RampartApp.Run(app =>
    {
        app.TypeRefusedHostname(SafeHostname.Refused);
        Tick(app, "PermissionBox");
        app.TabTo("RunButton");
        app.Press(VirtualKeyShort.SPACE);
        app.WaitForText("ConsentNote", ConsentFlow.MissingConsentMessage(true, false), "a press with only the first box ticked");
        app.WaitForFocus("LawBox", "the second box is the one still to tick");
    });

    [Fact]
    public void A_press_with_only_the_second_box_ticked_names_the_first_and_moves_to_it() => RampartApp.Run(app =>
    {
        app.TypeRefusedHostname(SafeHostname.Refused);
        Tick(app, "LawBox");
        app.TabTo("RunButton");
        app.Press(VirtualKeyShort.SPACE);
        app.WaitForText("ConsentNote", ConsentFlow.MissingConsentMessage(false, true), "a press with only the second box ticked");
        app.WaitForFocus("PermissionBox", "the first box is the one still to tick");
    });

    [Fact]
    public void A_refused_hostname_keeps_both_boxes_ticked_for_a_second_try_in_a_row() => RampartApp.Run(app =>
    {
        // The second press leaves the same text as the first, so the text alone cannot prove it happened.
        // Each finished press announces the status line, so count those announcements.
        var statusAnnouncements = 0;
        using var handler = app.Window.RegisterAutomationEvent(app.Automation.EventLibrary.Element.LiveRegionChangedEvent,
            FlaUI.Core.Definitions.TreeScope.Subtree,
            (sender, _) => { if (RampartApp.Describe(sender) == "StatusText") Interlocked.Increment(ref statusAnnouncements); });
        app.TypeRefusedHostname(SafeHostname.Refused);
        Tick(app, "PermissionBox");
        Tick(app, "LawBox");
        for (var attempt = 1; attempt <= 2; attempt++)
        {
            app.TabTo("RunButton");
            var before = Volatile.Read(ref statusAnnouncements);
            app.Press(VirtualKeyShort.SPACE);
            RampartApp.WaitUntil(() => Volatile.Read(ref statusAnnouncements) > before,
                () => $"press {attempt} to finish and announce the status line (announcements before: {before}, now: {Volatile.Read(ref statusAnnouncements)}). " +
                      "If none came, the press did not run Check this hostname, or Run_Click no longer announces StatusText", 5000);
            app.WaitForText("StatusText", RefusedHostnameMessage, $"press {attempt} with a refused hostname");
            app.WaitForText("ConsentNote", ConsentFlow.KeptNote, $"press {attempt}: nothing ran, so the note says the boxes stay ticked");
            app.WaitForFocus("HostBox", $"press {attempt}: the hostname is what needs fixing");
            AssertTicked(app, true, true, $"After refused press {attempt}");
        }
    });

    [Fact]
    public void Enter_in_the_hostname_box_does_what_its_help_line_says() => RampartApp.Run(app =>
    {
        // The status line at start tells people to "choose Check this hostname or press Enter".
        Assert.Contains("press Enter", app.Text("StatusText"), StringComparison.Ordinal);
        app.TypeRefusedHostname(SafeHostname.Refused);
        app.Press(VirtualKeyShort.RETURN);
        app.WaitForText("ConsentNote", ConsentFlow.MissingConsentMessage(false, false), "Enter in the hostname box with no box ticked");
        app.WaitForFocus("PermissionBox", "Enter acted as Check this hostname");

        Tick(app, "PermissionBox");
        Tick(app, "LawBox");
        app.TabTo("HostBox");
        app.Press(VirtualKeyShort.RETURN);
        app.WaitForText("StatusText", RefusedHostnameMessage, "Enter in the hostname box with both boxes ticked runs the check");
    });

    [Fact]
    public void Enter_on_a_permission_box_also_starts_the_check() => RampartApp.Run(app =>
    {
        app.TypeRefusedHostname(SafeHostname.Refused);
        Tick(app, "PermissionBox");
        Tick(app, "LawBox");
        app.Press(VirtualKeyShort.RETURN);
        app.WaitForText("StatusText", RefusedHostnameMessage, "Enter on the second permission box");
    });

    /// <summary>
    /// The per-check rule end to end: a check that reached DNS clears both boxes, says so, moves focus to the first
    /// box, and a second press in a row runs nothing until both are ticked again. The name is mapped by the CI hosts
    /// file to private addresses only, so Rampart's private-address rule stops it before any connection.
    /// </summary>
    [PrivateHostFact]
    public void After_a_check_that_started_both_boxes_clear_and_a_second_check_needs_a_fresh_tick()
    {
        var host = Env.PrivateHost;
        Assert.False(string.IsNullOrWhiteSpace(host),
            "RAMPART_UI_PRIVATE_HOST is not set. ui-tests.yml must add the hosts-file entry and set it before the tests.");
        Assert.NotNull(Hostname.Parse(host!));
        // Safety stop before anything starts: the name must resolve, from this machine, to private addresses only.
        IPAddress[] addresses;
        try { addresses = Dns.GetHostAddresses(host!); }
        catch (System.Net.Sockets.SocketException ex)
        {
            throw new InvalidOperationException(
                $"Test safety stop: {host} does not resolve on this machine ({ex.Message}). The hosts-file entry that maps it to " +
                "private addresses is missing. Nothing was started. Check the hosts-file step in ui-tests.yml.", ex);
        }
        Assert.True(addresses.Length > 0 && addresses.All(a => PrivateIp.IsBlocked(a)),
            $"Test safety stop: {host} resolves to {string.Join(", ", addresses.Select(a => a.ToString()))}, which is not private-only. " +
            "Nothing was started. Check the hosts-file step in ui-tests.yml.");

        RampartApp.Run(app =>
        {
            FlaUI.Core.Input.Keyboard.Type(host!);
            FlaUI.Core.Input.Wait.UntilInputIsProcessed();
            // A dropped key press could leave a different name in the box; never press Check unless it is exactly the mapped name.
            RampartApp.WaitUntil(() => app.HostBoxText() == host, () => $"the hostname box to hold exactly {host}; it holds \"{app.HostBoxText()}\"", 3000);
            Tick(app, "PermissionBox");
            Tick(app, "LawBox");
            app.TabTo("RunButton");
            app.Press(VirtualKeyShort.SPACE);

            var blocked = Checker.NoPublicAddressMessage(Checker.LookupOutcome.OnlyBlocked);
            app.WaitForText("StatusText", blocked, "the private-address rule to stop the check");
            app.WaitForText("ConsentNote", ConsentFlow.ClearedNote, "the note says the boxes cleared");
            AssertTicked(app, false, false, "After a check that started");
            app.WaitForFocus("PermissionBox", "the first box is the next step");

            // A second check in a row, without ticking again: nothing runs, and the app names both boxes.
            app.TabTo("RunButton");
            app.Press(VirtualKeyShort.SPACE);
            app.WaitForText("ConsentNote", ConsentFlow.MissingConsentMessage(false, false), "a second press without a fresh tick");
            Assert.Equal(blocked, app.Text("StatusText"));

            // Tick both again: the second check runs and clears them again.
            Tick(app, "PermissionBox");
            Tick(app, "LawBox");
            app.TabTo("RunButton");
            app.Press(VirtualKeyShort.SPACE);
            app.WaitForText("ConsentNote", ConsentFlow.ClearedNote, "the second check ran and cleared the boxes again");
            AssertTicked(app, false, false, "After the second check");
        });
    }
}
