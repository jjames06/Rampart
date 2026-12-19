// CODEMAP FILE: tests/SiteCheck.Tests/ConsentFlowTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.5
// Role: Locks the per-check confirmation rule: a check runs only with both boxes ticked, the boxes clear after every check that started, and every message names what to do in plain words.
// Called by: dotnet test.
// Calls: ConsentFlow, LawfulUse.
// Invariants: The gate never weakens. The attestation wording is unchanged.
// Sisters: SiteCheck.App, SiteCheck.Desktop and SiteCheck.Maui all use ConsentFlow.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using SiteCheck.Core;

namespace SiteCheck.Tests;

public class ConsentFlowTests
{
    private const char EmDash = (char)0x2014;
    private const char EnDash = (char)0x2013;

    [Theory]
    [InlineData(false, false, "www.example.com", StartDecision.NeedConsent)]
    [InlineData(true, false, "www.example.com", StartDecision.NeedConsent)]
    [InlineData(false, true, "www.example.com", StartDecision.NeedConsent)]
    [InlineData(false, false, "", StartDecision.NeedConsent)]
    [InlineData(true, true, "", StartDecision.NeedHostname)]
    [InlineData(true, true, "   ", StartDecision.NeedHostname)]
    [InlineData(true, true, null, StartDecision.NeedHostname)]
    [InlineData(true, true, "www.example.com", StartDecision.Run)]
    public void A_check_runs_only_with_both_boxes_ticked(bool owner, bool law, string? host, StartDecision expected)
    {
        Assert.Equal(expected, ConsentFlow.Decide(owner, law, host));
    }

    [Theory]
    [InlineData(RunOutcome.Finished, true)]
    [InlineData(RunOutcome.Stopped, true)]
    [InlineData(RunOutcome.Failed, true)]
    [InlineData(RunOutcome.HostnameRefused, false)]
    [InlineData(RunOutcome.ConsentMissing, false)]
    [InlineData(RunOutcome.HostnameMissing, false)]
    public void Boxes_clear_after_every_check_that_started(RunOutcome outcome, bool clears)
    {
        Assert.Equal(clears, ConsentFlow.ClearsConsent(outcome));
    }

    [Theory]
    [InlineData("127.1", RunOutcome.HostnameRefused)]
    [InlineData("localhost", RunOutcome.HostnameRefused)]
    [InlineData("", RunOutcome.HostnameRefused)]
    [InlineData("localtest.me", RunOutcome.Failed)]
    [InlineData("www.example.com", RunOutcome.Failed)]
    public void A_refused_hostname_is_not_a_started_check(string host, RunOutcome expected)
    {
        Assert.Equal(expected, ConsentFlow.OutcomeForRefusal(host));
    }

    [Theory]
    [InlineData(false, false, "first box", "second box")]
    [InlineData(false, true, "first box", null)]
    [InlineData(true, false, "second box", null)]
    public void Missing_consent_message_names_each_box_that_is_not_ticked(bool owner, bool law, string mustName, string? alsoName)
    {
        var m = ConsentFlow.MissingConsentMessage(owner, law);
        Assert.Contains(mustName, m, StringComparison.Ordinal);
        if (alsoName is not null) Assert.Contains(alsoName, m, StringComparison.Ordinal);
        Assert.Contains("Nothing was checked", m, StringComparison.Ordinal);
        Assert.Contains("before each check", m, StringComparison.Ordinal);
        if (owner) Assert.DoesNotContain("first box", m, StringComparison.Ordinal);
        if (law) Assert.DoesNotContain("second box", m, StringComparison.Ordinal);
    }

    [Fact]
    public void Missing_consent_message_is_empty_when_both_are_ticked()
    {
        Assert.Equal("", ConsentFlow.MissingConsentMessage(true, true));
    }

    [Fact]
    public void Hint_says_what_each_check_needs_and_is_quiet_while_running()
    {
        Assert.Contains("tick both permission boxes", ConsentFlow.Hint(false, false, "", false, false), StringComparison.Ordinal);
        Assert.Contains("enter a hostname", ConsentFlow.Hint(false, false, "", false, false), StringComparison.Ordinal);
        Assert.Equal("Before each check, tick both permission boxes.", ConsentFlow.Hint(true, false, "x.com", true, false));
        Assert.Equal("Enter a hostname to check.", ConsentFlow.Hint(true, true, "", true, false));
        Assert.Equal("", ConsentFlow.Hint(true, true, "x.com", true, false));
        Assert.Equal("", ConsentFlow.Hint(false, false, "", false, true));
    }

    [Fact]
    public void Every_message_is_plain_and_has_no_dashes()
    {
        var all = new[]
        {
            ConsentFlow.ClearedNote, ConsentFlow.FirstUseNote, ConsentFlow.HostnameMissingMessage,
            ConsentFlow.MissingConsentMessage(false, false), ConsentFlow.MissingConsentMessage(true, false),
            ConsentFlow.MissingConsentMessage(false, true), ConsentFlow.Hint(false, false, "", false, false),
        };
        foreach (var m in all)
        {
            Assert.False(string.IsNullOrWhiteSpace(m));
            Assert.DoesNotContain(EmDash, m);
            Assert.DoesNotContain(EnDash, m);
            Assert.True(m.Length < 300, $"Message too long for a status line: {m}");
        }
        Assert.Contains("Before each check", ConsentFlow.ClearedNote, StringComparison.Ordinal);
        foreach (var note in new[] { ConsentFlow.ClearedNote, ConsentFlow.FirstUseNote, ConsentFlow.MissingConsentMessage(false, false) })
            Assert.DoesNotContain("each site", note, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Attestation_wording_is_unchanged()
    {
        // Legal wording: this release changes when it is asked, not what it says.
        Assert.Equal("I operate this hostname, or I have written permission from the person who operates it, to run this program against it.", LawfulUse.OwnerAttestation);
        Assert.StartsWith("I will not use this program against any hostname I do not operate and for which I do not have written permission.", LawfulUse.RefusalAttestation, StringComparison.Ordinal);
        Assert.EndsWith("This screen is not legal advice.", LawfulUse.RefusalAttestation, StringComparison.Ordinal);
    }
    [Theory]
    [InlineData("src/SiteCheck.App/MainWindow.xaml", "x:Name=\"ConsentNote\"", "Assertive")]
    [InlineData("src/SiteCheck.App/MainWindow.xaml", "x:Name=\"StatusText\"", "Polite")]
    [InlineData("src/SiteCheck.Desktop/MainWindow.axaml", "Name=\"ConsentNote\"", "Assertive")]
    [InlineData("src/SiteCheck.Desktop/MainWindow.axaml", "Name=\"StatusText\"", "Polite")]
    public void Messages_are_live_regions_that_read_their_own_text(string file, string marker, string live)
    {
        // A fixed AutomationProperties.Name would make a screen reader say that label instead of the message.
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SiteCheck.sln"))) dir = dir.Parent;
        Assert.NotNull(dir);
        var xaml = File.ReadAllText(Path.Combine(dir!.FullName, file));
        var at = xaml.IndexOf(marker, StringComparison.Ordinal);
        Assert.True(at >= 0, $"{marker} not found in {file}");
        var end = xaml.IndexOf('>', at);
        var tag = xaml[at..end];
        Assert.Contains($"AutomationProperties.LiveSetting=\"{live}\"", tag, StringComparison.Ordinal);
        Assert.DoesNotContain("AutomationProperties.Name", tag, StringComparison.Ordinal);
    }

    [Fact]
    public void Check_button_is_never_disabled_in_markup()
    {
        // A press must be able to explain what is missing; a disabled button cannot take focus or say why.
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SiteCheck.sln"))) dir = dir.Parent;
        foreach (var file in new[] { "src/SiteCheck.App/MainWindow.xaml", "src/SiteCheck.Desktop/MainWindow.axaml", "src/SiteCheck.Maui/MainPage.xaml" })
        {
            var xaml = File.ReadAllText(Path.Combine(dir!.FullName, file));
            var at = xaml.IndexOf("Name=\"RunButton\"", StringComparison.Ordinal);
            Assert.True(at >= 0, file);
            var tag = xaml[at..xaml.IndexOf('>', at)];
            Assert.DoesNotContain("IsEnabled=\"False\"", tag, StringComparison.Ordinal);
        }
    }
    [Theory]
    [InlineData(EnterTarget.HostnameBox, false, true)]
    [InlineData(EnterTarget.PermissionBox, false, true)]
    [InlineData(EnterTarget.Other, false, false)]
    [InlineData(EnterTarget.HostnameBox, true, false)]
    [InlineData(EnterTarget.PermissionBox, true, false)]
    public void Enter_starts_a_check_only_from_the_hostname_or_permission_boxes(EnterTarget focus, bool running, bool expected)
    {
        // Enter on Save report, Copy report, Open report, Stop this check or a footer link must
        // activate that control, not run the permission prompt.
        Assert.Equal(expected, ConsentFlow.EnterStartsCheck(focus, running));
    }

    [Fact]
    public void Windows_shell_does_not_treat_Enter_as_Check_everywhere()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SiteCheck.sln"))) dir = dir.Parent;
        var code = File.ReadAllText(Path.Combine(dir!.FullName, "src/SiteCheck.App/MainWindow.xaml.cs"));
        Assert.DoesNotContain("e.Key == Key.Enter && RunButton.IsEnabled", code, StringComparison.Ordinal);
        Assert.Contains("ConsentFlow.EnterStartsCheck(", code, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("src/SiteCheck.App/MainWindow.xaml.cs")]
    [InlineData("src/SiteCheck.Desktop/MainWindow.axaml.cs")]
    [InlineData("src/SiteCheck.Maui/MainPage.xaml.cs")]
    public void Hostname_and_permission_boxes_are_locked_while_a_check_runs(string file)
    {
        // A box ticked or a hostname typed during a run must not look like consent for the next check.
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SiteCheck.sln"))) dir = dir.Parent;
        var code = File.ReadAllText(Path.Combine(dir!.FullName, file));
        foreach (var name in new[] { "HostBox", "PermissionBox", "LawBox", "StandardScope", "AssessmentScope" })
        {
            Assert.Matches(name + @"\??\.IsEnabled = !busy;", code);
        }
    }
    [Theory]
    [InlineData(RunOutcome.Finished)]
    [InlineData(RunOutcome.Stopped)]
    [InlineData(RunOutcome.Failed)]
    public void Note_after_a_check_that_started_says_the_boxes_cleared(RunOutcome outcome)
    {
        Assert.Equal(ConsentFlow.ClearedNote, ConsentFlow.NoteAfterCheck(outcome));
    }

    [Fact]
    public void Note_after_a_refused_hostname_fits_two_ticked_boxes()
    {
        // The boxes stay ticked after a refused hostname, so the note must not say they were cleared.
        var note = ConsentFlow.NoteAfterCheck(RunOutcome.HostnameRefused);
        Assert.Equal(ConsentFlow.KeptNote, note);
        Assert.DoesNotContain("cleared", note, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Nothing was checked", note, StringComparison.Ordinal);
        Assert.Contains("stay ticked", note, StringComparison.Ordinal);
        Assert.DoesNotContain(EmDash, note);
        Assert.DoesNotContain(EnDash, note);
    }
}
