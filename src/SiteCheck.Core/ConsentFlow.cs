// CODEMAP FILE: src/SiteCheck.Core/ConsentFlow.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.5
// Role: The per-check confirmation rule and its plain messages, shared by every shell. Both permission boxes must be ticked for each check; they clear on purpose after a check that reached the network, and the shells say so.
// Called by: SiteCheck.App MainWindow, SiteCheck.Desktop MainWindow, SiteCheck.Maui MainPage.
// Calls: Hostname.Parse only.
// Invariants: Never weakens the gate: a check runs only with both boxes ticked. The attestation wording itself lives in LawfulUse and is not changed here. Messages are plain, name what to do, and contain no em or en dashes.
// Sisters: LawfulUse (attestation strings), Checker (the check itself).
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

namespace SiteCheck.Core;

/// <summary>How a press of Check this hostname ended.</summary>
public enum RunOutcome
{
    /// <summary>The check finished and produced a report.</summary>
    Finished,
    /// <summary>The person stopped the check.</summary>
    Stopped,
    /// <summary>The check started but could not finish (DNS, private address, network).</summary>
    Failed,
    /// <summary>Nothing started: the hostname text was refused before any lookup.</summary>
    HostnameRefused,
    /// <summary>Nothing started: one or both permission boxes were not ticked.</summary>
    ConsentMissing,
    /// <summary>Nothing started: the hostname box was empty.</summary>
    HostnameMissing,
}

/// <summary>What the shell should do when Check this hostname is pressed.</summary>
public enum StartDecision
{
    /// <summary>Run the check.</summary>
    Run,
    /// <summary>Do not run; show <see cref="ConsentFlow.MissingConsentMessage"/> and focus the first unticked box.</summary>
    NeedConsent,
    /// <summary>Do not run; ask for a hostname and focus the hostname box.</summary>
    NeedHostname,
}

/// <summary>Where keyboard focus is when Enter is pressed. The shell maps its own controls to this.</summary>
public enum EnterTarget
{
    /// <summary>The hostname box.</summary>
    HostnameBox,
    /// <summary>Either permission box.</summary>
    PermissionBox,
    /// <summary>Any other control (buttons, links, scope choices, the protect box, results).</summary>
    Other,
}

/// <summary>
/// Where keyboard focus goes when a check starts or ends (WCAG 2.4.3 focus order). The control
/// that had focus is turned off while a check runs, so the shell must move focus on purpose.
/// </summary>
public enum FocusTarget
{
    /// <summary>Stop this check, the one control that works while a check runs.</summary>
    StopButton,
    /// <summary>The first permission box, the next step after a check because the boxes clear.</summary>
    FirstPermissionBox,
    /// <summary>The hostname box, the next step when the hostname text was refused.</summary>
    HostnameBox,
}

/// <summary>
/// See docs/CODEMAP.md. The confirmation is per check: "I operate this hostname" is a statement
/// about one site, so it is asked again for every check. The two boxes are the only gate, the
/// Check button stays pressable so a press can explain what is missing instead of doing nothing
/// (a disabled button cannot be focused and does not say why it is off).
/// </summary>
public static class ConsentFlow
{
    /// <summary>Shown near the boxes after they clear on purpose. Announced to screen readers.</summary>
    public const string ClearedNote =
        "The two permission boxes are cleared after every check. Before each check, confirm again that you operate the site or have written permission.";

    /// <summary>Shown near the boxes before the first check.</summary>
    public const string FirstUseNote =
        "Tick both permission boxes before each check. They clear after every check, so you confirm again before each check.";

    /// <summary>
    /// Shown near the boxes after a refused hostname. Nothing was checked and the boxes stay ticked,
    /// so the cleared note would contradict what the person sees.
    /// </summary>
    public const string KeptNote =
        "Nothing was checked, so both permission boxes stay ticked. Correct the hostname, then choose Check this hostname. The boxes clear after each check that runs.";

    /// <summary>The note beside the boxes after a press that reached Checker: cleared, or kept after a refused hostname.</summary>
    public static string NoteAfterCheck(RunOutcome outcome) =>
        ClearsConsent(outcome) ? ClearedNote : KeptNote;

    public const string HostnameMissingMessage = "Enter a public hostname such as www.example.com, then choose Check this hostname.";

    /// <summary>
    /// True when Enter should act as Check this hostname: only from the hostname box or a
    /// permission box, and never while a check runs. Every other control keeps its own Enter
    /// behaviour, so Enter on Save report opens the save dialog instead of the permission prompt.
    /// </summary>
    public static bool EnterStartsCheck(EnterTarget focus, bool running) =>
        !running && focus is EnterTarget.HostnameBox or EnterTarget.PermissionBox;

    /// <summary>Focus target when a check starts: Stop this check, so Enter or Space stops it.</summary>
    public const FocusTarget FocusWhenCheckStarts = FocusTarget.StopButton;

    /// <summary>
    /// Focus target when a check ends, however it ended. A check that started clears both boxes,
    /// so the first box is the next step. A refused hostname started nothing and kept the boxes,
    /// so the hostname box is the next step. The shell still announces the status line after the move.
    /// </summary>
    public static FocusTarget FocusAfterCheck(RunOutcome outcome) =>
        ClearsConsent(outcome) ? FocusTarget.FirstPermissionBox : FocusTarget.HostnameBox;

    /// <summary>Decide what a press of Check this hostname does. Consent is checked first.</summary>
    public static StartDecision Decide(bool ownerTicked, bool lawTicked, string? hostText)
    {
        if (!ownerTicked || !lawTicked) return StartDecision.NeedConsent;
        if (string.IsNullOrWhiteSpace(hostText)) return StartDecision.NeedHostname;
        return StartDecision.Run;
    }

    /// <summary>
    /// True when the boxes must clear after this outcome: every check that reached DNS or the
    /// network, however it ended. A press that never started (refused hostname text, a missing
    /// box or an empty hostname) keeps the boxes as they are so the person only fixes the text.
    /// </summary>
    public static bool ClearsConsent(RunOutcome outcome) =>
        outcome is RunOutcome.Finished or RunOutcome.Stopped or RunOutcome.Failed;

    /// <summary>Outcome for a CheckException: refused hostname text versus a check that started.</summary>
    public static RunOutcome OutcomeForRefusal(string? hostText) =>
        Hostname.Parse(hostText ?? "") is null ? RunOutcome.HostnameRefused : RunOutcome.Failed;

    /// <summary>Names exactly which box is missing, in plain words.</summary>
    public static string MissingConsentMessage(bool ownerTicked, bool lawTicked)
    {
        const string first = "the first box (I operate this hostname, or I have written permission)";
        const string second = "the second box (I will not use this program against a hostname without permission)";
        var which = (ownerTicked, lawTicked) switch
        {
            (false, false) => $"{first} and {second}",
            (false, true) => first,
            (true, false) => second,
            _ => "",
        };
        return which.Length == 0
            ? ""
            : $"Nothing was checked. To check this hostname, tick {which}. You confirm again before each check.";
    }

    /// <summary>Hint under the buttons. Says what each press needs; never enables anything by itself.</summary>
    public static string Hint(bool ownerTicked, bool lawTicked, string? hostText, bool hasReport, bool running)
    {
        if (running) return "";
        var parts = new List<string>();
        var both = ownerTicked && lawTicked;
        var hostEmpty = string.IsNullOrWhiteSpace(hostText);
        if (!both && hostEmpty) parts.Add("Before each check, enter a hostname and tick both permission boxes.");
        else if (!both) parts.Add("Before each check, tick both permission boxes.");
        else if (hostEmpty) parts.Add("Enter a hostname to check.");
        if (!hasReport) parts.Add("Copy report and Save report turn on after a check finishes.");
        return string.Join(" ", parts);
    }
}
