// CODEMAP FILE: src/SiteCheck.Core/FindingGuide.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
// Role: Single place for 'does this card show How to fix this'. All shells must call this so a copy change cannot land on Windows only.
// Called by: MainWindow (WPF), MainWindow (Avalonia), MainPage (MAUI).
// Calls: Finding + NextStep match on Title/Related.
// Invariants: ShowsHowTo is false for Present even if a step exists. Empty Lines means no panel.
// Sisters: Bastion (bastion-hardening) hardens the local Windows PC. bastion-web is the public storefront and hosts /rampart plus the GitHub asset redirect. oli-web-kits client brochures should already 404 the probe paths this checker GETs.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

namespace SiteCheck.Core;

/// <summary>
/// See docs/CODEMAP.md.
/// One place for which finding cards show How to fix this.
/// Windows WPF, Avalonia desktop, and MAUI must all call these helpers
/// so a copy change cannot land on one UI only.
/// </summary>
public static class FindingGuide
{
    public static NextStep? For(Finding finding, IEnumerable<NextStep> steps) =>
        steps.FirstOrDefault(s => s.Related.Equals(finding.Title, StringComparison.OrdinalIgnoreCase));

    public static bool ShowsHowTo(Finding finding, NextStep? step) =>
        step?.Lines is { Count: > 0 } && finding.State != FindingState.Present;

    /// <summary>
    /// The accessible name of the Copy button on one fix line. The visible label stays "Copy";
    /// this name says which line it copies, so a screen reader user can tell the buttons apart.
    /// number is the line's position in its How to fix this panel, counting from 1.
    /// </summary>
    public static string CopyName(string findingTitle, int number, FixLine line) =>
        "Copy fix line " + number + " for " + findingTitle + ": " + Short(line.Text, 90);

    /// <summary>The accessible help text of that Copy button: the start of what goes on the clipboard.</summary>
    public static string CopyHelp(FixLine line) =>
        "Puts this on the clipboard: " + Short(line.Copy ?? "", 140);

    private static string Short(string text, int max)
    {
        var flat = string.Join(" ", text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)).TrimEnd(':', ' ');
        if (flat.Length <= max) return flat;
        var cut = flat.LastIndexOf(' ', max);
        return (cut > max / 2 ? flat[..cut] : flat[..max]).TrimEnd(':', ',', ' ') + "...";
    }

    public static bool ShowsWhen(NextStep? step) =>
        step != null
        && (!string.IsNullOrWhiteSpace(step.WhenTo) || !string.IsNullOrWhiteSpace(step.WhenNot));
}
