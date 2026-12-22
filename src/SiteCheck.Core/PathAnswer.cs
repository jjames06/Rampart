// CODEMAP FILE: src/SiteCheck.Core/PathAnswer.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
// Role: One rule for what an HTTP status on an allowlisted path proves. Only 404 and 410 say "not found"; 401 and 403 say "refused"; no answer, 429, 5xx and any other status say "could not confirm".
// Called by: LoginSurface, ExposedSurface, PeopleSoftSurface, Checker public-file findings.
// Calls: None (pure functions).
// Invariants: A timeout, a rate limit or a server error is never proof of absence. Every summary that relies on this lists the status per path.
// Sisters: Bastion (bastion-hardening) hardens the local Windows PC. bastion-web is the public storefront and hosts /rampart plus the GitHub asset redirect. oli-web-kits client brochures should already 404 the probe paths this checker GETs.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

namespace SiteCheck.Core;

/// <summary>What one HTTP answer on an allowlisted path proves.</summary>
public enum PathAnswerKind
{
    /// <summary>2xx or 3xx: the path answered. The caller decides what the body means.</summary>
    Served,
    /// <summary>404 or 410: the path is not there.</summary>
    NotFound,
    /// <summary>401 or 403: the path was refused. Not proof it is absent, but it is not open to a signed-out visitor.</summary>
    Refused,
    /// <summary>No answer, 429, 5xx or any other status: Rampart cannot say whether the path is there.</summary>
    Unclear
}

/// <summary>
/// See docs/CODEMAP.md.
/// Shared wording so every path check says the same thing about the same status.
/// </summary>
public static class PathAnswer
{
    public const string TryAgain =
        "Run the check again later. If it keeps happening, the host or a firewall may be limiting requests from this computer.";

    public const string UnclearCaveat =
        "No answer, a rate limit (HTTP 429), a server error (HTTP 5xx) or any other unexpected status is not proof that a path is absent or present.";

    public static PathAnswerKind Classify(int? status) => status switch
    {
        null => PathAnswerKind.Unclear,
        >= 200 and < 400 => PathAnswerKind.Served,
        404 or 410 => PathAnswerKind.NotFound,
        401 or 403 => PathAnswerKind.Refused,
        _ => PathAnswerKind.Unclear
    };

    /// <summary>"HTTP 404" or "no answer".</summary>
    public static string Shown(int? status) => status is null ? "no answer" : "HTTP " + status;

    /// <summary>Why an unclear answer is unclear, in plain words.</summary>
    public static string Reason(int? status) => status switch
    {
        null => "no answer, the request timed out or the connection failed",
        429 => "HTTP 429, the host asked for fewer requests",
        >= 500 and < 600 => "HTTP " + status + ", a server error",
        _ => "HTTP " + status + ", an unexpected answer"
    };

    /// <summary>"/a HTTP 404, /b no answer" in the order given.</summary>
    public static string StatusList(IEnumerable<(string Path, int? Status)> rows) =>
        string.Join(", ", rows.Select(r => r.Path + " " + Shown(r.Status)));

    /// <summary>"/a (no answer, ...); /b (HTTP 503, a server error)" for the unclear rows only.</summary>
    public static string UnclearList(IEnumerable<(string Path, int? Status)> rows) =>
        string.Join("; ", rows
            .Where(r => Classify(r.Status) == PathAnswerKind.Unclear)
            .Select(r => r.Path + " (" + Reason(r.Status) + ")"));

    public static bool AnyUnclear(IEnumerable<(string Path, int? Status)> rows) =>
        rows.Any(r => Classify(r.Status) == PathAnswerKind.Unclear);

    public static bool AnyRefused(IEnumerable<(string Path, int? Status)> rows) =>
        rows.Any(r => Classify(r.Status) == PathAnswerKind.Refused);

    /// <summary>
    /// The sentence for a set of paths where at least one answer was unclear.
    /// what is the plain name of the set, for example "the admin paths".
    /// </summary>
    public static string CouldNotConfirm(string what, IReadOnlyList<(string Path, int? Status)> rows) =>
        "Rampart could not confirm " + what + ". No clear answer on: " + UnclearList(rows) + ". "
            + "Status per path: " + StatusList(rows) + ". " + TryAgain;
}
