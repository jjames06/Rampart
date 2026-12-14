// CODEMAP FILE: src/SiteCheck.Core/ExposedSurface.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
// Role: Allowlisted GET of paths that should 404: /.env, /.git/HEAD, phpinfo, wp-config, server-status, etc. Kits bake these 404s in @oli/site-kit blocked-paths.
// Called by: Checker. Tests in ExposedSurfaceTests.
// Calls: Shared ProbeNamedPathsAsync.
// Invariants: GET only. A non-HTML 200 body, or HTML that carries the fixed markers of real phpinfo() or Apache mod_status output, is Attention; other HTML (soft 404s) is not. A 403 is not proof of absence. No answer, 429 or 5xx on any path is Incomplete (PathAnswer), never Present. Never follow to an open directory index exploit.
// Sisters: Bastion (bastion-hardening) hardens the local Windows PC. bastion-web is the public storefront and hosts /rampart plus the GitHub asset redirect. oli-web-kits client brochures should already 404 the probe paths this checker GETs.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

namespace SiteCheck.Core;

/// <summary>
/// See docs/CODEMAP.md.
/// GET-only allowlist of paths that should not be public on a finished site.
/// No POST, no directory brute force, no exploit payloads.
/// </summary>
public static class ExposedSurface
{
    public static readonly string[] Paths =
    {
        "/.env",
        "/.env.local",
        "/.git/HEAD",
        "/wp-config.php",
        "/phpinfo.php",
        "/server-status",
        "/composer.json",
        "/package.json",
        "/.git/config",
        "/actuator/env",
        "/actuator/configprops"
    };

    public static Finding Summary(IReadOnlyList<FileHit> hits)
    {
        var mine = hits.Where(h => Paths.Contains(h.Path, StringComparer.Ordinal)).ToArray();
        var leaked = mine.Where(LooksLeaked).Select(h => h.Path + " HTTP " + h.Status).Take(8).ToArray();
        if (leaked.Length > 0)
        {
            return new Finding(
                "Private files",
                FindingState.Attention,
                "These paths answered 200 with a non-HTML body, or with a page that looks like real phpinfo or server status output: " + string.Join(", ", leaked) + ". Status per path: " + PathAnswer.StatusList(mine.Select(h => (h.Path, h.Status))) + ".",
                "GET each allowlisted path on the same public address, redirects disabled, body capped at 8 KB.",
                "A custom backup name is not found this way. Other HTML responses, including HTML 404 pages that still return 200, are not counted as leaks, because Rampart cannot tell a real page from a friendly error page by the body alone.");
        }

        var rows = mine.Select(h => (h.Path, h.Status)).ToArray();
        if (mine.Length == 0 || mine.All(h => h.Status is null))
        {
            return new Finding(
                "Private files",
                FindingState.Incomplete,
                "Rampart could not confirm any private-file path. None of the requests completed"
                    + (mine.Length == 0 ? ". " : ": " + PathAnswer.StatusList(rows) + ". ")
                    + PathAnswer.TryAgain,
                "GET each allowlisted path on the same public address, redirects disabled, body capped at 8 KB.",
                "A timeout is not proof a file is present or absent.");
        }

        if (PathAnswer.AnyUnclear(rows))
        {
            return new Finding(
                "Private files",
                FindingState.Incomplete,
                "No path that answered returned a non-HTML 200 body or a phpinfo or server status page, but "
                    + PathAnswer.CouldNotConfirm("every private-file path", rows),
                "GET each allowlisted path on the same public address, redirects disabled, body capped at 8 KB.",
                PathAnswer.UnclearCaveat);
        }

        return new Finding(
            "Private files",
            FindingState.Present,
            "No path returned a non-HTML 200 body or a phpinfo or server status page: " + PathAnswer.StatusList(rows) + ".",
            "GET each allowlisted path on the same public address, redirects disabled, body capped at 8 KB.",
            PathAnswer.AnyRefused(rows)
                ? "A 401 or 403 is a refusal, not proof the file is absent, but it was not served to a signed-out visitor. A custom backup filename is not found this way."
                : "A custom backup filename is not found this way.");
    }

    public static bool LooksLeaked(FileHit hit)
    {
        if (hit.Status != 200 || string.IsNullOrWhiteSpace(hit.Body)) return false;
        var body = hit.Body.TrimStart();
        if (!body.StartsWith("<", StringComparison.Ordinal)) return true;
        return LooksLikePhpInfo(body) || LooksLikeApacheStatus(body);
    }

    /// <summary>
    /// Real phpinfo() output: its own title ("phpinfo()" or "PHP 8.3.6 - phpinfo()") plus the
    /// "PHP Version" heading and its e/v table cells. An article or soft 404 that only names
    /// phpinfo in prose has none of that structure.
    /// </summary>
    internal static bool LooksLikePhpInfo(string body) =>
        PhpInfoTitle.IsMatch(body)
        && body.Contains("PHP Version", StringComparison.Ordinal)
        && body.Contains("<td class=\"e\">", StringComparison.Ordinal);

    /// <summary>Apache mod_status: its fixed title plus the "Apache Server Status for" heading and the "Server Version:" line.</summary>
    internal static bool LooksLikeApacheStatus(string body) =>
        body.Contains("<title>Apache Status</title>", StringComparison.Ordinal)
        && body.Contains("<h1>Apache Server Status for ", StringComparison.Ordinal)
        && body.Contains("Server Version:", StringComparison.Ordinal);

    private static readonly System.Text.RegularExpressions.Regex PhpInfoTitle = new(
        @"<title>\s*(PHP\s+\d[\w.+~-]*\s+-\s+)?phpinfo\(\)\s*</title>",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(100));
}

public sealed record FileHit(string Path, int? Status, string? Body, string? Location = null);
