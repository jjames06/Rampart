// CODEMAP FILE: tests/SiteCheck.Tests/ProbeHonestyRound9Tests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
// Role: Locks the review round 9 fixes: phpinfo pages are caught from markers in the first 2 KB (April 1 logo case) and lookalikes are not; robots.txt 4xx and security.txt 401 or 403 are Not found with honest wording; the RFC 9309 redirect rule is quoted; a security.txt that is an HTML page or has no Contact line is not a valid file; the Private files wording names what Rampart recognises; the changelog makes no "always carry" claim.
// Called by: dotnet test.
// Calls: Checker.PublicFileFinding, FixGuides.Ensure, ExposedSurface. Reads tests/SiteCheck.Tests/Samples/path-bodies (reviewer samples of real phpinfo, mod_status and lookalike pages).
// Invariants: No network.
// Sisters: Bastion (bastion-hardening) hardens the local Windows PC. bastion-web is the public storefront and hosts /rampart plus the GitHub asset redirect. oli-web-kits client brochures should already 404 the probe paths this checker GETs.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using SiteCheck.Core;

namespace SiteCheck.Tests;

public class ProbeHonestyRound9Tests
{
    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SiteCheck.sln"))) dir = dir.Parent;
        return dir!.FullName;
    }

    /// <summary>A sample body as the server sent it (LF line ends, whatever the checkout uses), cut to the 8 KB cap the private-file probe uses.</summary>
    private static string Sample(string name)
    {
        var text = File.ReadAllText(Path.Combine(RepoRoot(), "tests", "SiteCheck.Tests", "Samples", "path-bodies", name)).Replace("\r\n", "\n");
        return text.Length > 8 * 1024 ? text[..(8 * 1024)] : text;
    }

    private static Checker.HttpResult R(int status, string body = "", string? location = null)
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (location != null) headers["location"] = location;
        return new Checker.HttpResult(status, headers, "Read /x", body, location);
    }

    private static readonly EdgeProfile Origin = new(EdgeKind.Origin, "Origin", false, false, false);

    [Theory]
    [InlineData("php-5.4.txt")]
    [InlineData("php-5.6.txt")]
    [InlineData("php-7.4.txt")]
    [InlineData("php-8.3.txt")]
    [InlineData("php-8.3-april1.txt")]
    [InlineData("php-8.5.txt")]
    public void Real_phpinfo_pages_are_caught_within_the_8_KB_cap(string sample)
    {
        Assert.True(ExposedSurface.LooksLeaked(new FileHit("/phpinfo.php", 200, Sample(sample))), sample);
    }

    [Theory]
    [InlineData("status-apache22.txt")]
    [InlineData("status-apache24.txt")]
    public void Real_apache_status_pages_are_caught(string sample)
    {
        Assert.True(ExposedSurface.LooksLeaked(new FileHit("/server-status", 200, Sample(sample))), sample);
    }

    [Theory]
    [InlineData("fp-article-escaped.txt")]
    [InlineData("fp-article-quoting.txt")]
    [InlineData("fp-docs-status.txt")]
    [InlineData("fp-soft404-titled.txt")]
    [InlineData("status-custom.txt")]
    public void Lookalikes_and_custom_pages_are_not_flagged(string sample)
    {
        Assert.False(ExposedSurface.LooksLeaked(new FileHit("/phpinfo.php", 200, Sample(sample))), sample);
        Assert.False(ExposedSurface.LooksLeaked(new FileHit("/server-status", 200, Sample(sample))), sample);
    }

    [Fact]
    public void A_title_and_robots_tag_without_the_phpinfo_style_rule_is_not_enough()
    {
        const string body = "<html><head><title>phpinfo()</title><meta name=\"ROBOTS\" content=\"NOINDEX,NOFOLLOW,NOARCHIVE\" /></head><body><h1>Not found</h1></body></html>";
        Assert.False(ExposedSurface.LooksLeaked(new FileHit("/phpinfo.php", 200, body)));
    }

    [Theory]
    [InlineData(400)]
    [InlineData(401)]
    [InlineData(403)]
    [InlineData(405)]
    [InlineData(451)]
    public void Robots_txt_4xx_is_not_found_because_RFC_9309_treats_it_as_unavailable(int status)
    {
        var f = Checker.PublicFileFinding("robots.txt", R(status), "m");
        Assert.Equal(FindingState.NotFound, f.State);
        Assert.Contains("HTTP " + status, f.Observation);
        Assert.Contains("RFC 9309", f.Observation);
        Assert.Contains("unavailable", f.Observation);
        if (status is 401 or 403) Assert.Contains("refused", f.Observation);
    }

    [Fact]
    public void Robots_txt_429_stays_could_not_complete()
    {
        Assert.Equal(FindingState.Incomplete, Checker.PublicFileFinding("robots.txt", R(429), "m").State);
    }

    [Theory]
    [InlineData(401)]
    [InlineData(403)]
    public void Security_txt_refused_is_not_found_and_says_refused_or_not_found(int status)
    {
        var f = Checker.PublicFileFinding("security.txt", R(status), "m");
        Assert.Equal(FindingState.NotFound, f.State);
        Assert.Contains("refused or not found (HTTP " + status + ")", f.Observation);
        var steps = FixGuides.Ensure(new[] { f }, Array.Empty<NextStep>(), "example.com", Origin, false, false, false, false);
        var step = Assert.Single(steps, s => s.Related == "security.txt");
        Assert.Contains(step.Lines!, l => l.Text.Contains("401 or 403", StringComparison.Ordinal));
    }

    [Fact]
    public void Robots_txt_redirect_quotes_RFC_9309_exactly()
    {
        var f = Checker.PublicFileFinding("robots.txt", R(301, location: "https://example.com/r.txt"), "m");
        Assert.Contains("\"SHOULD follow at least five consecutive redirects\"", f.Observation);
        Assert.DoesNotContain("up to five", f.Observation);
    }

    [Fact]
    public void A_304_is_not_treated_as_a_redirect()
    {
        var f = Checker.PublicFileFinding("security.txt", R(304), "m");
        Assert.Equal(FindingState.Incomplete, f.State);
        Assert.DoesNotContain("does not follow redirects", f.Observation);
    }

    [Theory]
    [InlineData("<!DOCTYPE html><html><head><title>Shop</title></head><body><div id=\"app\"></div></body></html>", "an HTML page")]
    [InlineData("  <html><body>Contact: mailto:a@example.com</body></html>", "an HTML page")]
    [InlineData("Expires: 2027-12-31T00:00:00Z\nPreferred-Languages: en\n", "no Contact")]
    public void A_security_txt_that_is_not_a_valid_file_is_not_present(string body, string says)
    {
        var f = Checker.PublicFileFinding("security.txt", R(200, body), "m");
        Assert.Equal(FindingState.NotFound, f.State);
        Assert.Contains(says, f.Observation);
        Assert.Contains("RFC 9116", f.Observation);
    }

    [Fact]
    public void A_valid_security_txt_is_present()
    {
        var f = Checker.PublicFileFinding("security.txt", R(200, "Contact: mailto:security@example.com\nExpires: 2027-12-31T00:00:00Z\n"), "m");
        Assert.Equal(FindingState.Present, f.State);
    }

    [Fact]
    public void Private_files_wording_names_what_Rampart_recognises()
    {
        var present = ExposedSurface.Summary(ExposedSurface.Paths.Select(p => new FileHit(p, 404, "")).ToArray());
        Assert.Contains("a page Rampart recognises as phpinfo() or Apache server-status output", present.Observation);
        var unclear = ExposedSurface.Summary(ExposedSurface.Paths.Select(p => new FileHit(p, p == "/.env" ? 503 : 404, "")).ToArray());
        Assert.Equal(FindingState.Incomplete, unclear.State);
        Assert.Contains("a page Rampart recognises as phpinfo() or Apache server-status output", unclear.Observation);
    }

    [Fact]
    public void Admin_soft_404_card_says_no_dashboard_markup_was_seen()
    {
        var hits = new[]
        {
            new LoginHit("/wp-admin/", 200, null, "<html><h1>Page not found</h1></html>", new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase), Array.Empty<string>()),
            new LoginHit("/admin", 404, null, null, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase), Array.Empty<string>())
        };
        var f = LoginSurface.AdminSummary(hits);
        Assert.Equal(FindingState.Present, f.State);
        Assert.Contains("did not see dashboard markup", f.Observation);
    }

    [Fact]
    public void Changelog_does_not_claim_the_markers_are_always_there()
    {
        var text = File.ReadAllText(Path.Combine(RepoRoot(), "CHANGELOG.md"));
        var section = text[text.IndexOf("## 1.9.4", StringComparison.Ordinal)..text.IndexOf("## 1.9.3", StringComparison.Ordinal)];
        Assert.DoesNotContain("always carry", section);
        Assert.DoesNotContain("refused or not found when it answered 401 or 403. A security.txt or robots.txt that answers 401 or 403 is now Needs attention", section);
        Assert.DoesNotContain("is now Needs attention, because these files are meant for anyone", section);
    }
}
