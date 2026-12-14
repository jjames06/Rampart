// CODEMAP FILE: tests/SiteCheck.Tests/ProbeHonestyRound8Tests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
// Role: Locks the review round 8 honesty fixes: change-password and the RFC files say what each status means (refused, redirect, RFC rules), every sign-in and admin path is listed even when some answered, an admin page that answered is not called a login wall, phpinfo and server status pages are caught, and Copy button names stay unique when cards share a title.
// Called by: dotnet test.
// Calls: Checker public-file findings, FixGuides.Ensure, LoginSurface, ExposedSurface, FindingGuide, PathAnswer.
// Invariants: No network.
// Sisters: Bastion (bastion-hardening) hardens the local Windows PC. bastion-web is the public storefront and hosts /rampart plus the GitHub asset redirect. oli-web-kits client brochures should already 404 the probe paths this checker GETs.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using SiteCheck.Core;

namespace SiteCheck.Tests;

public class ProbeHonestyRound8Tests
{
    private static Checker.HttpResult R(int status, string body = "", string? location = null)
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (location != null) headers["location"] = location;
        return new Checker.HttpResult(status, headers, "Read /x", body, location);
    }

    private static LoginHit Hit(string path, int? status, string? body = null, string? location = null) =>
        new(path, status, location, body, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase), Array.Empty<string>());

    private static readonly EdgeProfile Origin = new(EdgeKind.Origin, "Origin", false, false, false);

    [Theory]
    [InlineData(401)]
    [InlineData(403)]
    public void Change_password_refused_says_refused_or_not_found(int status)
    {
        var f = Checker.ChangePasswordFinding(R(status));
        Assert.Equal(FindingState.NotFound, f.State);
        Assert.Contains("refused or not found (HTTP " + status + ")", f.Observation);
        Assert.DoesNotContain("was not found", f.Observation);
    }

    [Theory]
    [InlineData(404)]
    [InlineData(410)]
    public void Change_password_404_or_410_says_not_found(int status)
    {
        var f = Checker.ChangePasswordFinding(R(status));
        Assert.Equal(FindingState.NotFound, f.State);
        Assert.Contains("was not found (HTTP " + status + ")", f.Observation);
    }

    [Theory]
    [InlineData(301)]
    [InlineData(302)]
    [InlineData(308)]
    public void A_redirected_security_txt_is_not_called_missing_and_names_where_it_points(int status)
    {
        var f = Checker.PublicFileFinding("security.txt", R(status, location: "https://example.com/security.txt"), "m");
        Assert.Equal(FindingState.Incomplete, f.State);
        Assert.Contains("HTTP " + status, f.Observation);
        Assert.Contains("https://example.com/security.txt", f.Observation);
        Assert.Contains("does not follow redirects", f.Observation);
        Assert.Contains("RFC 9116", f.Observation);
        var steps = FixGuides.Ensure(new[] { f }, Array.Empty<NextStep>(), "example.com", Origin, false, false, false, false);
        var step = Assert.Single(steps, s => s.Related == "security.txt");
        Assert.Contains(step.Lines!, l => l.Text.Contains("Location", StringComparison.Ordinal));
        Assert.DoesNotContain(step.Lines!, l => l.Text.Contains("network step did not finish", StringComparison.Ordinal));
    }

    [Fact]
    public void A_redirected_robots_txt_cites_RFC_9309()
    {
        var f = Checker.PublicFileFinding("robots.txt", R(301, location: "https://www.example.com/robots.txt"), "m");
        Assert.Equal(FindingState.Incomplete, f.State);
        Assert.Contains("RFC 9309", f.Observation);
        Assert.Contains("https://www.example.com/robots.txt", f.Observation);
    }

    [Theory]
    [InlineData("security.txt", 401)]
    [InlineData("security.txt", 403)]
    [InlineData("robots.txt", 401)]
    [InlineData("robots.txt", 403)]
    public void A_refused_public_file_needs_attention_and_says_refused(string title, int status)
    {
        var f = Checker.PublicFileFinding(title, R(status), "m");
        Assert.Equal(FindingState.Attention, f.State);
        Assert.Contains("refused", f.Observation);
        Assert.Contains("HTTP " + status, f.Observation);
        var steps = FixGuides.Ensure(new[] { f }, Array.Empty<NextStep>(), "example.com", Origin, false, false, false, false);
        var step = Assert.Single(steps, s => s.Related == title);
        Assert.Contains(step.Lines!, l => l.Text.Contains("401 or 403", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("security.txt", 404)]
    [InlineData("security.txt", 410)]
    [InlineData("robots.txt", 404)]
    public void A_missing_public_file_stays_not_found(string title, int status)
    {
        Assert.Equal(FindingState.NotFound, Checker.PublicFileFinding(title, R(status), "m").State);
    }

    [Fact]
    public void A_server_error_on_robots_txt_says_what_crawlers_do()
    {
        var f = Checker.PublicFileFinding("robots.txt", R(503), "m");
        Assert.Equal(FindingState.Incomplete, f.State);
        Assert.Contains("RFC 9309", f.Observation);
    }

    [Theory]
    [InlineData(301)]
    [InlineData(302)]
    public void A_redirected_mta_sts_policy_is_not_found_and_says_why(int status)
    {
        var f = Checker.MtaStsFileFinding(R(status, location: "https://elsewhere.example/mta-sts.txt"));
        Assert.Equal(FindingState.NotFound, f.State);
        Assert.Contains("RFC 8461", f.Observation);
        Assert.Contains("must not follow", f.Observation);
    }

    [Theory]
    [InlineData(401)]
    [InlineData(403)]
    public void A_refused_mta_sts_policy_says_refused_or_not_found(int status)
    {
        var f = Checker.MtaStsFileFinding(R(status));
        Assert.Equal(FindingState.NotFound, f.State);
        Assert.Contains("refused or not found", f.Observation);
    }

    [Fact]
    public void Sign_in_with_a_live_path_lists_every_path_it_asked_for()
    {
        var hits = LoginSurface.Paths.Select(p => p == "/login" ? Hit(p, 200, "<html/>") : Hit(p, 404)).ToArray();
        var f = LoginSurface.Summary(hits);
        foreach (var p in LoginSurface.AccountPaths)
            Assert.Contains(p + " HTTP " + (p == "/login" ? 200 : 404), f.Observation);
    }

    [Fact]
    public void Admin_with_a_live_path_lists_every_path_and_does_not_call_a_page_a_login_wall()
    {
        var hits = new[] { Hit("/wp-admin/", 404), Hit("/admin", 200, "<html><h1>Page not found</h1></html>") };
        var f = LoginSurface.AdminSummary(hits);
        Assert.Equal(FindingState.Present, f.State);
        Assert.Contains("/wp-admin/ HTTP 404", f.Observation);
        Assert.Contains("/admin HTTP 200", f.Observation);
        Assert.DoesNotContain("login wall", f.Observation);
        Assert.Contains("did not see dashboard markup", f.Observation);
    }

    [Fact]
    public void Admin_redirect_is_reported_as_a_redirect_that_was_not_followed()
    {
        var hits = new[] { Hit("/wp-admin/", 302, location: "https://example.com/wp-login.php"), Hit("/admin", 404) };
        var f = LoginSurface.AdminSummary(hits);
        Assert.Contains("/wp-admin/ HTTP 302", f.Observation);
        Assert.Contains("https://example.com/wp-login.php", f.Observation);
        Assert.Contains("not followed", f.Observation);
    }

    [Fact]
    public void Unclear_caveat_names_every_kind_of_unclear_answer()
    {
        Assert.Contains("429", PathAnswer.UnclearCaveat);
        Assert.Contains("5xx", PathAnswer.UnclearCaveat);
        Assert.Contains("unexpected", PathAnswer.UnclearCaveat);
    }

    private const string PhpInfo = """
        <!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "DTD/xhtml1-transitional.dtd">
        <html xmlns="http://www.w3.org/1999/xhtml"><head>
        <style type="text/css">body {background-color: #fff; color: #222;}</style>
        <title>PHP 8.3.6 - phpinfo()</title><meta name="ROBOTS" content="NOINDEX,NOFOLLOW,NOARCHIVE" /></head>
        <body><div class="center">
        <table><tr class="h"><td><h1 class="p">PHP Version 8.3.6</h1></td></tr></table>
        <table>
        <tr><td class="e">System </td><td class="v">Linux web1 6.8.0 #1 SMP x86_64 </td></tr>
        <tr><td class="e">Server API </td><td class="v">FPM/FastCGI </td></tr>
        <tr><td class="e">Configuration File (php.ini) Path </td><td class="v">/etc/php/8.3/fpm </td></tr>
        </table>
        """;

    private const string ApacheStatus = """
        <!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">
        <html><head>
        <title>Apache Status</title>
        </head><body>
        <h1>Apache Server Status for example.com (via 10.0.0.5)</h1>
        <dl><dt>Server Version: Apache/2.4.58 (Ubuntu)</dt>
        <dt>Server MPM: event</dt>
        <dt>Current Time: Monday, 14-Dec-2026 22:10:00 UTC</dt>
        <dt>Server uptime:  3 days 4 hours 12 minutes</dt>
        <dt>12 requests currently being processed, 38 idle workers</dt></dl>
        """;

    private const string NginxStatus = "Active connections: 2 \nserver accepts handled requests\n 101 101 230 \nReading: 0 Writing: 1 Waiting: 1 \n";

    [Theory]
    [InlineData("/phpinfo.php", PhpInfo)]
    [InlineData("/server-status", ApacheStatus)]
    [InlineData("/server-status", NginxStatus)]
    public void Real_phpinfo_and_server_status_pages_need_attention(string path, string body)
    {
        var hit = new FileHit(path, 200, body);
        Assert.True(ExposedSurface.LooksLeaked(hit));
        var f = ExposedSurface.Summary(ExposedSurface.Paths.Select(p => p == path ? hit : new FileHit(p, 404, "")).ToArray());
        Assert.Equal(FindingState.Attention, f.State);
        Assert.Contains(path + " HTTP 200", f.Observation);
    }

    [Theory]
    [InlineData("<html><head><title>Page not found</title></head><body><h1>404</h1><p>/phpinfo.php was not found on this server.</p></body></html>")]
    [InlineData("<html><body><article><h2>Why you should delete phpinfo()</h2><p>The page shows PHP Version and the Configuration File (php.ini) Path.</p></article></body></html>")]
    [InlineData("<html><body><h1>Not found</h1><p>server-status is not available. Apache Status pages are disabled.</p></body></html>")]
    [InlineData("<html><body><p>Our blog: reading Apache Server Status for beginners.</p></body></html>")]
    public void Soft_404_and_articles_about_those_pages_are_not_leaks(string body)
    {
        Assert.False(ExposedSurface.LooksLeaked(new FileHit("/phpinfo.php", 200, body)));
        Assert.False(ExposedSurface.LooksLeaked(new FileHit("/server-status", 200, body)));
    }

    [Fact]
    public void Private_files_wording_says_only_what_was_checked()
    {
        var hits = ExposedSurface.Paths.Select(p => new FileHit(p, p == "/.env" ? null : 404, "")).ToArray();
        var f = ExposedSurface.Summary(hits);
        Assert.DoesNotContain("No private file was served", f.Observation);
        Assert.Contains("non-HTML 200 body", f.Observation);
    }

    [Fact]
    public void Copy_name_has_no_trailing_colon_when_the_line_has_no_text()
    {
        Assert.Equal("Copy fix line 3 for Sign-in pages", FindingGuide.CopyName("Sign-in pages", 3, new FixLine("", "x")));
        Assert.Equal("Copy fix line 3 for Sign-in pages", FindingGuide.CopyName("Sign-in pages", 3, new FixLine("  :  ", "x")));
    }

    [Fact]
    public void Copy_names_stay_unique_when_two_cards_share_a_title()
    {
        var line = new FixLine("Change that Location to https://.", "https://example.com/login");
        var a = FindingGuide.CopyName("Sign-in redirect", 1, line, 1);
        var b = FindingGuide.CopyName("Sign-in redirect", 1, line, 2);
        Assert.NotEqual(a, b);
        Assert.Equal("Copy fix line 1 for Sign-in redirect, card 2: Change that Location to https://.", b);
        Assert.Equal("Copy fix line 1 for Sign-in redirect: Change that Location to https://.", FindingGuide.CopyName("Sign-in redirect", 1, line));
    }

    [Fact]
    public void Changelog_makes_no_screen_reader_claim_that_was_not_heard()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SiteCheck.sln"))) dir = dir.Parent;
        var text = File.ReadAllText(Path.Combine(dir!.FullName, "CHANGELOG.md"));
        var start = text.IndexOf("## 1.9.4", StringComparison.Ordinal);
        var end = text.IndexOf("## 1.9.3", StringComparison.Ordinal);
        var section = text[start..end];
        Assert.DoesNotContain("with a screen reader, and", section);
        Assert.DoesNotContain("marked for screen readers to announce", section);
        Assert.DoesNotContain("screen readers now name", section);
        Assert.DoesNotContain("polite announcement for screen readers", section);
        Assert.DoesNotContain("its own name for screen readers", section);
        Assert.DoesNotContain("Each of these cards now lists what every address answered", section);
    }
}
