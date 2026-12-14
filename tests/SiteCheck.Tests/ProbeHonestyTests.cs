// CODEMAP FILE: tests/SiteCheck.Tests/ProbeHonestyTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
// Role: Locks the rule that a path is only called absent when it answered a definite 404 or 410 (or was refused with 401 or 403). No answer, 429, 5xx and other statuses are Incomplete.
// Called by: dotnet test.
// Calls: PathAnswer, LoginSurface, ExposedSurface, PeopleSoftSurface, Checker public-file findings.
// Invariants: A timeout, a rate limit or a server error is never worded as "not published" or "expected".
// Sisters: Bastion (bastion-hardening) hardens the local Windows PC. bastion-web is the public storefront and hosts /rampart plus the GitHub asset redirect. oli-web-kits client brochures should already 404 the probe paths this checker GETs.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using SiteCheck.Core;

namespace SiteCheck.Tests;

public class ProbeHonestyTests
{
    private static LoginHit Hit(string path, int? status) =>
        new(path, status, null, null, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase), Array.Empty<string>());

    private static string Shown(int? status) => status is null ? "no answer" : "HTTP " + status;

    public static TheoryData<int?> Definite => new() { 404, 410, 403, 401 };
    public static TheoryData<int?> Unclear => new() { 429, 500, 503, null, 400 };

    [Theory]
    [InlineData(404, PathAnswerKind.NotFound)]
    [InlineData(410, PathAnswerKind.NotFound)]
    [InlineData(403, PathAnswerKind.Refused)]
    [InlineData(401, PathAnswerKind.Refused)]
    [InlineData(429, PathAnswerKind.Unclear)]
    [InlineData(500, PathAnswerKind.Unclear)]
    [InlineData(503, PathAnswerKind.Unclear)]
    [InlineData(null, PathAnswerKind.Unclear)]
    [InlineData(400, PathAnswerKind.Unclear)]
    [InlineData(200, PathAnswerKind.Served)]
    [InlineData(302, PathAnswerKind.Served)]
    public void Classify_names_each_status(int? status, PathAnswerKind expected)
    {
        Assert.Equal(expected, PathAnswer.Classify(status));
    }

    [Theory]
    [MemberData(nameof(Definite))]
    public void Admin_definite_answer_is_present_and_lists_each_path(int? status)
    {
        var hits = LoginSurface.AdminPaths.Select(p => Hit(p, status)).ToArray();
        var f = LoginSurface.AdminSummary(hits);
        Assert.Equal(FindingState.Present, f.State);
        foreach (var p in LoginSurface.AdminPaths)
            Assert.Contains(p + " " + Shown(status), f.Observation);
        if (status is 401 or 403)
        {
            Assert.Contains("refused or not found", f.Observation);
            Assert.DoesNotContain("not published", f.Observation);
        }
        else
        {
            Assert.Contains("not found", f.Observation);
        }
    }

    [Theory]
    [MemberData(nameof(Unclear))]
    public void Admin_without_a_definite_answer_is_incomplete(int? status)
    {
        var hits = LoginSurface.AdminPaths.Select(p => Hit(p, status)).ToArray();
        var f = LoginSurface.AdminSummary(hits);
        Assert.Equal(FindingState.Incomplete, f.State);
        Assert.DoesNotContain("not published", f.Observation);
        Assert.DoesNotContain("not found", f.Observation);
        Assert.Contains("could not confirm", f.Observation);
        Assert.Contains("again later", f.Observation);
        foreach (var p in LoginSurface.AdminPaths)
            Assert.Contains(p + " " + Shown(status), f.Observation);
    }

    [Fact]
    public void Admin_one_timeout_among_404s_is_incomplete_and_names_the_path()
    {
        var hits = new[] { Hit("/wp-admin/", 404), Hit("/admin", null) };
        var f = LoginSurface.AdminSummary(hits);
        Assert.Equal(FindingState.Incomplete, f.State);
        Assert.Contains("/admin (no answer", f.Observation);
        Assert.Contains("/wp-admin/ HTTP 404", f.Observation);
        Assert.DoesNotContain("not published", f.Observation);
    }

    [Theory]
    [MemberData(nameof(Definite))]
    public void Sign_in_definite_answer_is_present_and_lists_each_path(int? status)
    {
        var hits = LoginSurface.Paths.Select(p => Hit(p, status)).ToArray();
        var f = LoginSurface.Summary(hits);
        Assert.Equal(FindingState.Present, f.State);
        foreach (var p in LoginSurface.AccountPaths)
            Assert.Contains(p + " " + Shown(status), f.Observation);
        if (status is 401 or 403)
            Assert.Contains("refused or not found", f.Observation);
    }

    [Theory]
    [MemberData(nameof(Unclear))]
    public void Sign_in_without_a_definite_answer_is_incomplete(int? status)
    {
        var hits = LoginSurface.Paths.Select(p => Hit(p, status)).ToArray();
        foreach (var wordpress in new[] { false, true })
        {
            var f = LoginSurface.Summary(hits, wordpress);
            Assert.Equal(FindingState.Incomplete, f.State);
            Assert.DoesNotContain("expected on a hostname with no public accounts", f.Observation);
            Assert.Contains("could not confirm", f.Observation);
            Assert.Contains("again later", f.Observation);
            Assert.Contains("/login " + Shown(status), f.Observation);
        }
    }

    [Fact]
    public void Sign_in_with_a_live_path_still_names_paths_it_could_not_confirm()
    {
        var hits = new[] { Hit("/login", 200), Hit("/signin", 503) };
        var f = LoginSurface.Summary(hits);
        Assert.Equal(FindingState.Present, f.State);
        Assert.Contains("/login HTTP 200", f.Observation);
        Assert.Contains("/signin (HTTP 503", f.Observation);
    }

    [Theory]
    [MemberData(nameof(Definite))]
    public void Private_files_definite_answer_is_present_and_lists_each_path(int? status)
    {
        var hits = ExposedSurface.Paths.Select(p => new FileHit(p, status, "")).ToArray();
        var f = ExposedSurface.Summary(hits);
        Assert.Equal(FindingState.Present, f.State);
        foreach (var p in ExposedSurface.Paths)
            Assert.Contains(p + " " + Shown(status), f.Observation);
    }

    [Theory]
    [MemberData(nameof(Unclear))]
    public void Private_files_without_a_definite_answer_are_incomplete(int? status)
    {
        var hits = ExposedSurface.Paths.Select(p => new FileHit(p, status, "")).ToArray();
        var f = ExposedSurface.Summary(hits);
        Assert.Equal(FindingState.Incomplete, f.State);
        Assert.Contains("could not confirm", f.Observation);
        Assert.Contains("again later", f.Observation);
    }

    [Fact]
    public void Private_files_one_server_error_among_404s_is_incomplete()
    {
        var hits = ExposedSurface.Paths.Select(p => new FileHit(p, p == "/.env" ? 502 : 404, "")).ToArray();
        var f = ExposedSurface.Summary(hits);
        Assert.Equal(FindingState.Incomplete, f.State);
        Assert.Contains("/.env (HTTP 502, a server error", f.Observation);
        Assert.Contains("/.git/HEAD HTTP 404", f.Observation);
    }

    [Theory]
    [MemberData(nameof(Unclear))]
    public void PeopleSoft_without_a_definite_answer_is_incomplete(int? status)
    {
        var hits = PeopleSoftSurface.Paths.Select(p => new FileHit(p, status, "")).ToArray();
        var f = PeopleSoftSurface.Summary(hits, "<html>North Shore IT</html>", Array.Empty<string>());
        Assert.Equal(FindingState.Incomplete, f.State);
        Assert.Contains("could not confirm", f.Observation);
    }

    [Theory]
    [MemberData(nameof(Definite))]
    public void PeopleSoft_definite_answer_is_present(int? status)
    {
        var hits = PeopleSoftSurface.Paths.Select(p => new FileHit(p, status, "")).ToArray();
        var f = PeopleSoftSurface.Summary(hits, "<html>North Shore IT</html>", Array.Empty<string>());
        Assert.Equal(FindingState.Present, f.State);
        Assert.Contains("/psp/ " + Shown(status), f.Observation);
    }

    [Theory]
    [InlineData(429)]
    [InlineData(500)]
    [InlineData(503)]
    [InlineData(400)]
    public void Public_files_with_an_unclear_status_are_incomplete(int status)
    {
        var r = new Checker.HttpResult(status, new Dictionary<string, string>(), "Read /x", "");
        foreach (var f in new[]
                 {
                     Checker.PublicFileFinding("security.txt", r, "m"),
                     Checker.MtaStsFileFinding(r),
                     Checker.ChangePasswordFinding(r)
                 })
        {
            Assert.Equal(FindingState.Incomplete, f.State);
            Assert.Contains("HTTP " + status, f.Observation);
            Assert.Contains("again later", f.Observation);
        }
    }

    [Theory]
    [InlineData(404)]
    [InlineData(410)]
    [InlineData(403)]
    [InlineData(401)]
    public void Public_files_with_a_definite_status_are_not_found(int status)
    {
        var r = new Checker.HttpResult(status, new Dictionary<string, string>(), "", "");
        // Round 8: a 401 or 403 on security.txt is a refusal of a file meant for everyone (Needs attention); 404 and 410 stay Not found.
        Assert.Equal(status is 401 or 403 ? FindingState.Attention : FindingState.NotFound, Checker.PublicFileFinding("security.txt", r, "m").State);
        Assert.Equal(FindingState.NotFound, Checker.MtaStsFileFinding(r).State);
        Assert.Equal(FindingState.NotFound, Checker.ChangePasswordFinding(r).State);
    }
}
