// CODEMAP FILE: tests/SiteCheck.Tests/VersionPinTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.5
// Role: Locks the public version so every place it lives says the same number: the User-Agent, the three app projects, both Windows manifests, the iOS Info.plist, README and the newest CHANGELOG heading.
// Called by: dotnet test.
// Calls: Checker.UserAgent, and reads repository files (no network).
// Invariants: Bump all of these together in a numbered release. The newest numbered CHANGELOG entry must be the version being built (an "Unreleased" section above it is fine).
// Sisters: bastion-web src/components/rampart-whats-new.tsx shows the same version on the website.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using System.Text.RegularExpressions;
using SiteCheck.Core;

namespace SiteCheck.Tests;

public class VersionPinTests
{
    private static string Root()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SiteCheck.sln"))) dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }

    private static string Read(string relative) => File.ReadAllText(Path.Combine(Root(), relative));

    private static string Version() => Checker.UserAgent["operation-locked-in-rampart/".Length..];

    [Fact]
    public void User_agent_has_a_plain_three_part_version()
    {
        Assert.StartsWith("operation-locked-in-rampart/", Checker.UserAgent, StringComparison.Ordinal);
        Assert.Matches(@"^\d+\.\d+\.\d+$", Version());
    }

    [Theory]
    [InlineData("src/SiteCheck.App/SiteCheck.App.csproj")]
    [InlineData("src/SiteCheck.Desktop/SiteCheck.Desktop.csproj")]
    public void Desktop_projects_carry_the_same_version(string project)
    {
        var v = Version();
        var text = Read(project);
        Assert.Contains($"<Version>{v}</Version>", text, StringComparison.Ordinal);
        Assert.Contains($"<InformationalVersion>{v}</InformationalVersion>", text, StringComparison.Ordinal);
        Assert.Contains($"<AssemblyVersion>{v}.0</AssemblyVersion>", text, StringComparison.Ordinal);
        Assert.Contains($"<FileVersion>{v}.0</FileVersion>", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Phone_project_and_manifests_carry_the_same_version()
    {
        var v = Version();
        var maui = Read("src/SiteCheck.Maui/SiteCheck.Maui.csproj");
        Assert.Contains($"<ApplicationDisplayVersion>{v}</ApplicationDisplayVersion>", maui, StringComparison.Ordinal);
        Assert.Contains($"<Version>{v}</Version>", maui, StringComparison.Ordinal);
        Assert.Contains($"<string>{v}</string>", Read("src/SiteCheck.Maui/Platforms/iOS/Info.plist"), StringComparison.Ordinal);
        Assert.Contains($"version=\"{v}.0\"", Read("src/SiteCheck.App/app.manifest"), StringComparison.Ordinal);
        Assert.Contains($"version=\"{v}.0\"", Read("src/SiteCheck.Desktop/app.manifest"), StringComparison.Ordinal);
    }

    [Fact]
    public void Readme_and_newest_changelog_entry_name_the_same_version()
    {
        var v = Version();
        Assert.Contains($"Version **{v}**", Read("README.md"), StringComparison.Ordinal);
        var first = Regex.Match(Read("CHANGELOG.md"), @"^## (\d\S*)", RegexOptions.Multiline);
        Assert.True(first.Success, "CHANGELOG.md has no version heading.");
        Assert.Equal(v, first.Groups[1].Value);
    }

    [Fact]
    public void Release_build_runs_only_from_a_tag_that_matches_the_project_version()
    {
        // A release build from a branch, or from a tag that names another version, must stop before publishing anything.
        var yml = Read(".github/workflows/release-build.yml");
        var guard = yml.IndexOf("name: Release tag guard", StringComparison.Ordinal);
        var publish = yml.IndexOf("./tools/publish.ps1", StringComparison.Ordinal);
        Assert.True(guard >= 0, "release-build.yml has no tag guard step");
        Assert.True(guard < publish, "the tag guard must run before tools/publish.ps1");
        var step = yml[guard..publish];
        Assert.Contains("github.ref_type", step, StringComparison.Ordinal);
        Assert.Contains("github.ref_name", step, StringComparison.Ordinal);
        Assert.Contains("src/SiteCheck.App/SiteCheck.App.csproj", step, StringComparison.Ordinal);
        Assert.Contains("throw", step, StringComparison.Ordinal);
        // Values reach the script through env, never pasted into the script text.
        var run = step.IndexOf("run: |", StringComparison.Ordinal);
        Assert.True(run >= 0, "the tag guard has no run block");
        Assert.DoesNotContain("${{", step[run..], StringComparison.Ordinal);
        // Tag names are case-sensitive in git: V1.9.4 is not v1.9.4. PowerShell -ceq and -cne
        // compare by culture, which ignores invisible characters (a soft hyphen, a zero-width
        // space or joiner), so a tag such as "v1.9.4" plus U+00AD matched. Ordinal compare, and
        // a plain ASCII vX.Y.Z shape first.
        Assert.Contains("[string]::Equals($env:REF_NAME, \"v$version\", [StringComparison]::Ordinal)", step, StringComparison.Ordinal);
        Assert.Contains("$env:REF_NAME -cnotmatch '^v[0-9]+\\.[0-9]+\\.[0-9]+\\z'", step, StringComparison.Ordinal);
        Assert.DoesNotContain("-cne", step, StringComparison.Ordinal);
        Assert.DoesNotContain("$env:REF_NAME -ne", step, StringComparison.Ordinal);
        var shape = step.IndexOf("-cnotmatch", StringComparison.Ordinal);
        var equals = step.IndexOf("[string]::Equals(", StringComparison.Ordinal);
        Assert.True(shape < equals, "Check the tag shape before comparing it with the version.");
        // The tag must point at a commit that is already on main.
        Assert.Contains("git merge-base --is-ancestor HEAD origin/main", step, StringComparison.Ordinal);
        var checkout = yml[..guard];
        Assert.Contains("fetch-depth: 0", checkout, StringComparison.Ordinal);
    }

    [Fact]
    public void Release_checklist_says_the_run_must_show_the_tag()
    {
        var doc = Read("docs/building.md");
        Assert.Contains("## Release checklist", doc, StringComparison.Ordinal);
        Assert.Contains("vX.Y.Z", doc, StringComparison.Ordinal);
    }
}
