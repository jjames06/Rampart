// CODEMAP FILE: tests/SiteCheck.Tests/AdvisoryOrderTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.5
// Role: Locks the advisory catalogue against the order problems found in December 2026 (P18): the version-reading patterns have a time budget a slow, busy PC cannot hit on its first match, the catalogue load is tested on its own in every test order, and a match that only a constraint-style range can give is asserted, so a broken constraint check is caught.
// Called by: dotnet test.
// Calls: AdvisoryDb, CveCatalog, Fingerprint.
// Invariants: No network. Each test sets up everything it needs, so it passes alone and in any order.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using System.Reflection;
using System.Text.RegularExpressions;
using SiteCheck.Core;

namespace SiteCheck.Tests;

public class AdvisoryOrderTests
{
    private static IEnumerable<Regex> Extractors()
    {
        var lazy = typeof(AdvisoryDb).GetField("Compiled", BindingFlags.NonPublic | BindingFlags.Static)!.GetValue(null)!;
        var products = (System.Collections.IEnumerable)lazy.GetType().GetProperty("Value")!.GetValue(lazy)!;
        foreach (var p in products)
            foreach (var rx in (IEnumerable<Regex>)p.GetType().GetProperty("Extractors")!.GetValue(p)!)
                yield return rx;
    }

    [Fact]
    public void Every_version_pattern_has_a_two_second_budget_not_fifty_milliseconds()
    {
        // The first match of a pattern builds its matcher. On a busy CI runner that took 81 to 97 ms, past the old
        // 50 ms budget, so jQuery 1.12.4 was silently not read (the flaky Jquery_1_12_4 test). The budget is locked here.
        var all = Extractors().ToList();
        Assert.True(all.Count >= 100, $"Only {all.Count} version patterns compiled; the catalogue looks wrong.");
        var wrong = all.Where(r => r.MatchTimeout != TimeSpan.FromSeconds(2)).Select(r => $"{r.MatchTimeout.TotalMilliseconds} ms: {r}").ToList();
        Assert.True(wrong.Count == 0, "These version patterns do not have the 2 second budget:\n" + string.Join("\n", wrong.Take(5)));
    }

    [Fact]
    public void A_pattern_that_runs_out_of_time_is_reported_not_dropped()
    {
        // A timeout used to be swallowed, so the run said nothing was advertised. It must now reach Checker, which
        // shows "Advertised stack" as could not complete.
        var slow = new Regex("(a+)+b", RegexOptions.None, TimeSpan.FromMilliseconds(1));
        var html = new string('a', 40_000);
        Assert.Throws<RegexMatchTimeoutException>(() => AdvisoryDb.FirstVersion(new[] { slow }, html));
    }

    [Fact]
    public void The_catalogue_loads_on_its_own_whatever_ran_before()
    {
        // AdvisoryDb keeps the catalogue in a Lazy, so only the first test to touch it ever ran the load. This reads
        // it fresh, so the load is tested in every order (mutant 701: an empty resource name).
        var (built, products, advisories) = AdvisoryDb.ReadCatalogue();
        Assert.True(products >= 50, $"{products} products read from advisories.json");
        Assert.True(advisories >= 500, $"{advisories} advisories read from advisories.json");
        Assert.Matches(@"^\d{4}-\d{2}-\d{2}", built);
    }

    [Fact]
    public void A_constraint_range_alone_gives_its_match()
    {
        // GHSA-gxr4-xjj5-5px2 has only constraint ranges (>= 1.12.0, < 3.5.0), so only the constraint branch of
        // RangeHit can match it (mutants 683 to 695).
        var hits = CveCatalog.Match(new[] { new StackHint("jQuery", "1.12.4", "test") });
        Assert.Contains(hits, h => h.Entry.Id == "GHSA-gxr4-xjj5-5px2");
        var below = CveCatalog.Match(new[] { new StackHint("jQuery", "1.11.9", "test") });
        Assert.DoesNotContain(below, h => h.Entry.Id == "GHSA-gxr4-xjj5-5px2");
        var above = CveCatalog.Match(new[] { new StackHint("jQuery", "3.5.0", "test") });
        Assert.DoesNotContain(above, h => h.Entry.Id == "GHSA-gxr4-xjj5-5px2");
    }

    [Fact]
    public void Every_version_pattern_in_the_catalogue_compiles()
    {
        var bad = AdvisoryDb.PatternsThatDoNotCompile();
        Assert.True(bad.Count == 0, "These version patterns in advisories.json do not compile, so Rampart would never read those versions:\n" + string.Join("\n", bad));
    }

    [Fact]
    public void The_product_list_builds_on_its_own_whatever_ran_before()
    {
        // Found by the random-seed mutation runs: like the catalogue load, the product list is built once and cached,
        // so mutants in that build (ids 719 and 720) were caught or not depending on which test used it first.
        // Mutants 745 and 748 (no advisories kept, version placeholder not replaced) had the same problem.
        var (products, extractors, advisories, jquery) = AdvisoryDb.CompileAgain("""<script src="/js/jquery-1.12.4.min.js"></script>""");
        var catalogue = AdvisoryDb.ReadCatalogue();
        Assert.Equal(catalogue.Products, products);
        Assert.Equal(catalogue.Advisories, advisories);
        Assert.True(extractors >= 100, $"{extractors} version patterns were built");
        Assert.Equal("1.12.4", jquery);
    }

    [Fact]
    public void Matching_stops_at_exactly_the_hit_limit()
    {
        // Mutant 675 (>= becomes >) was caught only when a test with enough hits happened to cover it first.
        var stack = Enumerable.Range(0, 30).Select(i => new StackHint("jQuery", "1.0." + i, "test")).ToList();
        var hits = CveCatalog.Match(stack);
        Assert.Equal(AdvisoryDb.MaxHits, hits.Count);
    }

    [Fact]
    public void Every_version_pattern_runs_without_backtracking()
    {
        // TryCompile falls back to a backtracking pattern when one cannot run without backtracking. That fallback
        // would be slow on a crafted homepage and must not happen silently: every catalogue pattern runs without it.
        var all = AdvisoryDb.CompiledPatternOptions();
        Assert.True(all.Count >= 100, $"Only {all.Count} version patterns were compiled.");
        var backtracking = all.Where(p => (p.Options & RegexOptions.NonBacktracking) == 0).Select(p => p.Product + ": " + p.Pattern).ToList();
        Assert.True(backtracking.Count == 0, "These version patterns fell back to backtracking:\n" + string.Join("\n", backtracking));
    }

    [Fact]
    public void Version_detection_stops_between_products_when_the_check_is_cancelled()
    {
        AdvisoryDb.TestPatterns.Value = new List<(string, IReadOnlyList<Regex>)>
        {
            ("Planted A", new[] { new Regex("(aaa)") }),
            ("Planted B", new[] { new Regex("(aaa)") }),
        };
        try
        {
            using var cts = new CancellationTokenSource();
            cts.Cancel();
            Assert.Throws<OperationCanceledException>(() => AdvisoryDb.DetectFromHtml("aaa", new List<string>(), cts.Token));
        }
        finally
        {
            AdvisoryDb.TestPatterns.Value = null;
        }
    }

    [Fact]
    public void When_the_total_budget_runs_out_the_products_not_read_are_named_not_dropped()
    {
        AdvisoryDb.TestPatterns.Value = new List<(string, IReadOnlyList<Regex>)>
        {
            ("Planted A", new[] { new Regex("a(a)") }),
            ("Planted B", new[] { new Regex("a(a)") }),
            ("Planted C", new[] { new Regex("a(a)") }),
        };
        try
        {
            var notRead = new List<string>();
            var hints = AdvisoryDb.DetectFromHtml("aa", notRead, CancellationToken.None, TimeSpan.Zero);
            // The first product is always read; with no time left the other two are named as not read in time.
            Assert.Equal(new[] { "Planted A" }, hints.Select(h => h.Product));
            Assert.Equal(new[] { "Planted B", "Planted C" }, notRead);
            Assert.Equal(TimeSpan.FromSeconds(10), AdvisoryDb.DetectionBudget);
        }
        finally
        {
            AdvisoryDb.TestPatterns.Value = null;
        }
    }

    [Fact]
    public void The_total_budget_is_also_checked_between_one_products_patterns()
    {
        // One product with three patterns: the first does not match and the second would. With no time left, the
        // product stops after its first pattern and is named as not read, so it cannot overrun the budget.
        AdvisoryDb.TestPatterns.Value = new List<(string, IReadOnlyList<Regex>)>
        {
            ("Planted many", new[] { new Regex("z(z)"), new Regex("a(a)"), new Regex("b(b)") }),
        };
        try
        {
            var notRead = new List<string>();
            var hints = AdvisoryDb.DetectFromHtml("aa", notRead, CancellationToken.None, TimeSpan.Zero);
            Assert.Empty(hints);
            Assert.Equal(new[] { "Planted many" }, notRead);
            // With time left the same product is read in full.
            notRead.Clear();
            Assert.Equal("a", Assert.Single(AdvisoryDb.DetectFromHtml("aa", notRead, CancellationToken.None, TimeSpan.FromMinutes(1))).Version);
            Assert.Empty(notRead);
        }
        finally
        {
            AdvisoryDb.TestPatterns.Value = null;
        }
    }
}
