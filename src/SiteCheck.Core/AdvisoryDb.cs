// CODEMAP FILE: src/SiteCheck.Core/AdvisoryDb.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
// Role: Load embedded data/advisories.json and match advertised product versions against ranges.
// Called by: Checker via CveCatalog facade. Built at release by tools/build-advisories.mjs.
// Calls: VersionCmp.
// Invariants: Runtime never calls NVD, OSV, or GitHub. Catalogue is Apache-2.0 Retire.js + CC BY 4.0 GHSA ranges. Embedded resource LogicalName advisories.json.
// Sisters: Bastion (bastion-hardening) hardens the local Windows PC. bastion-web is the public storefront and hosts /rampart plus the GitHub asset redirect. oli-web-kits client brochures should already 404 the probe paths this checker GETs.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace SiteCheck.Core;

/// <summary>
/// See docs/CODEMAP.md.
/// Local advisory catalogue shipped inside the executable. Built from Retire.js
/// (Apache-2.0) and GitHub Advisory ranges for Next.js. Runtime matching never
/// contacts NVD, GitHub, or Retire.js.
/// </summary>
public static class AdvisoryDb
{
    public const int MaxHits = 40;

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private static readonly Lazy<FileDto> File = new(Load);
    private static readonly Lazy<IReadOnlyList<CompiledProduct>> Compiled = new(Compile);

    public static bool CatalogueLoaded
    {
        get
        {
            try
            {
                return File.Value.Products.Count >= 0;
            }
            catch (Exception)
            {
                return false;
            }
        }
    }

    public static string Built => CatalogueLoaded ? File.Value.Built ?? "" : "";
    public static int ProductCount => CatalogueLoaded ? File.Value.Products.Count : 0;
    public static int AdvisoryCount => CatalogueLoaded ? File.Value.Products.Sum(p => p.Vulns?.Count ?? 0) : 0;

    public static IReadOnlyList<StackHint> DetectFromHtml(string html) => DetectFromHtml(html, null);

    /// <summary>
    /// Test seam only: version patterns to use instead of the catalogue's, so a test can make one run out of time.
    /// The shipped app never sets it.
    /// </summary>
    internal static readonly AsyncLocal<IReadOnlyList<(string Name, IReadOnlyList<Regex> Extractors)>?> TestPatterns = new();

    /// <summary>
    /// The versions the homepage names. A product whose pattern runs out of time is added to <paramref name="timedOut"/>
    /// and the other products are still read; with no list given, the timeout is thrown.
    /// </summary>
    public static IReadOnlyList<StackHint> DetectFromHtml(string html, ICollection<string>? timedOut) =>
        DetectFromHtml(html, timedOut, CancellationToken.None);

    /// <summary>
    /// The time all version patterns together may take on one homepage. Each pattern also has
    /// <see cref="ExtractorTimeout"/>; this stops a page that is slow for many patterns from holding the check for minutes.
    /// </summary>
    internal static readonly TimeSpan DetectionBudget = TimeSpan.FromSeconds(10);

    /// <summary>
    /// As above, and stops between products when <paramref name="cancellationToken"/> is cancelled. With a
    /// <paramref name="timedOut"/> list, the products not read once <paramref name="budget"/> (default
    /// <see cref="DetectionBudget"/>) has run out are added to it too, so the report says they were not read.
    /// </summary>
    public static IReadOnlyList<StackHint> DetectFromHtml(string html, ICollection<string>? timedOut, CancellationToken cancellationToken, TimeSpan? budget = null)
    {
        if (string.IsNullOrEmpty(html)) return Array.Empty<StackHint>();
        var hints = new List<StackHint>();
        var products = TestPatterns.Value ?? Compiled.Value.Select(p => (p.Name, (IReadOnlyList<Regex>)p.Extractors)).ToList();
        var limit = budget ?? DetectionBudget;
        var clock = System.Diagnostics.Stopwatch.StartNew();
        var read = 0;
        foreach (var product in products)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (timedOut is not null && read > 0 && clock.Elapsed > limit)
            {
                timedOut.Add(product.Name);
                continue;
            }
            read++;
            // Both start with a value so a mutation tool can remove any one statement below and still compile.
            string? version = null;
            var stopped = false;
            // The budget is also checked between one product's patterns, so a product with many cannot overrun it.
            Func<bool> outOfTime = () => timedOut is not null && clock.Elapsed > limit;
            try { (version, stopped) = FirstVersion(product.Extractors, html, outOfTime); }
            catch (RegexMatchTimeoutException) when (timedOut is not null)
            {
                timedOut.Add(product.Name);
                continue;
            }
            if (stopped)
            {
                timedOut!.Add(product.Name);
                continue;
            }
            if (version != null)
            {
                hints.Add(new StackHint(product.Name, version, "A script or file URL on the homepage named this version."));
            }
        }
        return hints;
    }

    /// <summary>
    /// The time each version pattern may take on one homepage. The first match of a pattern builds its matcher, which
    /// took 81 to 97 ms on a busy PC; the old 50 ms budget then dropped jQuery silently. Every pattern runs without
    /// backtracking where it can, which is linear in the capped body, so 2 seconds is never reached by a real page.
    /// </summary>
    internal static readonly TimeSpan ExtractorTimeout = TimeSpan.FromSeconds(2);

    /// <summary>The version the first matching pattern names, or null when none matches. A timeout is thrown, not hidden.</summary>
    /// <summary>
    /// As <see cref="FirstVersion(IEnumerable{Regex}, string)"/>, and stops before a pattern after the first when
    /// <paramref name="outOfTime"/> says so; Stopped is then true and no version was read.
    /// </summary>
    internal static (string? Version, bool Stopped) FirstVersion(IEnumerable<Regex> extractors, string html, Func<bool> outOfTime)
    {
        var first = true;
        foreach (var rx in extractors)
        {
            if (!first && outOfTime()) return (null, true);
            first = false;
            var m = rx.Match(html);
            if (!m.Success || m.Groups.Count < 2) continue;
            var v = m.Groups[1].Value;
            if (string.IsNullOrWhiteSpace(v)) continue;
            return (v, false);
        }
        return (null, false);
    }

    internal static string? FirstVersion(IEnumerable<Regex> extractors, string html)
    {
        foreach (var rx in extractors)
        {
            // A RegexMatchTimeoutException is not caught here: DetectFromHtml names the product, and Checker reports
            // "Advertised stack" as could not complete, instead of saying the homepage named no version for it.
            var m = rx.Match(html);
            if (!m.Success || m.Groups.Count < 2) continue;
            var v = m.Groups[1].Value;
            if (string.IsNullOrWhiteSpace(v)) continue;
            return v;
        }
        return null;
    }

    /// <summary>
    /// Reads advisories.json again, not from the cached copy, so a test can check the load whatever ran before it.
    /// </summary>
    internal static (string Built, int Products, int Advisories) ReadCatalogue()
    {
        var dto = Load();
        return (dto.Built ?? "", dto.Products.Count, dto.Products.Sum(p => p.Vulns?.Count ?? 0));
    }

    /// <summary>The options of every compiled version pattern, so a test can prove none fell back to backtracking.</summary>
    internal static IReadOnlyList<(string Product, string Pattern, RegexOptions Options)> CompiledPatternOptions() =>
        Compiled.Value.SelectMany(p => p.Extractors.Select(x => (p.Name, x.ToString(), x.Options))).ToList();

    /// <summary>
    /// Builds the product list again, not from the cached copy, so a test can check it whatever ran before it (the
    /// cached build is covered only by the first test that happens to use it).
    /// </summary>
    internal static (int Products, int Extractors, int Advisories, string? JqueryVersionRead) CompileAgain(string sampleHtml)
    {
        var list = Compile();
        var jquery = list.FirstOrDefault(p => p.Name == "jQuery");
        return (list.Count, list.Sum(p => p.Extractors.Count), list.Sum(p => p.Vulns.Count),
            jquery is null ? null : FirstVersion(jquery.Extractors, sampleHtml));
    }

    /// <summary>Every version pattern in advisories.json that does not compile (a test keeps this empty).</summary>
    internal static IReadOnlyList<string> PatternsThatDoNotCompile() =>
        Load().Products.SelectMany(p => (p.Extractors ?? new List<string>()).Select(x => (p.Name, x)))
            .Where(t => TryCompile(t.x) is null).Select(t => t.Name + ": " + t.x).ToList();

    public static IReadOnlyList<(CveCatalog.Entry Entry, StackHint Hint)> Match(IEnumerable<StackHint> stack)
    {
        try
        {
            return MatchCore(stack);
        }
        catch (Exception)
        {
            return Array.Empty<(CveCatalog.Entry, StackHint)>();
        }
    }

    private static IReadOnlyList<(CveCatalog.Entry Entry, StackHint Hint)> MatchCore(IEnumerable<StackHint> stack)
    {
        var hits = new List<(CveCatalog.Entry, StackHint)>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var hint in stack)
        {
            if (string.IsNullOrWhiteSpace(hint.Version)) continue;
            foreach (var product in Compiled.Value)
            {
                if (!product.Is(hint.Product)) continue;
                foreach (var vuln in product.Vulns)
                {
                    if (!RangeHit(hint.Version, vuln)) continue;
                    var key = vuln.Id + "|" + product.Name + "|" + hint.Version;
                    if (!seen.Add(key)) continue;
                    hits.Add((
                        new CveCatalog.Entry(
                            product.Name,
                            vuln.Id,
                            PlainText(vuln.Summary),
                            vuln.Source,
                            _ => true),
                        hint));
                    if (hits.Count >= MaxHits) return hits;
                }
            }
        }
        return hits;
    }

    /// <summary>
    /// Advisory summaries come from third-party databases and sometimes contain em or en dashes.
    /// Operation Locked In copy never shows those characters, so they are replaced for display
    /// (" \u2014 " becomes ": ", any other dash becomes a comma or a hyphen). The catalogue file
    /// itself is generated and not hand-edited.
    /// </summary>
    public static string PlainText(string? text)
    {
        if (string.IsNullOrEmpty(text)) return "";
        return text
            .Replace(" \u2014 ", ": ", StringComparison.Ordinal)
            .Replace("\u2014", ", ", StringComparison.Ordinal)
            .Replace(" \u2013 ", " - ", StringComparison.Ordinal)
            .Replace("\u2013", "-", StringComparison.Ordinal);
    }

    private static bool RangeHit(string version, VulnDto vuln)
    {
        if (vuln.Ranges is null || vuln.Ranges.Count == 0) return false;
        foreach (var range in vuln.Ranges)
        {
            if (range.Constraints is { Count: > 0 })
            {
                var ok = true;
                foreach (var c in range.Constraints)
                {
                    if (string.IsNullOrEmpty(c.Op) || string.IsNullOrEmpty(c.Version) ||
                        !VersionCmp.Satisfies(version, c.Op, c.Version))
                    {
                        ok = false;
                        break;
                    }
                }
                if (ok) return true;
            }
            else if (VersionCmp.InRetireRange(version, range.AtOrAbove, range.Below))
            {
                return true;
            }
        }
        return false;
    }

    private static FileDto Load()
    {
        var assembly = typeof(AdvisoryDb).Assembly;
        using var stream = assembly.GetManifestResourceStream("advisories.json")
            ?? throw new InvalidOperationException("advisories.json is missing from the assembly.");
        var dto = JsonSerializer.Deserialize<FileDto>(stream, JsonOpts)
            ?? throw new InvalidOperationException("advisories.json could not be read.");
        dto.Products ??= new List<ProductDto>();
        return dto;
    }

    private static IReadOnlyList<CompiledProduct> Compile()
    {
        var list = new List<CompiledProduct>();
        foreach (var p in File.Value.Products)
        {
            if (string.IsNullOrWhiteSpace(p.Name)) continue;
            var extractors = new List<Regex>();
            foreach (var raw in p.Extractors ?? new List<string>())
            {
                var rx = TryCompile(raw);
                if (rx != null) extractors.Add(rx);
            }
            var aliases = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { p.Name };
            foreach (var a in p.Aliases ?? new List<string>())
            {
                if (!string.IsNullOrWhiteSpace(a)) aliases.Add(a);
            }
            list.Add(new CompiledProduct(p.Name, aliases, extractors, p.Vulns ?? new List<VulnDto>()));
        }
        return list;
    }

    private static Regex? TryCompile(string pattern)
    {
        var source = pattern.Replace("§§version§§", @"([0-9]+(?:\.[0-9]+)*)", StringComparison.Ordinal);
        try
        {
            return new Regex(
                source,
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled | RegexOptions.NonBacktracking,
                ExtractorTimeout);
        }
        catch (ArgumentException)
        {
            try
            {
                return new Regex(
                    source,
                    RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled,
                    ExtractorTimeout);
            }
            catch (ArgumentException)
            {
                return null;
            }
        }
    }

    private sealed record CompiledProduct(
        string Name,
        HashSet<string> Aliases,
        List<Regex> Extractors,
        List<VulnDto> Vulns)
    {
        public bool Is(string product) => Aliases.Contains(product);
    }

    private sealed class FileDto
    {
        public string? Built { get; set; }
        public List<ProductDto> Products { get; set; } = new();
    }

    private sealed class ProductDto
    {
        public string Name { get; set; } = "";
        public List<string>? Aliases { get; set; }
        public List<string>? Extractors { get; set; }
        public List<VulnDto>? Vulns { get; set; }
    }

    private sealed class VulnDto
    {
        public string Id { get; set; } = "";
        public string Summary { get; set; } = "";
        public string Source { get; set; } = "";
        public List<RangeDto>? Ranges { get; set; }
    }

    private sealed class RangeDto
    {
        public string? AtOrAbove { get; set; }
        public string? Below { get; set; }
        public List<ConstraintDto>? Constraints { get; set; }
    }

    private sealed class ConstraintDto
    {
        [JsonPropertyName("op")]
        public string? Op { get; set; }
        public string? Version { get; set; }
    }
}
