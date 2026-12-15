// CODEMAP FILE: tests/SiteCheck.Tests/ContrastTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.5
// Role: Guards WCAG AA contrast for the app palette, including the greyed-out (disabled) states.
// Called by: dotnet test.
// Calls: nothing outside the test project. Reads src/SiteCheck.App/App.xaml as text.
// Invariants: Do not add tests that hit operationlockedin.com or LAN.
// Sisters: Bastion (bastion-hardening) hardens the local Windows PC. bastion-web is the public storefront and hosts /rampart plus the GitHub asset redirect. oli-web-kits client brochures should already 404 the probe paths this checker GETs.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using System.Globalization;

namespace SiteCheck.Tests;

public class ContrastTests
{
    private static double Channel(int v)
    {
        var c = v / 255.0;
        return c <= 0.03928 ? c / 12.92 : Math.Pow((c + 0.055) / 1.055, 2.4);
    }

    private static double Luminance(string hex)
    {
        var h = hex.TrimStart('#');
        var r = int.Parse(h.AsSpan(0, 2), NumberStyles.HexNumber);
        var g = int.Parse(h.AsSpan(2, 2), NumberStyles.HexNumber);
        var b = int.Parse(h.AsSpan(4, 2), NumberStyles.HexNumber);
        return 0.2126 * Channel(r) + 0.7152 * Channel(g) + 0.0722 * Channel(b);
    }

    private static double Ratio(string a, string b)
    {
        var x = Luminance(a);
        var y = Luminance(b);
        return (Math.Max(x, y) + 0.05) / (Math.Min(x, y) + 0.05);
    }

    private const string Navy = "#070B14";
    private const string Navy900 = "#0C1220";
    private const string Card = "#162033";

    [Theory]
    [InlineData("#F8FAFC", Card)]   // body text on card
    [InlineData("#C5D0DE", Card)]   // helper text on card
    [InlineData("#C5D0DE", Navy)]   // intro paragraph on window
    [InlineData("#C5D0DE", Navy900)] // footer
    [InlineData("#5EEAD4", Card)]   // status line, ghost labels, links
    [InlineData("#5EEAD4", Navy900)]
    [InlineData("#FBBF24", Card)]   // attention
    [InlineData("#9AABC0", Card)]   // incomplete rail
    [InlineData("#9AABC0", Navy)]   // hostname placeholder on the box
    [InlineData(Navy, "#2DD4BF")]   // primary button label
    [InlineData(Navy, "#5EEAD4")]   // primary hover
    [InlineData(Navy, "#14B8A6")]   // primary pressed
    [InlineData("#C5D0DE", "#2B3A52")] // disabled primary label
    [InlineData("#B4C0D0", Card)]   // disabled ghost label
    public void Text_pairs_meet_WCAG_AA(string foreground, string background)
    {
        Assert.True(Ratio(foreground, background) >= 4.5, $"{foreground} on {background} is {Ratio(foreground, background):F2}:1");
    }

    [Theory]
    [InlineData("#5B6B85", Card)]   // hostname box border and disabled button outline
    [InlineData("#2DD4BF", Card)]   // checkbox and radio outlines
    public void Control_outlines_meet_3_to_1(string outline, string background)
    {
        Assert.True(Ratio(outline, background) >= 3.0, $"{outline} on {background} is {Ratio(outline, background):F2}:1");
    }

    [Fact]
    public void Disabled_buttons_do_not_fade_with_opacity()
    {
        var xaml = File.ReadAllText(FindRepoFile("src", "SiteCheck.App", "App.xaml"));
        foreach (var style in new[] { "PrimaryButton", "GhostButton" })
        {
            var start = xaml.IndexOf($"x:Key=\"{style}\"", StringComparison.Ordinal);
            Assert.True(start >= 0, style);
            // The button style holds a nested TextBlock style, so it ends at the next keyed style, not the first </Style>.
            var next = xaml.IndexOf("<Style x:Key=", start, StringComparison.Ordinal);
            var end = next >= 0 ? next : xaml.Length;
            var body = xaml[start..end];
            var disabled = body.IndexOf("Property=\"IsEnabled\" Value=\"False\"", StringComparison.Ordinal);
            Assert.True(disabled >= 0, $"{style} has no disabled state");
            var trigger = body[disabled..body.IndexOf("</Trigger>", disabled, StringComparison.Ordinal)];
            Assert.DoesNotContain("Opacity", trigger);
            Assert.Contains("TextElement.Foreground", trigger);
        }
    }

    private static string FindRepoFile(params string[] parts)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(new[] { dir.FullName }.Concat(parts).ToArray());
            if (File.Exists(candidate)) return candidate;
            dir = dir.Parent;
        }
        throw new FileNotFoundException(string.Join('/', parts));
    }
}
