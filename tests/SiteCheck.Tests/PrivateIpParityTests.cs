// CODEMAP FILE: tests/SiteCheck.Tests/PrivateIpParityTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
// Role: Runs the shared address parity table (data/address-parity.tsv) through PrivateIp so Rampart and the company website give the same answer for every row.
// Called by: dotnet test.
// Calls: PrivateIp.IsBlocked(string), PrivateIp.IsBlocked(IPAddress).
// Invariants: The table has a byte-identical row set in bastion-web tests/fixtures/address-parity.tsv. Change both copies together. Unparseable text is blocked.
// Sisters: bastion-web src/lib/site-check/private-ip.ts (the website's copy of the policy).
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using System.Net;
using SiteCheck.Core;

namespace SiteCheck.Tests;

public class PrivateIpParityTests
{
    private static readonly string TablePath = Path.Combine(AppContext.BaseDirectory, "data", "address-parity.tsv");

    public static IEnumerable<object[]> Rows()
    {
        foreach (var raw in File.ReadAllLines(TablePath))
        {
            var line = raw.TrimEnd('\r');
            if (line.Length == 0 || line.StartsWith('#')) continue;
            var parts = line.Split('\t');
            if (parts.Length < 2) throw new InvalidDataException($"Bad parity row: '{line}'");
            yield return new object[] { parts[0], parts[1] };
        }
    }

    [Theory]
    [MemberData(nameof(Rows))]
    public void Text_form_matches_the_shared_table(string address, string expected)
    {
        Assert.True(expected is "block" or "allow", $"Unknown expectation '{expected}' for '{address}'");
        Assert.Equal(expected == "block", PrivateIp.IsBlocked(address));
    }

    [Theory]
    [MemberData(nameof(Rows))]
    public void Parsed_form_never_allows_what_the_table_blocks(string address, string expected)
    {
        // DNS hands Checker parsed IPAddress values, so that overload must be at least as strict.
        // .NET parsing is lenient (127.1, hex, leading zeros), which is why only canonical rows
        // are compared both ways; every other row is covered by the text form above.
        if (!IPAddress.TryParse(address, out var ip)) return;
        if (expected == "allow")
        {
            Assert.False(PrivateIp.IsBlocked(ip), address);
        }
        else if (string.Equals(ip.ToString(), address, StringComparison.OrdinalIgnoreCase))
        {
            Assert.True(PrivateIp.IsBlocked(ip), address);
        }
    }

    [Fact]
    public void Table_is_present_and_covers_both_families()
    {
        var rows = Rows().ToList();
        Assert.True(rows.Count >= 70, $"Only {rows.Count} parity rows; the table looks truncated.");
        Assert.Contains(rows, r => (string)r[0] == "::ffff:0:7f00:1" && (string)r[1] == "block");
        Assert.Contains(rows, r => (string)r[0] == "2606:4700:4700::1111" && (string)r[1] == "allow");
        Assert.Contains(rows, r => (string)r[0] == "8.8.8.8" && (string)r[1] == "allow");
    }
}
