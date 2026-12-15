// CODEMAP FILE: tests/SiteCheck.Tests/PrivateIpTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
// Role: Locks RFC1918/CGNAT/ULA/etc. classification, the global-unicast-only IPv6 rule, zone ids, and fail-closed text parsing.
// Called by: dotnet test.
// Calls: PrivateIp.
// Invariants: The shared row-by-row table is data/address-parity.tsv (PrivateIpParityTests); the website keeps the same rows. These cases add the IPAddress-only paths.
// Sisters: Bastion (bastion-hardening) hardens the local Windows PC. bastion-web is the public storefront and hosts /rampart plus the GitHub asset redirect. oli-web-kits client brochures should already 404 the probe paths this checker GETs.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using System.Net;
using SiteCheck.Core;

namespace SiteCheck.Tests;

public class PrivateIpTests
{
    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("10.0.0.5")]
    [InlineData("192.168.0.1")]
    [InlineData("169.254.169.254")]
    [InlineData("172.16.0.1")]
    [InlineData("100.64.0.1")]
    [InlineData("192.0.2.1")]
    [InlineData("198.51.100.1")]
    [InlineData("203.0.113.1")]
    [InlineData("224.0.0.1")]
    [InlineData("::1")]
    [InlineData("fe80::1")]
    [InlineData("fc00::1")]
    [InlineData("fd12:3456:789a::1")]
    [InlineData("2001:db8::1")]
    [InlineData("100::1")]
    [InlineData("64:ff9b::10.0.0.1")]
    [InlineData("64:ff9b:1::1")]
    [InlineData("2002:c0a8:0001::1")]
    [InlineData("::ffff:192.168.1.1")]
    public void Blocks_private_and_loopback(string ip)
    {
        Assert.True(PrivateIp.IsBlocked(IPAddress.Parse(ip)));
    }

    [Theory]
    [InlineData("8.8.8.8")]
    [InlineData("1.1.1.1")]
    [InlineData("2001:4860:4860::8888")]
    [InlineData("2606:4700:4700::1111")]
    [InlineData("2001:200::1")]
    public void Allows_public_addresses(string ip)
    {
        Assert.False(PrivateIp.IsBlocked(IPAddress.Parse(ip)));
    }

    [Theory]
    // Allowed by 1.9.4, blocked from 1.9.4 (website parity review, December 14, 2026).
    [InlineData("::ffff:0:7f00:1")]
    [InlineData("::ffff:0:a9fe:a9fe")]
    [InlineData("::ffff:8.8.8.8")]
    [InlineData("::8.8.8.8")]
    [InlineData("64:ff9b::8.8.8.8")]
    [InlineData("2002:0808:0808::1")]
    [InlineData("2001:0:4136:e378:8000:63bf:80ff:fffe")]
    [InlineData("2001:2::1")]
    [InlineData("2001:20::1")]
    [InlineData("3fff::1")]
    [InlineData("100:0:0:1::1")]
    [InlineData("5f00::1")]
    [InlineData("4000::1")]
    [InlineData("1000::1")]
    public void Blocks_special_purpose_and_ipv4_embedding_ipv6(string ip)
    {
        Assert.True(PrivateIp.IsBlocked(IPAddress.Parse(ip)));
    }

    [Fact]
    public void Blocks_a_zone_id_even_on_a_public_address()
    {
        var scoped = IPAddress.Parse("2606:4700:4700::1111");
        scoped.ScopeId = 1;
        Assert.True(PrivateIp.IsBlocked(scoped));
        Assert.True(PrivateIp.IsBlocked("2606:4700:4700::1111%1"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("example.com")]
    [InlineData("127.1")]
    [InlineData("0x7f.1")]
    [InlineData("2130706433")]
    [InlineData("1.2.3.4.5")]
    [InlineData("[::1]")]
    [InlineData("8.8.8.8\n")]
    [InlineData("2606:4700:4700::1111\n")]
    [InlineData("1::2::3")]
    [InlineData("1.2.3.4::")]
    [InlineData(":::1")]
    [InlineData("2606:4700:4700:0:0:0:0:1111:1")]
    [InlineData("2606:4700:4700::11111")]
    [InlineData("2606:4700:4700::1111/64")]
    public void Text_that_is_not_a_plain_address_is_blocked(string? text)
    {
        Assert.True(PrivateIp.IsBlocked(text!));
    }

    [Fact]
    public void Text_and_parsed_forms_agree_on_random_addresses()
    {
        // The text parser is a port of the website's; the byte path is what DNS results use.
        // They must agree for every canonical address. Fixed seed so a failure can be replayed.
        var rng = new Random(20261214);
        var prefixes = new byte[][]
        {
            new byte[] { 0x20, 0x01, 0x00 }, new byte[] { 0x20, 0x01, 0x01 }, new byte[] { 0x20, 0x01, 0x02 },
            new byte[] { 0x20, 0x01, 0x0d, 0xb8 }, new byte[] { 0x20, 0x02 }, new byte[] { 0x3f, 0xff },
            new byte[] { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff },
            new byte[] { 0x00, 0x64, 0xff, 0x9b }, new byte[] { 0x26, 0x06 }, new byte[] { 0x1f, 0xff },
        };
        for (var i = 0; i < 20000; i++)
        {
            var b = new byte[16];
            rng.NextBytes(b);
            var prefix = prefixes[i % prefixes.Length];
            if (i % 2 == 0) Array.Copy(prefix, b, prefix.Length);
            var ip6 = new IPAddress(b);
            Assert.Equal(PrivateIp.IsBlocked(ip6), PrivateIp.IsBlocked(ip6.ToString()));

            var four = new byte[4];
            rng.NextBytes(four);
            var ip4 = new IPAddress(four);
            Assert.Equal(PrivateIp.IsBlocked(ip4), PrivateIp.IsBlocked(ip4.ToString()));
        }
    }

    [Fact]
    public void Text_form_never_throws_on_odd_input()
    {
        var rng = new Random(1994);
        const string alphabet = "0123456789abcdefABCDEFx:.%[] \n/-";
        for (var i = 0; i < 20000; i++)
        {
            var len = rng.Next(0, 50);
            var chars = new char[len];
            for (var j = 0; j < len; j++) chars[j] = alphabet[rng.Next(alphabet.Length)];
            var text = new string(chars);
            var ex = Record.Exception(() => PrivateIp.IsBlocked(text));
            Assert.Null(ex);
        }
    }

    [Fact]
    public void Null_address_is_blocked()
    {
        Assert.True(PrivateIp.IsBlocked((IPAddress)null!));
    }

    [Fact]
    public void EnsureAllowed_refuses_a_blocked_address_with_a_plain_message()
    {
        var ex = Assert.Throws<CheckException>(() => PrivateIp.EnsureAllowed(IPAddress.Loopback));
        Assert.Contains("did not connect", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain('\u2014', ex.Message);
        Assert.DoesNotContain('\u2013', ex.Message);
        PrivateIp.EnsureAllowed(IPAddress.Parse("8.8.8.8"));
    }
    [Fact]
    public void Lookup_with_only_blocked_addresses_stops_before_any_connection()
    {
        var (open, outcome) = Checker.ClassifyLookup(new[] { IPAddress.Parse("127.0.0.1"), IPAddress.Parse("::ffff:0:7f00:1") });
        Assert.Empty(open);
        Assert.Equal(Checker.LookupOutcome.OnlyBlocked, outcome);
    }

    [Fact]
    public void Lookup_keeps_only_public_addresses()
    {
        var (open, outcome) = Checker.ClassifyLookup(new[] { IPAddress.Parse("10.0.0.1"), IPAddress.Parse("8.8.8.8"), IPAddress.Parse("8.8.8.8") });
        Assert.Equal(Checker.LookupOutcome.Public, outcome);
        Assert.Equal(new[] { IPAddress.Parse("8.8.8.8") }, open);
    }

    [Fact]
    public void Lookup_with_no_records_is_its_own_outcome()
    {
        var (open, outcome) = Checker.ClassifyLookup(Array.Empty<IPAddress>());
        Assert.Empty(open);
        Assert.Equal(Checker.LookupOutcome.NoRecords, outcome);
    }

    [Theory]
    [InlineData(Checker.LookupOutcome.OnlyBlocked, "private or reserved")]
    [InlineData(Checker.LookupOutcome.NoRecords, "no A or AAAA record")]
    [InlineData(Checker.LookupOutcome.LookupFailed, "could not look up")]
    public void Every_stop_message_says_nothing_was_sent_and_what_to_do(Checker.LookupOutcome outcome, string expected)
    {
        var m = Checker.NoPublicAddressMessage(outcome);
        Assert.Contains(expected, m, StringComparison.Ordinal);
        Assert.Contains("nothing was sent", m, StringComparison.Ordinal);
        Assert.DoesNotContain('\u2014', m);
        Assert.DoesNotContain('\u2013', m);
    }
}
