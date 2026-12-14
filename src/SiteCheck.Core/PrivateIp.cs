// CODEMAP FILE: src/SiteCheck.Core/PrivateIp.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
// Role: Decide which resolved addresses Rampart may contact. IPv4: public unicast only (no RFC1918, loopback, link-local, CGNAT, benchmarking, documentation, IETF protocol, multicast, reserved, broadcast). IPv6: global unicast 2000::/3 only, minus the special-purpose blocks inside it (2001::/23 including Teredo, 2001:db8::/32, 2002::/16 6to4, 3fff::/20).
// Called by: Checker.ResolvePublicAsync after DNS (primary host, mta-sts and the www/apex sibling), and Checker connect paths through EnsureAllowed just before every socket opens.
// Calls: System.Net.IPAddress only.
// Invariants: If every A/AAAA is blocked, Checker throws and never opens a socket. Every IPv4-embedding IPv6 form (mapped, compatible, translated, NAT64, 6to4, Teredo) is blocked whatever IPv4 it carries. A zone id blocks. Text that is not a plain, canonical address literal is blocked (fail closed). The rows in tests/SiteCheck.Tests/data/address-parity.tsv are the contract; the company website (bastion-web src/lib/site-check/private-ip.ts) is tested against the same rows.
// Sisters: Bastion (bastion-hardening) hardens the local Windows PC. bastion-web is the public storefront and hosts /rampart plus the GitHub asset redirect. oli-web-kits client brochures should already 404 the probe paths this checker GETs.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace SiteCheck.Core;

/// <summary>
/// See docs/CODEMAP.md.
/// Addresses this tool must never contact. IPv6 is an allowlist: only global unicast
/// 2000::/3 can pass, minus the blocks inside it that the IANA IPv6 Special-Purpose Address
/// Registry marks as not globally reachable or that embed an IPv4 address. Policy and
/// sources: docs/what-is-checked.md (first section) and the header of tests/SiteCheck.Tests/data/address-parity.tsv.
/// </summary>
public static class PrivateIp
{
    /// <summary>Shown when a connection is refused at the last moment. Plain words, no dashes.</summary>
    public const string RefusedMessage =
        "Rampart did not connect, because the address it was about to use is private or reserved. " +
        "Nothing was sent to that address. Check that the hostname's public DNS records point at a public address, then try again.";

    private static readonly Regex V4Part = new(@"^(0|[1-9][0-9]{0,2})\z", RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex V6Chars = new(@"^[0-9a-f:.]+\z", RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex Hextet = new(@"^[0-9a-f]{1,4}\z", RegexOptions.CultureInvariant | RegexOptions.Compiled);

    /// <summary>True when Rampart must not contact this address. Null is blocked.</summary>
    public static bool IsBlocked(IPAddress? ip)
    {
        if (ip is null) return true;
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            return IsBlockedV4(ip.GetAddressBytes());
        }
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            // A zone id only makes sense for a scoped (link-local) address, which is never a website.
            if (ip.ScopeId != 0) return true;
            var b = ip.GetAddressBytes();
            var words = new int[8];
            for (var i = 0; i < 8; i++) words[i] = (b[2 * i] << 8) | b[2 * i + 1];
            return IsBlockedV6(words);
        }
        return true;
    }

    /// <summary>
    /// Text form. Only a plain, canonical literal can pass: dotted-decimal IPv4 with four parts and
    /// no leading zeros, or an IPv6 literal without brackets or a zone id. Anything else, including
    /// 127.1, 0x7f.1, 2130706433, spaces and empty text, is blocked (fail closed). This matches the
    /// website's isBlockedIp row for row; .NET's own IPAddress.TryParse is more lenient, so it is
    /// not used here.
    /// </summary>
    public static bool IsBlocked(string? text)
    {
        if (string.IsNullOrEmpty(text)) return true;
        if (text.Contains(':'))
        {
            var words = ParseV6(text);
            return words is null || IsBlockedV6(words);
        }
        var v4 = ParseV4(text);
        return v4 is null || IsBlockedV4(v4);
    }

    /// <summary>
    /// Last check before a socket opens. Throws <see cref="CheckException"/> with
    /// <see cref="RefusedMessage"/> when the address is blocked, so nothing is sent.
    /// </summary>
    public static void EnsureAllowed(IPAddress? ip)
    {
        if (IsBlocked(ip)) throw new CheckException(RefusedMessage);
    }

    private static bool IsBlockedV4(byte[] p)
    {
        if (p.Length != 4) return true;
        int a = p[0], b = p[1], c = p[2];
        if (a is 0 or 10 or 127) return true;                 // this network, private use, loopback
        if (a == 169 && b == 254) return true;                // link local (and cloud metadata)
        if (a == 172 && b is >= 16 and <= 31) return true;    // private use
        if (a == 192 && b == 168) return true;                // private use
        if (a == 100 && b is >= 64 and <= 127) return true;   // shared address space (CGNAT)
        if (a == 192 && b == 0 && c is 0 or 2) return true;   // IETF protocol assignments, TEST-NET-1
        if (a == 198 && b is 18 or 19) return true;           // benchmarking
        if (a == 198 && b == 51 && c == 100) return true;     // TEST-NET-2
        if (a == 203 && b == 0 && c == 113) return true;      // TEST-NET-3
        if (a >= 224) return true;                            // multicast, reserved, limited broadcast
        return false;
    }

    private static bool IsBlockedV6(int[] w)
    {
        if (w.Length != 8) return true;
        int w0 = w[0], w1 = w[1];

        // Allow only global unicast 2000::/3. This blocks ::/128, ::1, IPv4-mapped ::ffff:0:0/96,
        // IPv4-compatible ::/96, IPv4-translated ::ffff:0:0:0/96, NAT64 64:ff9b::/96 and
        // 64:ff9b:1::/48, discard 100::/64, dummy 100:0:0:1::/64, SRv6 5f00::/16, unique-local
        // fc00::/7, link-local fe80::/10, site-local fec0::/10, multicast ff00::/8 and every
        // other range IANA has not allocated for global unicast.
        if ((w0 & 0xe000) != 0x2000) return true;

        // 2001::/23 IETF protocol assignments (Teredo 2001::/32, benchmarking 2001:2::/48, AMT,
        // ORCHID, drone IDs and anycast service addresses). None is a website host.
        if (w0 == 0x2001 && w1 < 0x0200) return true;
        if (w0 == 0x2001 && w1 == 0x0db8) return true;          // documentation 2001:db8::/32
        if (w0 == 0x2002) return true;                          // 6to4 embeds an IPv4 address
        if (w0 == 0x3fff && (w1 & 0xf000) == 0) return true;    // documentation 3fff::/20

        return false;
    }

    private static byte[]? ParseV4(string text)
    {
        var parts = text.Split('.');
        if (parts.Length != 4) return null;
        var outBytes = new byte[4];
        for (var i = 0; i < 4; i++)
        {
            if (!V4Part.IsMatch(parts[i])) return null;
            var n = int.Parse(parts[i], System.Globalization.CultureInfo.InvariantCulture);
            if (n > 255) return null;
            outBytes[i] = (byte)n;
        }
        return outBytes;
    }

    /// <summary>
    /// Expand an IPv6 literal to exactly 8 hextets. A dotted IPv4 tail becomes the last two
    /// hextets. Returns null for anything that is not a plain, valid literal, including zone ids.
    /// Line-for-line port of parseV6 in the website's private-ip.ts.
    /// </summary>
    private static int[]? ParseV6(string text)
    {
        if (text.Length is 0 or > 45) return null;
        var x = text.ToLowerInvariant();
        if (!V6Chars.IsMatch(x)) return null;
        var halves = x.Split("::");
        if (halves.Length > 2) return null;
        static List<string> Groups(string s) => s.Length == 0 ? new List<string>() : s.Split(':').ToList();
        var left = Groups(halves[0]);
        var right = halves.Length == 2 ? Groups(halves[1]) : new List<string>();

        var tail = Array.Empty<int>();
        var last = right.Count > 0 ? right[^1] : left.Count > 0 ? left[^1] : null;
        if (last is not null && last.Contains('.'))
        {
            // The dotted part must end the address: "1.2.3.4::" is not a valid literal.
            if (halves.Length == 2 && right.Count == 0) return null;
            var v4 = ParseV4(last);
            if (v4 is null) return null;
            tail = new[] { (v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3] };
            if (right.Count > 0) right.RemoveAt(right.Count - 1);
            else left.RemoveAt(left.Count - 1);
        }

        var l = new List<int>();
        foreach (var g in left)
        {
            if (!Hextet.IsMatch(g)) return null;
            l.Add(Convert.ToInt32(g, 16));
        }
        var r = new List<int>();
        foreach (var g in right)
        {
            if (!Hextet.IsMatch(g)) return null;
            r.Add(Convert.ToInt32(g, 16));
        }

        var used = l.Count + r.Count + tail.Length;
        int[] words;
        if (halves.Length == 2)
        {
            if (used > 7) return null;
            words = l.Concat(Enumerable.Repeat(0, 8 - used)).Concat(r).Concat(tail).ToArray();
        }
        else
        {
            if (used != 8) return null;
            words = l.Concat(tail).ToArray();
        }
        return words.Length == 8 ? words : null;
    }
}
