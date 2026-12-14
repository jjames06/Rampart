// CODEMAP FILE: tests/SiteCheck.Tests/ProxyTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
// Role: Locks the direct-connection rule: pinned connections never go through a proxy (a proxy would turn a HEAD or GET into a CONNECT sent to the website), and a network that only allows a proxy gets one plain message instead of a pile of Incomplete cards.
// Called by: dotnet test.
// Calls: Checker.PinnedHandler, Checker.ProxyConfiguredFor, Checker.StopsForProxy, Checker.ProxyOnlyMessage.
// Invariants: No network. GET and HEAD only, pinned to a checked public address.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using System.Net;
using SiteCheck.Core;

namespace SiteCheck.Tests;

public class ProxyTests
{
    private static readonly IPAddress PublicIp = IPAddress.Parse("93.184.215.14");

    [Theory]
    [InlineData(443)]
    [InlineData(80)]
    public void Pinned_connections_never_use_a_proxy(int port)
    {
        using var handler = Checker.PinnedHandler("www.example.com", PublicIp, port);
        Assert.False(handler.UseProxy);
        Assert.Null(handler.Proxy);
    }

    [Fact]
    public void A_set_proxy_is_detected_and_a_missing_or_bypassed_one_is_not()
    {
        var target = new Uri("https://www.example.com/");
        Assert.True(Checker.ProxyConfiguredFor(target, new WebProxy("http://127.0.0.1:9")));
        Assert.False(Checker.ProxyConfiguredFor(target, null));
        Assert.False(Checker.ProxyConfiguredFor(target, new WebProxy()));
        Assert.False(Checker.ProxyConfiguredFor(target, new WebProxy("http://127.0.0.1:9", false, new[] { @"www\.example\.com" })));
    }

    [Theory]
    [InlineData(false, true, true)]
    [InlineData(false, false, false)]
    [InlineData(true, true, false)]
    [InlineData(true, false, false)]
    public void Only_a_proxy_set_and_no_direct_answer_stops_the_check(bool directAnswered, bool proxySet, bool stops)
    {
        Assert.Equal(stops, Checker.StopsForProxy(directAnswered, proxySet));
    }

    [Fact]
    public void Proxy_message_is_plain_and_says_what_to_do()
    {
        var m = Checker.ProxyOnlyMessage;
        Assert.Contains("proxy", m, StringComparison.Ordinal);
        Assert.Contains("directly", m, StringComparison.Ordinal);
        Assert.Contains("No web page was requested", m, StringComparison.Ordinal);
        Assert.DoesNotContain((char)0x2014, m);
        Assert.DoesNotContain((char)0x2013, m);
        Assert.True(m.Length < 600);
        Assert.Contains("proxy", Checker.ProxyIgnoredLimit, StringComparison.Ordinal);
    }
}
