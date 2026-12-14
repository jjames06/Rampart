// CODEMAP FILE: tests/SiteCheck.Tests/LookupOutcomeTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
// Role: Locks how a failed DNS lookup is explained: offline (no network interface up) is told apart, a missing record still mentions the connection because Windows reports some offline lookups as host not found, and the MTA-STS and www/apex lookups use the same outcomes.
// Called by: dotnet test.
// Calls: Checker.ClassifyLookupError, Checker.NoPublicAddressMessage, Checker.PolicyHostStop, Checker.SiblingStop.
// Invariants: No network. Messages say nothing was sent and what to do, with no em or en dashes.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using System.Net.Sockets;
using SiteCheck.Core;

namespace SiteCheck.Tests;

public class LookupOutcomeTests
{
    [Theory]
    [InlineData(SocketError.HostNotFound, true, Checker.LookupOutcome.NoRecords)]
    [InlineData(SocketError.NoData, true, Checker.LookupOutcome.NoRecords)]
    [InlineData(SocketError.TryAgain, true, Checker.LookupOutcome.LookupFailed)]
    [InlineData(SocketError.TimedOut, true, Checker.LookupOutcome.LookupFailed)]
    [InlineData(SocketError.HostNotFound, false, Checker.LookupOutcome.Offline)]
    [InlineData(SocketError.TryAgain, false, Checker.LookupOutcome.Offline)]
    [InlineData(null, false, Checker.LookupOutcome.Offline)]
    [InlineData(null, true, Checker.LookupOutcome.LookupFailed)]
    public void A_failed_lookup_is_classified_by_error_and_network_state(SocketError? code, bool networkUp, Checker.LookupOutcome expected)
    {
        Assert.Equal(expected, Checker.ClassifyLookupError(code, networkUp));
    }

    [Fact]
    public void Offline_message_says_check_your_internet_connection()
    {
        var m = Checker.NoPublicAddressMessage(Checker.LookupOutcome.Offline);
        Assert.Contains("check your internet connection", m, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("nothing was sent", m, StringComparison.Ordinal);
    }

    [Fact]
    public void No_record_message_also_mentions_the_connection()
    {
        // Windows can report a lookup made while offline as "host not found", so this cannot be told apart reliably.
        var m = Checker.NoPublicAddressMessage(Checker.LookupOutcome.NoRecords);
        Assert.Contains("no A or AAAA record", m, StringComparison.Ordinal);
        Assert.Contains("internet connection", m, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(Checker.LookupOutcome.NoRecords, 404, "no public address")]
    [InlineData(Checker.LookupOutcome.OnlyBlocked, 404, "private or reserved")]
    [InlineData(Checker.LookupOutcome.LookupFailed, null, "did not answer")]
    [InlineData(Checker.LookupOutcome.Offline, null, "did not answer")]
    public void Mta_sts_policy_host_lookup_uses_the_same_outcomes(Checker.LookupOutcome outcome, int? status, string text)
    {
        var (s, note) = Checker.PolicyHostStop(outcome, "mta-sts.example.com");
        Assert.Equal(status, s);
        Assert.Contains(text, note, StringComparison.Ordinal);
        Assert.DoesNotContain((char)0x2014, note);
    }

    [Theory]
    [InlineData(Checker.LookupOutcome.NoRecords, FindingState.Present)]
    [InlineData(Checker.LookupOutcome.OnlyBlocked, FindingState.Present)]
    [InlineData(Checker.LookupOutcome.LookupFailed, FindingState.Incomplete)]
    [InlineData(Checker.LookupOutcome.Offline, FindingState.Incomplete)]
    public void Www_apex_sibling_lookup_failure_is_incomplete_not_missing(Checker.LookupOutcome outcome, FindingState expected)
    {
        var f = Checker.SiblingStop(outcome, "www.example.com", "example.com");
        Assert.Equal(expected, f.State);
        Assert.Equal("WWW and apex", f.Title);
    }
}
