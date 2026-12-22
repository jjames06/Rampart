// CODEMAP FILE: tests/SiteCheck.Tests/ConnectRefusalTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
// Role: Locks that a connection refused at the last moment (PrivateIp.EnsureAllowed in the connect callback) is reported with PrivateIp.RefusedMessage, not as a timeout.
// Called by: dotnet test.
// Calls: Checker.ProbeHttpsAsync, Checker.ReadHomepageAsync, Checker.ProbeHttpPort80Async, Checker.HttpsFinding.
// Invariants: No network: the refused address is loopback and the refusal happens before any socket opens.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using System.Net;
using SiteCheck.Core;

namespace SiteCheck.Tests;

public class ConnectRefusalTests
{
    [Fact]
    public async Task Https_refused_at_connect_says_why_not_timeout()
    {
        var r = await Checker.ProbeHttpsAsync("www.example.com", IPAddress.Loopback, CancellationToken.None);
        Assert.Equal(PrivateIp.RefusedMessage, r.Note);
        var f = Checker.HttpsFinding(r);
        Assert.Equal(FindingState.Incomplete, f.State);
        Assert.Equal(PrivateIp.RefusedMessage, f.Observation);
        Assert.DoesNotContain("time limit", f.Observation, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Homepage_and_port_80_refused_at_connect_say_why()
    {
        var page = await Checker.ReadHomepageAsync("www.example.com", IPAddress.Parse("10.0.0.1"), CancellationToken.None);
        Assert.Equal(PrivateIp.RefusedMessage, page.Note);
        var http80 = await Checker.ProbeHttpPort80Async("www.example.com", IPAddress.Parse("::1"), proxySet: false, CancellationToken.None);
        Assert.Equal(PrivateIp.RefusedMessage, http80.Note);
    }
}
