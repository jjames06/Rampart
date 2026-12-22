// CODEMAP FILE: tests/SiteCheck.Tests/ProxyTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
// Role: Locks the direct-connection rule: pinned connections never go through a proxy (a proxy would turn a HEAD or GET into a CONNECT sent to the website), and a network that only allows a proxy gets one plain message instead of a pile of Incomplete cards.
// Called by: dotnet test.
// Calls: Checker.PinnedHandler, Checker.ProxyConfiguredFor, Checker.StopsForProxy, Checker.ProxyLimitFor, Checker.ProxySetForAsync, Checker.ProxyOnlyMessage.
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
    // direct HTTPS answered, port 80 answered, proxy set, stops
    [InlineData(false, false, true, true)]
    [InlineData(false, true, true, false)]
    [InlineData(false, false, false, false)]
    [InlineData(false, true, false, false)]
    [InlineData(true, false, true, false)]
    [InlineData(true, true, true, false)]
    [InlineData(true, false, false, false)]
    public void Only_a_proxy_set_and_no_direct_answer_on_443_or_80_stops_the_check(bool httpsAnswered, bool port80Answered, bool proxySet, bool stops)
    {
        // If port 80 answers directly, the site is reachable without the proxy: give the normal
        // report (with its no-HTTPS result) and a proxy note, not the proxy-only stop.
        Assert.Equal(stops, Checker.StopsForProxy(httpsAnswered, port80Answered, proxySet));
    }

    [Fact]
    public void Proxy_note_in_the_report_matches_what_answered()
    {
        Assert.Null(Checker.ProxyLimitFor(proxySet: false, httpsAnswered: true));
        Assert.Null(Checker.ProxyLimitFor(proxySet: false, httpsAnswered: false));
        Assert.Equal(Checker.ProxyIgnoredLimit, Checker.ProxyLimitFor(proxySet: true, httpsAnswered: true));
        Assert.Equal(Checker.ProxyNoHttpsLimit, Checker.ProxyLimitFor(proxySet: true, httpsAnswered: false));
        var m = Checker.ProxyNoHttpsLimit;
        Assert.Contains("proxy", m, StringComparison.Ordinal);
        Assert.Contains("port 80", m, StringComparison.Ordinal);
        Assert.Contains("port 443", m, StringComparison.Ordinal);
        Assert.DoesNotContain((char)0x2014, m);
        Assert.DoesNotContain((char)0x2013, m);
    }

    [Fact]
    public async Task Proxy_setting_is_read_off_the_calling_thread_and_Escape_still_cancels()
    {
        // Reading Windows proxy settings can wait on WPAD or PAC discovery. That must not hold the
        // UI thread, and Stop this check (or Escape) must still end the check while it waits.
        using var gate = new ManualResetEventSlim(false);
        var callerThread = Environment.CurrentManagedThreadId;
        var probeThread = -1;
        var probeOnPool = false;
        // True only while ProxySetForAsync is still running on the caller's thread. The thread id alone is not
        // proof: once the caller awaits, the pool can reuse its thread for the probe (seen with random test order).
        var insideCall = false;
        var probeRanInsideCall = false;
        var context = new CountingContext();
        var previous = SynchronizationContext.Current;
        SynchronizationContext.SetSynchronizationContext(context);
        Task<bool> task;
        using var cts = new CancellationTokenSource();
        var clock = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            insideCall = true;
            task = Checker.ProxySetForAsync("www.example.com", cts.Token, _ =>
            {
                probeThread = Environment.CurrentManagedThreadId;
                probeRanInsideCall = Volatile.Read(ref insideCall) && probeThread == callerThread;
                probeOnPool = Thread.CurrentThread.IsThreadPoolThread;
                gate.Wait(TimeSpan.FromSeconds(30));
                return true;
            });
        }
        finally
        {
            Volatile.Write(ref insideCall, false);
            SynchronizationContext.SetSynchronizationContext(previous);
        }
        Assert.True(clock.ElapsedMilliseconds < 1000, "The call blocked its caller.");
        Assert.False(task.IsCompleted);
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task.WaitAsync(TimeSpan.FromSeconds(5)));
        gate.Set();
        for (var i = 0; i < 50 && probeThread == -1; i++) await Task.Delay(20);
        Assert.NotEqual(-1, probeThread);
        Assert.False(probeRanInsideCall, "The proxy lookup ran on the calling thread inside the call.");
        Assert.True(probeOnPool, "The proxy lookup did not run on a thread-pool thread.");
        Assert.Equal(0, context.Posts);
    }

    [Fact]
    public async Task Proxy_setting_result_comes_through()
    {
        Assert.True(await Checker.ProxySetForAsync("www.example.com", CancellationToken.None, _ => true));
        Assert.False(await Checker.ProxySetForAsync("www.example.com", CancellationToken.None, _ => false));
    }

    private sealed class CountingContext : SynchronizationContext
    {
        public int Posts;
        public override void Post(SendOrPostCallback d, object? state) { Interlocked.Increment(ref Posts); base.Post(d, state); }
        public override void Send(SendOrPostCallback d, object? state) { Interlocked.Increment(ref Posts); base.Send(d, state); }
    }

    [Fact]
    public void Proxy_message_is_plain_and_says_what_to_do()
    {
        var m = Checker.ProxyOnlyMessage;
        Assert.Contains("proxy", m, StringComparison.Ordinal);
        Assert.Contains("directly", m, StringComparison.Ordinal);
        Assert.Contains("port 80", m, StringComparison.Ordinal);
        Assert.DoesNotContain("No web page was requested", m, StringComparison.Ordinal);
        Assert.DoesNotContain((char)0x2014, m);
        Assert.DoesNotContain((char)0x2013, m);
        Assert.True(m.Length < 600);
        Assert.Contains("proxy", Checker.ProxyIgnoredLimit, StringComparison.Ordinal);
    }
    private static Checker.HttpResult Answer(int status, params (string Key, string Value)[] headers) =>
        AnswerWith(proxySet: true, status, headers);

    private static Checker.HttpResult AnswerWith(bool proxySet, int status, params (string Key, string Value)[] headers) =>
        Checker.Port80Result(status, headers.ToDictionary(h => h.Key, h => h.Value, StringComparer.OrdinalIgnoreCase), null, proxySet);

    [Theory]
    [InlineData(407, null, null, true)]                       // RFC 9110 15.5.8: 407 is a proxy's status
    [InlineData(403, "Proxy-Authenticate", "Basic", true)]    // RFC 9110 11.7.1: a proxy challenge
    [InlineData(200, "proxy-authenticate", "NTLM", true)]
    [InlineData(403, "Via", "1.1 varnish", false)]            // CDNs and reverse proxies send Via too (RFC 9110 7.6.3)
    [InlineData(301, "Via", "1.1 abc.cloudfront.net (CloudFront)", false)]
    [InlineData(301, null, null, false)]
    [InlineData(403, null, null, false)]
    public void A_proxy_answer_on_port_80_is_told_apart_from_the_site(int status, string? header, string? value, bool byProxy)
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (header is not null) headers[header] = value!;
        Assert.Equal(byProxy, Checker.IsProxyAnswer(status, headers));
    }

    [Fact]
    public void A_proxy_answer_on_port_80_counts_as_no_answer_from_the_site()
    {
        var r = Answer(407, ("Proxy-Authenticate", "Basic realm=\"corp\""));
        Assert.Null(r.Status);
        Assert.True(r.ByProxy);
        Assert.Contains("network", r.Note, StringComparison.Ordinal);
        var finding = Checker.HttpRedirectFinding(r);
        Assert.Equal(FindingState.Incomplete, finding.State);
        Assert.Contains("not from the site", finding.Observation, StringComparison.Ordinal);
        var site = Answer(301);
        Assert.Equal(301, site.Status);
        Assert.False(site.ByProxy);
    }

    [Theory]
    [InlineData(407, null, null)]
    [InlineData(200, "Proxy-Authenticate", "Basic realm=\"site\"")]
    [InlineData(301, "proxy-authenticate", "NTLM")]
    public void With_no_proxy_set_a_407_or_Proxy_Authenticate_answer_is_the_sites_own_port_80_answer(int status, string? header, string? value)
    {
        // No proxy is set on this computer, so nothing on this network is expected to answer for the
        // site: whatever answered port 80 is reported as the site's answer, as for any other status.
        var headers = header is null ? Array.Empty<(string, string)>() : new[] { (header, value!) };
        var r = AnswerWith(proxySet: false, status, headers);
        Assert.False(r.ByProxy);
        Assert.Equal(status, r.Status);
        Assert.Equal("Port 80 answered.", r.Note);
        var finding = Checker.HttpRedirectFinding(r);
        Assert.DoesNotContain("proxy", finding.Observation, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(status.ToString(System.Globalization.CultureInfo.InvariantCulture), finding.Observation, StringComparison.Ordinal);
    }

    [Fact]
    public void The_proxy_finding_says_the_answer_normally_comes_from_a_proxy_not_only()
    {
        var f = Checker.HttpRedirectFinding(Answer(407));
        Assert.DoesNotContain("which only a proxy sends", f.Method, StringComparison.Ordinal);
        Assert.Contains("an answer that normally comes from a proxy (status 407 or a Proxy-Authenticate header)", f.Method, StringComparison.Ordinal);
    }

    private sealed class CountingProbe
    {
        public int Calls;
        private readonly Checker.HttpResult _result;
        public CountingProbe(Checker.HttpResult result) => _result = result;
        public Task<Checker.HttpResult> Run() { Interlocked.Increment(ref Calls); return Task.FromResult(_result); }
    }

    [Fact]
    public async Task Proxy_set_and_no_HTTPS_tries_port_80_once_and_goes_on_to_the_report_when_the_site_answers()
    {
        var probe = new CountingProbe(Answer(301));
        var said = new List<string>();
        var step = await Checker.Port80StepAsync(httpsAnswered: false, proxySet: true, probe.Run, new SyncProgress(said));
        var http80 = await step;
        Assert.Equal(1, probe.Calls);
        Assert.Equal(301, http80.Status);
        Assert.Contains(said, m => m.Contains("port 80", StringComparison.Ordinal));
        // The report uses the same answer; port 80 is not asked twice.
        Assert.Same(http80, await step);
        Assert.Equal(1, probe.Calls);
    }

    [Fact]
    public async Task Proxy_set_and_only_a_proxy_answering_port_80_stops_with_the_proxy_message()
    {
        var probe = new CountingProbe(Answer(407, ("Proxy-Authenticate", "Basic")));
        var ex = await Assert.ThrowsAsync<CheckException>(() => Checker.Port80StepAsync(false, true, probe.Run, null));
        Assert.Equal(Checker.ProxyOnlyMessage, ex.Message);
        Assert.Equal(1, probe.Calls);
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, false)]
    public async Task Without_the_proxy_case_port_80_is_asked_once_with_the_other_probes(bool httpsAnswered, bool proxySet)
    {
        var probe = new CountingProbe(Answer(407));
        var step = await Checker.Port80StepAsync(httpsAnswered, proxySet, probe.Run, null);
        var r = await step;
        Assert.Equal(1, probe.Calls);
        Assert.True(r.ByProxy);
    }

    [Fact]
    public void A_later_HTTPS_answer_counts_so_the_report_does_not_contradict_the_note()
    {
        // TLS attempts failed, but the HTTPS HEAD or the homepage GET answered a moment later.
        var none = new Checker.HttpResult(null, new Dictionary<string, string>(), "no");
        var ok = new Checker.HttpResult(200, new Dictionary<string, string>(), "ok");
        Assert.True(Checker.HttpsAnsweredDirectly(tlsAnswered: true, none, none));
        Assert.True(Checker.HttpsAnsweredDirectly(tlsAnswered: false, ok, none));
        Assert.True(Checker.HttpsAnsweredDirectly(tlsAnswered: false, none, ok));
        Assert.False(Checker.HttpsAnsweredDirectly(tlsAnswered: false, none, none));
        Assert.Equal(Checker.ProxyIgnoredLimit, Checker.ProxyLimitFor(true, Checker.HttpsAnsweredDirectly(false, ok, none)));
    }

    [Fact]
    public void Port_80_note_says_the_answer_may_come_from_the_network()
    {
        var m = Checker.ProxyNoHttpsLimit;
        Assert.Contains("may have come from your network", m, StringComparison.Ordinal);
        Assert.Contains("rather than from the site", m, StringComparison.Ordinal);
        Assert.DoesNotContain("but HTTP on port 80 did,", m, StringComparison.Ordinal);
        Assert.DoesNotContain((char)0x2014, m);
        Assert.DoesNotContain((char)0x2013, m);
    }

    private sealed class SyncProgress(List<string> said) : IProgress<string>
    {
        public void Report(string value) => said.Add(value);
    }
}
