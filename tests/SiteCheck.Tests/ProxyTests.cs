// CODEMAP FILE: tests/SiteCheck.Tests/ProxyTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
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
        var context = new CountingContext();
        var previous = SynchronizationContext.Current;
        SynchronizationContext.SetSynchronizationContext(context);
        Task<bool> task;
        using var cts = new CancellationTokenSource();
        var clock = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            task = Checker.ProxySetForAsync("www.example.com", cts.Token, _ =>
            {
                probeThread = Environment.CurrentManagedThreadId;
                probeOnPool = Thread.CurrentThread.IsThreadPoolThread;
                gate.Wait(TimeSpan.FromSeconds(30));
                return true;
            });
        }
        finally
        {
            SynchronizationContext.SetSynchronizationContext(previous);
        }
        Assert.True(clock.ElapsedMilliseconds < 1000, "The call blocked its caller.");
        Assert.False(task.IsCompleted);
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task.WaitAsync(TimeSpan.FromSeconds(5)));
        gate.Set();
        for (var i = 0; i < 50 && probeThread == -1; i++) await Task.Delay(20);
        Assert.NotEqual(callerThread, probeThread);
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
}
