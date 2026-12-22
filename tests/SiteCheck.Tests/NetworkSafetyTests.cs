// CODEMAP FILE: tests/SiteCheck.Tests/NetworkSafetyTests.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
// Role: Proves the network safety limits without a real connection (P24): a whole check runs against a fake site through TestNetwork, and the tests read what Rampart really sent and read: the 8 second limit on every HTTP client, the exact User-Agent and GET or HEAD only on every request, how many bytes of each body were read (256, 64, 16, 8 and 4 KiB caps), the DNS client's settings, and that no DNS query is sent for a name that fails Hostname.IsSafeDnsName.
// Called by: dotnet test.
// Calls: Checker.RunAsync, Checker.NewClient, Checker.PinnedHandler, DnsTxt, TestNetwork, DnsClient record types.
// Invariants: No network. TestNetwork refuses any part without a fake, and TLS is never opened while it is set. Every limit is written here as an explicit number, never read back from the product constant.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using System.Collections.Concurrent;
using System.Net;
using System.Reflection;
using DnsClient;
using DnsClient.Protocol;
using SiteCheck.Core;

namespace SiteCheck.Tests;

/// <summary>A DnsClient query object that records each query and answers from a function. Anything else throws.</summary>
public class FakeDns : DispatchProxy
{
    public ConcurrentQueue<(string Name, QueryType Type)> Calls { get; } = new();
    public Func<string, QueryType, IReadOnlyList<DnsResourceRecord>> Answer { get; set; } = (_, _) => Array.Empty<DnsResourceRecord>();
    /// <summary>The response code in the answer header: NoError unless a test sets SERVFAIL, NXDOMAIN and so on.</summary>
    public Func<string, QueryType, DnsHeaderResponseCode> Code { get; set; } = (_, _) => DnsHeaderResponseCode.NoError;

    public static FakeDns Create(out IDnsQuery query)
    {
        query = Create<IDnsQuery, FakeDns>();
        return (FakeDns)(object)query;
    }

    protected override object? Invoke(MethodInfo? method, object?[]? args)
    {
        if (method?.Name == "QueryAsync" && args is [string name, QueryType type, ..])
        {
            Calls.Enqueue((name, type));
            return Task.FromResult(FakeResponse.Of(Answer(name, type), Code(name, type)));
        }
        throw new InvalidOperationException("FakeDns does not answer " + method?.Name + ". Add it if Rampart now uses it.");
    }
}

/// <summary>A DNS answer with only the answer records and the response code set.</summary>
public class FakeResponse : DispatchProxy
{
    private IReadOnlyList<DnsResourceRecord> _answers = Array.Empty<DnsResourceRecord>();
    private DnsHeaderResponseCode _code = DnsHeaderResponseCode.NoError;

    public static IDnsQueryResponse Of(IReadOnlyList<DnsResourceRecord> answers, DnsHeaderResponseCode code = DnsHeaderResponseCode.NoError)
    {
        var r = Create<IDnsQueryResponse, FakeResponse>();
        ((FakeResponse)(object)r)._answers = answers;
        ((FakeResponse)(object)r)._code = code;
        return r;
    }

    protected override object? Invoke(MethodInfo? method, object?[]? args) => method?.Name switch
    {
        "get_Answers" => _answers,
        "get_AllRecords" => _answers,
        "get_HasError" => _code != DnsHeaderResponseCode.NoError,
        "get_ErrorMessage" => _code == DnsHeaderResponseCode.NoError ? "" : _code.ToString(),
        // The low four bits of the header flags are the response code (RFC 1035 section 4.1.1).
        "get_Header" => new DnsResponseHeader(1, (ushort)_code, 1, _answers.Count, 0, 0),
        _ => throw new InvalidOperationException("FakeResponse has no " + method?.Name + ". Add it if Rampart now reads it."),
    };
}

public class NetworkSafetyTests
{
    private const string Host = "example.com";
    private const string UserAgent = "operation-locked-in-rampart/1.9.6";
    private static readonly IPAddress PublicAddress = IPAddress.Parse("93.184.215.14");

    /// <summary>A body larger than every cap, that counts how many bytes Rampart took from it.</summary>
    private sealed class CountingBody : Stream
    {
        private readonly int _size;
        private int _given;
        public CountingBody(int size) => _size = size;
        public int Taken => Volatile.Read(ref _given);
        public override int Read(byte[] buffer, int offset, int count)
        {
            var n = Math.Min(count, _size - _given);
            if (n <= 0) return 0;
            Array.Fill(buffer, (byte)'a', offset, n);
            Interlocked.Add(ref _given, n);
            return n;
        }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed record Sent(string Host, int Port, string Method, string Url, string Path, string[] UserAgents, CountingBody Body);

    private sealed class FakeSite : HttpMessageHandler
    {
        private readonly string _host;
        private readonly int _port;
        private readonly ConcurrentQueue<Sent> _log;
        public FakeSite(string host, int port, ConcurrentQueue<Sent> log) { _host = host; _port = port; _log = log; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = new CountingBody(300 * 1024);
            var ua = request.Headers.TryGetValues("User-Agent", out var v) ? v.ToArray() : Array.Empty<string>();
            _log.Enqueue(new Sent(_host, _port, request.Method.Method, request.RequestUri!.ToString(), request.RequestUri.PathAndQuery, ua, body));
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(body), RequestMessage = request });
        }
    }

    private sealed record Run(CheckReport Report, Sent[] Requests, HttpClient[] Clients, (string Name, QueryType Type)[] Queries);

    private static async Task<Run> CheckFakeSite(CheckScope scope, Action<FakeDns>? setDns = null, string host = Host)
    {
        var log = new ConcurrentQueue<Sent>();
        var clients = new ConcurrentQueue<HttpClient>();
        var dns = FakeDns.Create(out var query);
        setDns?.Invoke(dns);
        TestNetwork.Current.Value = new TestNetwork
        {
            Handler = (host, _, port) => new FakeSite(host, port, log),
            Resolve = (_, _) => Task.FromResult(new[] { PublicAddress }),
            Dns = query,
            ClientCreated = clients.Enqueue,
        };
        try
        {
            var report = await Checker.RunAsync(host, null, CancellationToken.None, scope);
            return new Run(report, log.ToArray(), clients.ToArray(), dns.Calls.ToArray());
        }
        finally
        {
            TestNetwork.Current.Value = null;
        }
    }

    [Fact]
    public async Task Every_http_client_has_the_8_second_limit()
    {
        var run = await CheckFakeSite(CheckScope.AuthorizedAssessment);
        Assert.True(run.Clients.Length >= 10, $"Only {run.Clients.Length} HTTP clients were made for a whole check.");
        var wrong = run.Clients.Where(c => c.Timeout != TimeSpan.FromSeconds(8)).Select(c => c.Timeout).ToList();
        Assert.True(wrong.Count == 0, "These HTTP clients do not stop after 8 seconds: " + string.Join(", ", wrong));
    }

    [Fact]
    public async Task Every_request_names_Rampart_exactly_and_only_reads()
    {
        var run = await CheckFakeSite(CheckScope.AuthorizedAssessment);
        Assert.True(run.Requests.Length > 30, $"Only {run.Requests.Length} requests were sent for a whole check.");
        var badAgent = run.Requests.Where(r => r.UserAgents.Length != 1 || r.UserAgents[0] != UserAgent).Select(r => $"{r.Method} {r.Url}: [{string.Join("|", r.UserAgents)}]").ToList();
        Assert.True(badAgent.Count == 0, $"These requests do not send exactly \"User-Agent: {UserAgent}\":\n" + string.Join("\n", badAgent.Take(10)));
        var notRead = run.Requests.Where(r => r.Method is not ("GET" or "HEAD")).Select(r => $"{r.Method} {r.Url}").ToList();
        Assert.True(notRead.Count == 0, "Rampart only reads (GET and HEAD), but sent: " + string.Join(", ", notRead));
        // Each part of the check was asked: the HTTPS HEAD, the homepage, port 80, the www sibling and the mta-sts host.
        Assert.Contains(run.Requests, r => r is { Method: "HEAD", Url: "https://example.com/" });
        Assert.Contains(run.Requests, r => r is { Method: "GET", Url: "https://example.com/" });
        Assert.Contains(run.Requests, r => r is { Method: "HEAD", Url: "http://example.com/", Port: 80 });
        Assert.Contains(run.Requests, r => r is { Method: "HEAD", Url: "https://www.example.com/" });
        Assert.Contains(run.Requests, r => r is { Method: "GET", Url: "https://mta-sts.example.com/.well-known/mta-sts.txt" });
    }

    [Theory]
    [InlineData(CheckScope.Standard)]
    [InlineData(CheckScope.AuthorizedAssessment)]
    public async Task Every_body_is_read_only_up_to_its_cap(CheckScope scope)
    {
        var run = await CheckFakeSite(scope);
        // What each GET may read, written out here (not read from Checker), so changing a cap fails this test.
        var expected = new List<(string Host, string Path, int Bytes)> { (Host, "/", 256 * 1024) };
        expected.AddRange(LoginSurface.Paths.Select(p => (Host, p, 64 * 1024)));
        var extra = ExposedSurface.Paths.Concat(PeopleSoftSurface.Paths).Concat(EnterpriseSurface.AllPaths)
            .Concat(WellKnownIdpSurface.Paths).Distinct(StringComparer.Ordinal);
        expected.AddRange(extra.Select(p => (Host, p, 8 * 1024)));
        if (scope == CheckScope.AuthorizedAssessment)
        {
            expected.Add((Host, "/.well-known/security.txt", 16 * 1024));
            expected.Add((Host, "/robots.txt", 16 * 1024));
            expected.Add((Host, "/.well-known/change-password", 4 * 1024));
            expected.Add(("mta-sts.example.com", "/.well-known/mta-sts.txt", 16 * 1024));
        }
        string Key((string Host, string Path, int Bytes) e) => $"{e.Host}{e.Path} read {e.Bytes} bytes";
        var want = expected.Select(Key).OrderBy(s => s, StringComparer.Ordinal).ToList();
        var got = run.Requests.Where(r => r.Method == "GET")
            .Select(r => Key((r.Host, Uri.UnescapeDataString(r.Path), r.Body.Taken))).OrderBy(s => s, StringComparer.Ordinal).ToList();
        var missing = want.Except(got).ToList();
        var unexpected = got.Except(want).ToList();
        Assert.True(missing.Count == 0 && unexpected.Count == 0 && want.Count == got.Count,
            $"The bytes read from each 300 KiB body do not match the caps ({got.Count} reads, {want.Count} expected).\n" +
            "Expected but not seen:\n  " + string.Join("\n  ", missing.Take(10)) + "\nSeen but not expected:\n  " + string.Join("\n  ", unexpected.Take(10)));
        // A HEAD never reads a body.
        Assert.All(run.Requests.Where(r => r.Method == "HEAD"), r => Assert.Equal(0, r.Body.Taken));
    }

    [Fact]
    public void The_direct_connection_handler_keeps_its_limits()
    {
        using var h = Checker.PinnedHandler(Host, PublicAddress, 443);
        Assert.Equal(TimeSpan.FromSeconds(8), h.ConnectTimeout);
        Assert.False(h.AllowAutoRedirect);
        Assert.False(h.UseProxy);
        Assert.Equal(Host, h.SslOptions.TargetHost);
        Assert.Equal(DecompressionMethods.All, h.AutomaticDecompression);
        // Rampart reports on the certificate itself (CertificateFinding), so the connection accepts any certificate
        // and the report, not the handshake, says what is wrong with it.
        Assert.NotNull(h.SslOptions.RemoteCertificateValidationCallback);
        Assert.True(h.SslOptions.RemoteCertificateValidationCallback!(this, null, null, System.Net.Security.SslPolicyErrors.RemoteCertificateNameMismatch));
        Assert.NotNull(h.ConnectCallback);
    }

    [Fact]
    public async Task The_direct_connection_checks_the_pinned_address_before_it_connects()
    {
        // A listener on this PC's loopback address. The handler is pinned to it; the address guard must refuse it
        // before any socket opens, whatever the request asked for (the connection context is not used at all).
        var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            using var h = Checker.PinnedHandler(Host, IPAddress.Loopback, port);
            var ex = await Assert.ThrowsAsync<CheckException>(async () => await h.ConnectCallback!(null!, CancellationToken.None));
            Assert.Equal(PrivateIp.RefusedMessage, ex.Message);
            await Task.Delay(200);
            Assert.False(listener.Pending(), "The direct connection opened a socket to a refused (loopback) address before checking it.");
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public void Checker_makes_its_http_clients_in_one_place_only()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        string? path = null;
        for (; dir is not null && path is null; dir = dir.Parent)
        {
            var c = Path.Combine(dir.FullName, "src", "SiteCheck.Core", "Checker.cs");
            if (File.Exists(c)) path = c;
        }
        Assert.True(path is not null, "src/SiteCheck.Core/Checker.cs was not found above the test folder.");
        var source = File.ReadAllText(path!);
        // "new HttpClient(" and "HttpClient name = new(" both make one.
        var count = System.Text.RegularExpressions.Regex.Matches(source, @"new\s+HttpClient\s*\(|HttpClient\??\s+\w+\s*=\s*new\s*\(").Count;
        Assert.True(count == 1, $"Checker.cs makes an HttpClient in {count} places. Use NewClient, so every request has the 8 second limit the tests check.");
    }

    [Fact]
    public void The_dns_client_keeps_its_settings()
    {
        var s = DnsTxt.DefaultClient.Settings;
        Assert.Equal(TimeSpan.FromSeconds(4), s.Timeout);
        Assert.Equal(1, s.Retries);
        Assert.True(s.UseCache);
        Assert.False(s.ThrowDnsErrors);
    }

    private static ResourceRecordInfo Info(string name, ResourceRecordType type) => new(name, type, QueryClass.IN, 300, 0);

    private static async Task<(IReadOnlyList<string> Result, (string Name, QueryType Type)[] Calls)> Ask(
        Func<string, CancellationToken, Task<IReadOnlyList<string>>> query, string name, Func<string, QueryType, IReadOnlyList<DnsResourceRecord>> answer)
    {
        var dns = FakeDns.Create(out var q);
        dns.Answer = answer;
        TestNetwork.Current.Value = new TestNetwork { Dns = q };
        try
        {
            var result = await query(name, CancellationToken.None);
            return (result, dns.Calls.ToArray());
        }
        finally
        {
            TestNetwork.Current.Value = null;
        }
    }

    public static IEnumerable<object[]> Queries() => new[]
    {
        new object[] { "TXT", QueryType.TXT },
        new object[] { "MX", QueryType.MX },
        new object[] { "NS", QueryType.NS },
        new object[] { "DS", QueryType.DS },
        new object[] { "DNSKEY", QueryType.DNSKEY },
        new object[] { "CAA", QueryType.CAA },
    };

    private static Func<string, CancellationToken, Task<IReadOnlyList<string>>> For(string kind) => kind switch
    {
        "TXT" => DnsTxt.QueryAsync,
        "MX" => DnsTxt.QueryMxAsync,
        "NS" => DnsTxt.QueryNsAsync,
        "DS" => DnsTxt.QueryDsAsync,
        "DNSKEY" => DnsTxt.QueryDnsKeyAsync,
        _ => DnsTxt.QueryCaaAsync,
    };

    private static IReadOnlyList<DnsResourceRecord> AnswerFor(string name, QueryType type) => type switch
    {
        QueryType.TXT => new DnsResourceRecord[] { new TxtRecord(Info(name, ResourceRecordType.TXT), new[] { "v=spf1 ", "-all" }, new[] { "v=spf1 ", "-all" }), new TxtRecord(Info(name, ResourceRecordType.TXT), new[] { " " }, new[] { " " }) },
        QueryType.MX => new DnsResourceRecord[] { new MxRecord(Info(name, ResourceRecordType.MX), 20, DnsString.Parse("b.example.net.")), new MxRecord(Info(name, ResourceRecordType.MX), 10, DnsString.Parse("a.example.net.")) },
        QueryType.NS => new DnsResourceRecord[] { new NsRecord(Info(name, ResourceRecordType.NS), DnsString.Parse("NS2.example.net.")), new NsRecord(Info(name, ResourceRecordType.NS), DnsString.Parse("ns1.example.net.")), new NsRecord(Info(name, ResourceRecordType.NS), DnsString.Parse("ns2.example.net.")) },
        QueryType.CAA => new DnsResourceRecord[] { new CaaRecord(Info(name, ResourceRecordType.CAA), 0, "issue", "letsencrypt.org"), new TxtRecord(Info(name, ResourceRecordType.TXT), new[] { "other record" }, new[] { "other record" }) },
        _ => new DnsResourceRecord[] { new TxtRecord(Info(name, ResourceRecordType.TXT), new[] { "record" }, new[] { "record" }) },
    };

    [Theory]
    [MemberData(nameof(Queries))]
    public async Task No_dns_query_is_sent_for_a_name_that_is_not_safe(string kind, QueryType type)
    {
        // Each name fails Hostname.IsSafeDnsName for its own reason; every other part is a normal public name.
        foreach (var bad in new[] { "exa mple.com", "localhost", "10.0.0.1", new string('a', 250) + ".com", "" })
        {
            var (result, calls) = await Ask(For(kind), bad, AnswerFor);
            Assert.True(calls.Length == 0, $"A {kind} query was sent for \"{bad}\", which is not a safe DNS name.");
            Assert.Empty(result);
        }
        var (ok, okCalls) = await Ask(For(kind), "example.com", AnswerFor);
        Assert.Equal(new[] { ("example.com", type) }, okCalls);
        Assert.NotEmpty(ok);
    }

    [Fact]
    public async Task Dns_answers_are_read_the_way_the_report_shows_them()
    {
        Assert.Equal(new[] { "v=spf1 -all" }, (await Ask(DnsTxt.QueryAsync, Host, AnswerFor)).Result);
        Assert.Equal(new[] { "10 a.example.net.", "20 b.example.net." }, (await Ask(DnsTxt.QueryMxAsync, Host, AnswerFor)).Result);
        Assert.Equal(new[] { "ns1.example.net", "NS2.example.net" }, (await Ask(DnsTxt.QueryNsAsync, Host, AnswerFor)).Result);
        var caa = (await Ask(DnsTxt.QueryCaaAsync, Host, AnswerFor)).Result;
        Assert.Single(caa);
        Assert.Contains("letsencrypt.org", caa[0]);
    }

    [Fact]
    public async Task A_dns_failure_gives_no_records_and_a_cancel_still_stops()
    {
        var (result, _) = await Ask(DnsTxt.QueryAsync, Host, (_, _) => throw new DnsResponseException("refused"));
        Assert.Empty(result);
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Ask((n, _) => DnsTxt.QueryAsync(n, cts.Token), Host,
            (_, _) => throw new OperationCanceledException(cts.Token)));
    }

    [Fact]
    public async Task A_version_pattern_that_runs_out_of_time_marks_the_stack_could_not_complete_and_keeps_the_rest()
    {
        // The fake homepage is 256 KB of "a": (a+)+b backtracks for far longer than 1 ms on it.
        AdvisoryDb.TestPatterns.Value = new List<(string, IReadOnlyList<System.Text.RegularExpressions.Regex>)>
        {
            ("Planted slow", new[] { new System.Text.RegularExpressions.Regex("(a+)+b", System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromMilliseconds(1)) }),
            ("Planted fast", new[] { new System.Text.RegularExpressions.Regex("(aaa)") }),
        };
        try
        {
            var run = await CheckFakeSite(CheckScope.Standard);
            var stack = run.Report.Findings.Where(f => f.Title == "Advertised stack" && f.State == FindingState.Incomplete).ToList();
            var finding = Assert.Single(stack);
            Assert.Contains("Planted slow", finding.Observation);
            Assert.DoesNotContain("Planted fast", finding.Observation);
            Assert.Contains(run.Report.Stack, h => h.Product == "Planted fast" && h.Version == "aaa");
            Assert.DoesNotContain(run.Report.Stack, h => h.Product == "Planted slow");
        }
        finally
        {
            AdvisoryDb.TestPatterns.Value = null;
        }
    }

    [Fact]
    public async Task With_fakes_on_a_part_without_a_fake_refuses_instead_of_using_the_network()
    {
        var seen = new ConcurrentQueue<Exception>();
        TestNetwork.Current.Value = new TestNetwork { DnsErrorSeen = seen.Enqueue };
        try
        {
            var dns = await DnsTxt.QueryAsync(Host, CancellationToken.None);
            Assert.Empty(dns);
            // The empty answer must come from the refusal, not from a real query that found nothing.
            var refused = Assert.Single(seen);
            Assert.IsType<InvalidOperationException>(refused);
            Assert.Contains("without Dns", refused.Message);
            var ex = Assert.Throws<InvalidOperationException>(() => Checker.Handler(Host, PublicAddress, 443));
            Assert.Contains("without a Handler", ex.Message);
        }
        finally
        {
            TestNetwork.Current.Value = null;
        }
    }

    // Every DNS check that can say a record is missing. Nameservers is checked on its own below.
    private static readonly string[] DnsChecks = { "SPF", "DMARC", "MX", "CAA", "DNSSEC", "DKIM", "MTA-STS DNS", "BIMI", "TLS-RPT" };

    [Theory]
    [InlineData("timeout")]
    [InlineData("SERVFAIL")]
    [InlineData("REFUSED")]
    public async Task A_dns_lookup_that_did_not_complete_says_so_and_never_says_no_record(string how)
    {
        var run = await CheckFakeSite(CheckScope.AuthorizedAssessment, dns =>
        {
            if (how == "timeout")
                dns.Answer = (_, _) => throw new DnsResponseException(DnsResponseCode.ConnectionTimeout, "No response from the DNS server.");
            else
                dns.Code = (_, _) => how == "SERVFAIL" ? DnsHeaderResponseCode.ServerFailure : DnsHeaderResponseCode.Refused;
        });
        foreach (var title in DnsChecks)
        {
            var f = run.Report.Findings.SingleOrDefault(x => x.Title == title);
            Assert.True(f is not null, $"No {title} finding in the report.");
            Assert.True(f!.State == FindingState.Incomplete,
                $"After a DNS {how} the {title} finding is {f.State}: \"{f.Observation}\". A lookup that did not complete must be Incomplete, not Not found.");
            Assert.Contains($"could not complete the DNS check for {title}", f.Observation);
            Assert.Contains("not the same as no record", f.Observation);
            Assert.Contains("run the check again", f.Observation);
            Assert.DoesNotContain("was found", f.Observation);
        }
        var ns = run.Report.Findings.Single(x => x.Title == "Nameservers");
        Assert.Equal(FindingState.Incomplete, ns.State);
        Assert.Contains("could not complete the DNS check for Nameservers", ns.Observation);
        // Without nameservers the edge is judged from headers only, and it says so.
        Assert.Contains("(the nameserver lookup did not complete)", run.Report.Findings.Single(x => x.Title == "Public edge").Observation);
        // The finish steps are about this computer's DNS, not the website's port 443.
        foreach (var step in run.Report.NextSteps.Where(x => DnsChecks.Contains(x.Related, StringComparer.OrdinalIgnoreCase) || x.Related == "Nameservers"))
        {
            var text = string.Join(" ", step.Lines.Select(l => l.Text));
            Assert.True(text.Contains("can reach its DNS server (the network may block DNS on port 53)", StringComparison.Ordinal),
                $"The step \"{step.Title}\" does not tell the reader to check their DNS: {text}");
            Assert.DoesNotContain("443", text);
            Assert.DoesNotContain("HTTP 429", text);
        }
        foreach (var f in run.Report.Findings)
            Assert.False(f.Observation.Contains("Exception", StringComparison.Ordinal), $"{f.Title} shows an exception type name: {f.Observation}");
        // Only "Finish the check for ..." may follow; a step to publish or fix a record would rest on a lookup that never finished.
        var wrongSteps = run.Report.NextSteps.Where(s => DnsChecks.Contains(s.Related, StringComparer.OrdinalIgnoreCase)
            && !s.Title.StartsWith("Finish the check for ", StringComparison.Ordinal)).Select(s => s.Title).ToList();
        Assert.True(wrongSteps.Count == 0, "A lookup that did not complete must not ask the owner to publish a record: " + string.Join(", ", wrongSteps));
    }

    [Theory]
    [InlineData("empty")]
    [InlineData("NXDOMAIN")]
    public async Task An_empty_answer_or_a_name_that_does_not_exist_is_still_not_found(string how)
    {
        var run = await CheckFakeSite(CheckScope.AuthorizedAssessment, dns =>
        {
            if (how == "NXDOMAIN") dns.Code = (_, _) => DnsHeaderResponseCode.NotExistentDomain;
        });
        foreach (var title in DnsChecks)
        {
            var f = run.Report.Findings.Single(x => x.Title == title);
            Assert.True(f.State == FindingState.NotFound, $"After a DNS {how} answer the {title} finding is {f.State}: \"{f.Observation}\". A completed lookup with no record is Not found.");
            Assert.DoesNotContain("could not complete", f.Observation);
        }
        Assert.DoesNotContain("nameserver lookup did not complete", run.Report.Findings.Single(x => x.Title == "Public edge").Observation);
    }

    private static TxtRecord Txt(string name, string text) => new(Info(name, ResourceRecordType.TXT), new[] { text }, new[] { text });

    public static TheoryData<string, string> OddFailures => new()
    {
        { "socket", "could not reach the DNS server" },
        { "parse", "the answer could not be read" },
        { "other", "the lookup stopped for an unexpected reason" },
        { "NOTIMP", "the DNS server answered with an error" },
    };

    [Theory]
    [MemberData(nameof(OddFailures))]
    public async Task An_unusual_dns_error_is_named_in_plain_words_never_as_an_exception_type(string how, string reason)
    {
        var run = await CheckFakeSite(CheckScope.AuthorizedAssessment, dns =>
        {
            if (how == "NOTIMP") dns.Code = (_, _) => DnsHeaderResponseCode.NotImplemented;
            else dns.Answer = (_, _) => throw (how switch
            {
                "socket" => new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.NetworkUnreachable),
                "parse" => (Exception)new DnsResponseParseException("bad answer", new byte[] { 1, 2, 3 }, 0, 3),
                _ => new InvalidOperationException("planted"),
            });
        });
        var spf = run.Report.Findings.Single(x => x.Title == "SPF");
        Assert.Equal(FindingState.Incomplete, spf.State);
        Assert.Contains(reason, spf.Observation);
        foreach (var name in new[] { "Exception", "Socket", "DnsResponse", "InvalidOperation", "(" + "(" })
            Assert.False(spf.Observation.Contains(name, StringComparison.Ordinal), $"The SPF text shows \"{name}\": {spf.Observation}");
    }

    [Fact]
    public async Task A_name_too_long_to_look_up_is_a_lookup_that_did_not_happen_not_an_empty_answer()
    {
        TestNetwork.Current.Value = new TestNetwork { Dns = FakeDns.Create(out var query) is { } ? query : null };
        try
        {
            var answer = await DnsTxt.AskTxtAsync(new string('a', 250) + ".com", CancellationToken.None);
            Assert.False(answer.Completed, "A name that was never looked up was reported as a completed lookup with no records.");
            Assert.Equal("the name is too long to look up", answer.Failure);
        }
        finally
        {
            TestNetwork.Current.Value = null;
        }
    }

    [Fact]
    public async Task Spf_on_the_parent_name_is_still_found_when_the_www_lookup_failed_and_the_report_says_so()
    {
        var run = await CheckFakeSite(CheckScope.Standard, dns =>
        {
            dns.Code = (n, t) => t == QueryType.TXT && n == "www.example.com" ? DnsHeaderResponseCode.ServerFailure : DnsHeaderResponseCode.NoError;
            dns.Answer = (n, t) => t == QueryType.TXT && n == "example.com" ? new[] { Txt(n, "v=spf1 -all") } : Array.Empty<DnsResourceRecord>();
        }, "www.example.com");
        var spf = run.Report.Findings.Single(x => x.Title == "SPF");
        Assert.Equal(FindingState.Present, spf.State);
        Assert.Contains("We could not complete the lookup for www.example.com", spf.Observation);
    }

    [Fact]
    public async Task Spf_is_incomplete_when_the_www_name_has_none_and_the_parent_lookup_failed()
    {
        var run = await CheckFakeSite(CheckScope.Standard, dns =>
            dns.Code = (n, t) => t == QueryType.TXT && n == "example.com" ? DnsHeaderResponseCode.ServerFailure : DnsHeaderResponseCode.NoError,
            "www.example.com");
        var spf = run.Report.Findings.Single(x => x.Title == "SPF");
        Assert.Equal(FindingState.Incomplete, spf.State);
        Assert.Contains("example.com: the DNS server reported a failure (SERVFAIL)", spf.Observation);
    }

    [Fact]
    public async Task Caa_found_on_the_parent_says_the_www_lookup_did_not_complete()
    {
        var run = await CheckFakeSite(CheckScope.AuthorizedAssessment, dns =>
        {
            dns.Code = (n, t) => t == QueryType.CAA && n == "www.example.com" ? DnsHeaderResponseCode.ServerFailure : DnsHeaderResponseCode.NoError;
            dns.Answer = (n, t) => t == QueryType.CAA && n == "example.com" ? AnswerFor(n, t) : Array.Empty<DnsResourceRecord>();
        }, "www.example.com");
        var caa = run.Report.Findings.Single(x => x.Title == "CAA");
        Assert.Equal(FindingState.Present, caa.State);
        Assert.Contains("letsencrypt.org", caa.Observation);
        Assert.Contains("We could not complete the lookup for www.example.com: the DNS server reported a failure (SERVFAIL)", caa.Observation);
    }

    [Fact]
    public async Task A_version_check_that_stops_with_an_error_says_why_in_plain_words()
    {
        // A planted pattern list whose only entry is missing makes the version check throw inside its worker.
        AdvisoryDb.TestPatterns.Value = new List<(string, IReadOnlyList<System.Text.RegularExpressions.Regex>)> { ("Planted", new System.Text.RegularExpressions.Regex[] { null! }) };
        try
        {
            var run = await CheckFakeSite(CheckScope.Standard);
            var stack = run.Report.Findings.Single(x => x.Title == "Advertised stack");
            Assert.Equal(FindingState.Incomplete, stack.State);
            Assert.Contains("We could not read the version numbers on the homepage", stack.Observation);
            Assert.Contains("run the check again", stack.Observation);
            Assert.DoesNotContain("Exception", stack.Observation);
        }
        finally
        {
            AdvisoryDb.TestPatterns.Value = null;
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_dkim_sweep_with_some_failed_selectors(bool oneFound)
    {
        var run = await CheckFakeSite(CheckScope.AuthorizedAssessment, dns =>
        {
            dns.Code = (n, t) => n.StartsWith("s1._domainkey.", StringComparison.Ordinal) || n.StartsWith("k1._domainkey.", StringComparison.Ordinal)
                ? DnsHeaderResponseCode.ServerFailure : DnsHeaderResponseCode.NoError;
            dns.Answer = (n, t) => oneFound && t == QueryType.TXT && n.StartsWith("selector1._domainkey.", StringComparison.Ordinal)
                ? new[] { Txt(n, "v=DKIM1; k=rsa; p=MIIB") } : Array.Empty<DnsResourceRecord>();
        });
        var dkim = run.Report.Findings.Single(x => x.Title == "DKIM");
        if (oneFound)
        {
            Assert.Equal(FindingState.Present, dkim.State);
            Assert.Contains("selector1._domainkey.example.com", dkim.Observation);
        }
        else
        {
            Assert.Equal(FindingState.Incomplete, dkim.State);
            Assert.Contains("could not complete the DNS check for DKIM", dkim.Observation);
            Assert.DoesNotContain("No DKIM TXT was found", dkim.Observation);
        }
    }
}
