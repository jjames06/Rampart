// CODEMAP FILE: src/SiteCheck.Core/TestNetwork.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
// Role: The one place tests swap the network for fakes: the HTTP handler, the A and AAAA lookup, the DNS record client and the proxy answer. Lets tests prove the 8 s time limit, the User-Agent, every body cap and the DNS name check without a real connection.
// Called by: Checker (Handler, NewClient, ResolveAsync, ReadCertificateAsync, ProxySetForAsync) and DnsTxt. Set only by tests/SiteCheck.Tests (internal, InternalsVisibleTo).
// Calls: nothing.
// Invariants: The shipped app never sets it, so Current.Value is null and every path uses the real network exactly as before. It is an AsyncLocal, so a fake reaches only the test that set it, even with tests running in parallel. While it is set, a part with no fake throws instead of using the real network, and TLS is never opened.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.
using System.Net;
using DnsClient;

namespace SiteCheck.Core;

internal sealed class TestNetwork
{
    /// <summary>The fakes for the current test, or null (always null in the shipped app).</summary>
    internal static readonly AsyncLocal<TestNetwork?> Current = new();

    /// <summary>Makes the HTTP handler for (hostname, address, port).</summary>
    public Func<string, IPAddress, int, HttpMessageHandler>? Handler { get; init; }

    /// <summary>Answers the A and AAAA lookup for a hostname.</summary>
    public Func<string, CancellationToken, Task<IPAddress[]>>? Resolve { get; init; }

    /// <summary>Answers DNS record queries (TXT, MX, NS, DS, DNSKEY, CAA).</summary>
    public IDnsQuery? Dns { get; init; }

    /// <summary>Sees every HttpClient Checker makes, so a test can read its settings.</summary>
    public Action<HttpClient>? ClientCreated { get; init; }

    /// <summary>What the proxy check answers while the fakes are on.</summary>
    public bool ProxySet { get; init; }

    /// <summary>Sees every error DnsTxt turns into "no records", so a test can tell a refusal from an empty answer.</summary>
    public Action<Exception>? DnsErrorSeen { get; init; }

    internal HttpMessageHandler HandlerOrRefuse(string hostname, IPAddress ip, int port) =>
        Handler?.Invoke(hostname, ip, port)
        ?? throw new InvalidOperationException("TestNetwork is set without a Handler, so no request was sent.");

    internal Task<IPAddress[]> ResolveOrRefuse(string hostname, CancellationToken ct) =>
        Resolve?.Invoke(hostname, ct)
        ?? throw new InvalidOperationException("TestNetwork is set without Resolve, so no lookup was made.");

    internal IDnsQuery DnsOrRefuse() =>
        Dns ?? throw new InvalidOperationException("TestNetwork is set without Dns, so no DNS query was sent.");
}
