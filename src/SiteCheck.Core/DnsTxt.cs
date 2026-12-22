// CODEMAP FILE: src/SiteCheck.Core/DnsTxt.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
// Role: SPF, DMARC, MX, NS, CAA, DNSSEC DS/DNSKEY via DnsClient (UDP/TCP 53 to public resolvers). Each Ask method says whether the lookup completed, so a timeout or SERVFAIL is never reported as "no record".
// Called by: Checker parallel with HTTPS.
// Calls: DnsClient NuGet (Apache-2.0).
// Invariants: Authorized scope may add extra RFC records. Do not AXFR. CAA how-to on kits is letsencrypt.org + pki.goog.
// Sisters: Bastion (bastion-hardening) hardens the local Windows PC. bastion-web is the public storefront and hosts /rampart plus the GitHub asset redirect. oli-web-kits client brochures should already 404 the probe paths this checker GETs.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using DnsClient;

namespace SiteCheck.Core;

/// <summary>
/// See docs/CODEMAP.md.
/// TXT lookups through the system resolver via DnsClient. Names must pass IsSafeDnsName.
/// </summary>
public static class DnsTxt
{
    private static readonly LookupClient Client = new(new LookupClientOptions
    {
        Timeout = TimeSpan.FromMilliseconds(4000),
        Retries = 1,
        UseCache = true,
        ThrowDnsErrors = false
    });

    /// <summary>The real client, so tests can lock its settings.</summary>
    internal static LookupClient DefaultClient => Client;

    /// <summary>The real client, or a test fake (TestNetwork) while one is set.</summary>
    private static IDnsQuery Lookup => TestNetwork.Current.Value is { } fake ? fake.DnsOrRefuse() : Client;

    /// <summary>
    /// What a DNS question returned: the records, or a plain reason the lookup did not complete (no answer in time,
    /// SERVFAIL, REFUSED or another error). An empty answer and NXDOMAIN are completed lookups with no records, so a
    /// report may say "not found" only when <see cref="Failure"/> is null.
    /// </summary>
    public sealed record DnsAnswer(IReadOnlyList<string> Records, string? Failure)
    {
        public bool Completed => Failure is null;
    }

    public static async Task<IReadOnlyList<string>> QueryAsync(string name, CancellationToken cancellationToken) =>
        (await AskTxtAsync(name, cancellationToken)).Records;

    public static async Task<IReadOnlyList<string>> QueryMxAsync(string name, CancellationToken cancellationToken) =>
        (await AskMxAsync(name, cancellationToken)).Records;

    public static async Task<IReadOnlyList<string>> QueryDsAsync(string name, CancellationToken cancellationToken) =>
        (await AskDsAsync(name, cancellationToken)).Records;

    public static async Task<IReadOnlyList<string>> QueryNsAsync(string name, CancellationToken cancellationToken) =>
        (await AskNsAsync(name, cancellationToken)).Records;

    public static async Task<IReadOnlyList<string>> QueryDnsKeyAsync(string name, CancellationToken cancellationToken) =>
        (await AskDnsKeyAsync(name, cancellationToken)).Records;

    public static async Task<IReadOnlyList<string>> QueryCaaAsync(string name, CancellationToken cancellationToken) =>
        (await AskCaaAsync(name, cancellationToken)).Records;

    public static Task<DnsAnswer> AskTxtAsync(string name, CancellationToken cancellationToken) =>
        AskAsync(name, QueryType.TXT, r => r.Answers.TxtRecords()
            .Select(t => string.Concat(t.Text))
            .Where(t => !string.IsNullOrWhiteSpace(t)), cancellationToken);

    public static Task<DnsAnswer> AskMxAsync(string name, CancellationToken cancellationToken) =>
        AskAsync(name, QueryType.MX, r => r.Answers.MxRecords()
            .OrderBy(m => m.Preference)
            .Select(m => $"{m.Preference} {m.Exchange}"), cancellationToken);

    public static Task<DnsAnswer> AskDsAsync(string name, CancellationToken cancellationToken) =>
        AskAsync(name, QueryType.DS, r => r.Answers
            .Select(a => a.ToString())
            .Where(t => !string.IsNullOrWhiteSpace(t)), cancellationToken);

    public static Task<DnsAnswer> AskNsAsync(string name, CancellationToken cancellationToken) =>
        AskAsync(name, QueryType.NS, r => r.Answers.NsRecords()
            .Select(n => n.NSDName.ToString().TrimEnd('.'))
            .Where(t => !string.IsNullOrWhiteSpace(t))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(t => t, StringComparer.OrdinalIgnoreCase), cancellationToken);

    public static Task<DnsAnswer> AskDnsKeyAsync(string name, CancellationToken cancellationToken) =>
        AskAsync(name, QueryType.DNSKEY, r => r.Answers
            .Select(a => a.ToString())
            .Where(t => !string.IsNullOrWhiteSpace(t)), cancellationToken);

    public static Task<DnsAnswer> AskCaaAsync(string name, CancellationToken cancellationToken) =>
        AskAsync(name, QueryType.CAA, r => r.Answers
            .Select(a => a.ToString())
            .Where(t => !string.IsNullOrWhiteSpace(t) && t.Contains("CAA", StringComparison.OrdinalIgnoreCase)), cancellationToken);

    private static async Task<DnsAnswer> AskAsync(
        string name, QueryType type, Func<IDnsQueryResponse, IEnumerable<string>> read, CancellationToken cancellationToken)
    {
        // An unsafe name is never sent, and the answer says so: no lookup happened, so nothing is known.
        if (!Hostname.IsSafeDnsName(name)) return new DnsAnswer(Array.Empty<string>(), UnsafeNameReason(name));
        try
        {
            var result = await Lookup.QueryAsync(name, type, cancellationToken: cancellationToken);
            if (result.HasError)
            {
                var code = result.Header.ResponseCode;
                // NXDOMAIN is an answer: the name does not exist, so it has no records.
                if (code == DnsHeaderResponseCode.NotExistentDomain) return new DnsAnswer(Array.Empty<string>(), null);
                var why = code switch
                {
                    DnsHeaderResponseCode.ServerFailure => "the DNS server reported a failure (SERVFAIL)",
                    DnsHeaderResponseCode.Refused => "the DNS server refused the question (REFUSED)",
                    _ => "the DNS server answered with an error (" + code + ")",
                };
                TestNetwork.Current.Value?.DnsErrorSeen?.Invoke(new DnsResponseException((DnsResponseCode)(int)code, why));
                return new DnsAnswer(Array.Empty<string>(), why);
            }
            return new DnsAnswer(read(result).ToArray(), null);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            TestNetwork.Current.Value?.DnsErrorSeen?.Invoke(ex);
            return new DnsAnswer(Array.Empty<string>(), ExceptionReason(ex));
        }
    }

    /// <summary>Why a name was not looked up, in plain words.</summary>
    internal static string UnsafeNameReason(string name) =>
        name.Length > 253 ? "the name is too long to look up" : "the name is not one Rampart looks up";

    /// <summary>A lookup error in plain words. Never the exception's type name, which means nothing to a reader.</summary>
    internal static string ExceptionReason(Exception ex) => ex switch
    {
        TimeoutException or OperationCanceledException => "the lookup timed out",
        DnsResponseException { Code: DnsResponseCode.ConnectionTimeout } => "the lookup timed out",
        DnsResponseParseException => "the answer could not be read",
        System.Net.Sockets.SocketException => "could not reach the DNS server",
        DnsResponseException => "the DNS server did not give a usable answer",
        _ => "the lookup stopped for an unexpected reason",
    };
}
