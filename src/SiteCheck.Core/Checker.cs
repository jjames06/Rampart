// CODEMAP FILE: src/SiteCheck.Core/Checker.cs
// Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.5
// Role: Orchestrator for one permissioned run. Parse host, resolve public A/AAAA, pin sockets, TLS leaf, parallel HEAD/GET and DNS, fingerprint, catalogue match, allowlisted extra GETs, then Advice + FixGuides.
// Called by: SiteCheck.App.MainWindow, SiteCheck.Desktop.MainWindow, SiteCheck.Maui.MainPage. Never call from a background service without the two consent boxes.
// Calls: Hostname, PrivateIp, HeaderFacts, TlsFacts, HtmlSurface, LoginSurface, ExposedSurface, PeopleSoftSurface, EnterpriseSurface, HostPair, EdgeSurface, Fingerprint, AdvisoryDb, DnsTxt, Advice, FixGuides.
// Invariants: GET/HEAD only. Redirects off. Sockets pinned to a remaining public IP. Body cap 256 KiB. Timeout 8s. UA must stay operation-locked-in-rampart/1.9.5 until a numbered release. No exploit payloads, no POST, no private RFC1918/CGNAT.
// Sisters: Bastion (bastion-hardening) hardens the local Windows PC. bastion-web is the public storefront and hosts /rampart plus the GitHub asset redirect. oli-web-kits client brochures should already 404 the probe paths this checker GETs.
// Map: docs/CODEMAP.md. Read that file first for the run/load graph.

using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace SiteCheck.Core;

/// <summary>
/// Orchestrator for one Rampart run. See docs/CODEMAP.md.
/// Entry: <see cref="RunAsync"/>. Callers: SiteCheck.App, Desktop, Maui.
/// Downstream: Hostname, PrivateIp, Fingerprint, AdvisoryDb, LoginSurface,
/// ExposedSurface, PeopleSoftSurface, EnterpriseSurface, HostPair, EdgeSurface, HtmlSurface, Advice, FixGuides.
/// Invariants: redirects off, sockets pinned to a public IP, GET/HEAD only, bodies capped,
/// no exploit payloads. User-Agent must stay operation-locked-in-rampart/1.9.5 until a numbered release.
/// </summary>
public static class Checker
{
    public const int TimeoutMs = 8000;
    public const int MaxTlsAttempts = 3;
    public const int MaxBodyBytes = 256 * 1024;
    public const string UserAgent = "operation-locked-in-rampart/1.9.5";

    private static readonly string[] HeaderNames =
    {
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Referrer-Policy",
        "Permissions-Policy",
        "Cross-Origin-Opener-Policy",
        "Cross-Origin-Resource-Policy",
        "Cross-Origin-Embedder-Policy"
    };

    private static readonly HashSet<string> PublicPaths = new(StringComparer.Ordinal)
    {
        "/.well-known/security.txt",
        "/robots.txt",
        "/.well-known/mta-sts.txt",
        "/.well-known/change-password"
    };

    public static async Task<CheckReport> RunAsync(
        string rawHost,
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default,
        CheckScope scope = CheckScope.Standard)
    {
        try
        {
            return await RunCoreAsync(rawHost, progress, cancellationToken, scope);
        }
        catch (CheckException)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            throw new CheckException("The check did not finish. Confirm the hostname is public, that you have permission, and try again.");
        }
    }

    private static async Task<CheckReport> RunCoreAsync(
        string rawHost,
        IProgress<string>? progress,
        CancellationToken cancellationToken,
        CheckScope scope)
    {
        var hostname = Hostname.Parse(rawHost)
            ?? throw new CheckException("Use a public hostname such as example.com. Do not enter an IP address, localhost, or a home network name.");

        progress?.Report("Resolving public Internet addresses.");
        var lookup = await ResolveAsync(hostname, cancellationToken);
        var publicIps = lookup.Public;
        if (publicIps.Count == 0)
        {
            throw new CheckException(NoPublicAddressMessage(lookup.Outcome));
        }

        var orderedIps = publicIps
            .OrderBy(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 0 : 1)
            .ToArray();

        // Read this computer's proxy setting off the calling (UI) thread: Windows can wait on WPAD
        // or PAC discovery here. It runs while TLS opens, and Stop this check still cancels the wait.
        var proxyTask = ProxySetForAsync(hostname, cancellationToken);

        progress?.Report("Opening TLS on a public address.");
        IPAddress? workingIp = null;
        CertResult cert = new(null, Array.Empty<string>(), null, false, null, "The TLS handshake did not complete.", null, null, null, null, null);
        foreach (var candidate in orderedIps.Take(MaxTlsAttempts))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var attempt = await ReadCertificateAsync(hostname, candidate, cancellationToken);
            if (attempt.NotAfter != null || attempt.TlsProtocol != null)
            {
                workingIp = candidate;
                cert = attempt;
                break;
            }
        }
        var proxySet = await proxyTask;
        var ip = workingIp ?? orderedIps[0];
        // With a proxy set and no direct HTTPS answer, port 80 is tried first, and the check stops
        // if the site does not answer it either (Port80StepAsync). Otherwise port 80 runs with the
        // other probes below. Either way port 80 is asked once.
        var http80Task = await Port80StepAsync(
            httpsAnswered: workingIp is not null,
            proxySet,
            () => ProbeHttpPort80Async(hostname, ip, proxySet, cancellationToken),
            progress);

        progress?.Report("Reading HTTPS headers, the homepage, mail records, nameservers, and HTTP on port 80.");
        var httpTask = ProbeHttpsAsync(hostname, ip, cancellationToken);
        var pageTask = ReadHomepageAsync(hostname, ip, cancellationToken);
        var spfTask = LookupSpfAsync(hostname, cancellationToken);
        var dmarcTask = LookupDmarcAsync(hostname, cancellationToken);
        var mxTask = LookupMxAsync(hostname, cancellationToken);
        var nsTask = LookupNsAsync(hostname, cancellationToken);
        await Task.WhenAll(httpTask, pageTask, spfTask, dmarcTask, mxTask, nsTask, http80Task);

        var http = await httpTask;
        var page = await pageTask;
        var spf = await spfTask;
        var dmarc = await dmarcTask;
        var mx = await mxTask;
        var ns = await nsTask;
        var http80 = await http80Task;

        var headers = MergeHeaders(http.Headers, page.Headers);
        var findings = new List<Finding>
        {
            HttpsFinding(http),
            CertificateFinding(hostname, cert),
            TlsFinding(cert),
            HttpRedirectFinding(http80),
        };

        IReadOnlyList<StackHint> stack;
        var slowVersions = new List<string>();
        try
        {
            // Off the caller's thread: in the Windows app this await would otherwise run the version patterns on the
            // window's thread, which then could not repaint or respond while they run.
            stack = await Task.Run(() => Fingerprint.FromPublicSurface(headers, page.Body, slowVersions, cancellationToken), cancellationToken);
            if (slowVersions.Count > 0) findings.Add(VersionTimeoutFinding(slowVersions));
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            stack = Array.Empty<StackHint>();
            findings.Add(new Finding(
                "Advertised stack",
                FindingState.Incomplete,
                "We could not read the version numbers on the homepage: the version check stopped with an unexpected error. This is not proof that no version is advertised. Please run the check again.",
                "The rest of the report still applies.",
                "A failed version check is not a finding about the hostname."));
        }

        IReadOnlyList<string> plugins;
        try
        {
            plugins = Fingerprint.WordPressPluginSlugs(page.Body);
        }
        catch (Exception)
        {
            plugins = Array.Empty<string>();
        }

        try
        {
            findings.AddRange(HeaderFindings(http.Status ?? page.Status, headers));
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            findings.Add(IncompleteFinding("Security headers"));
        }

        var cookies = (http.Cookies ?? Array.Empty<string>()).Concat(page.Cookies ?? Array.Empty<string>()).ToArray();
        findings.Add(SafeFinding("Cookie flags", () => HeaderFacts.CookieFinding(cookies)));
        findings.Add(SafeFinding("Server header", () => ServerDisclosureFinding(headers)));
        findings.Add(SafeFinding("CORS", () => CorsFinding(headers)));
        findings.Add(SafeFinding("X-XSS-Protection", () => XssProtectionFinding(headers)));
        findings.Add(SafeFinding("Address family", () => AddressFamilyFinding(publicIps, ip)));
        findings.Add(SafeFinding("Homepage", () => HomepageTypeFinding(page)));
        findings.Add(SpfFinding(spf));
        findings.Add(DmarcFinding(dmarc));
        findings.Add(MxFinding(mx));
        findings.Add(NsFinding(ns));
        EdgeProfile edge;
        try
        {
            edge = EdgeSurface.Classify(ns.Record, headers, stack);
            var edgeFinding = EdgeSurface.PublicEdgeFinding(edge);
            // Without nameservers the edge is judged from the headers alone; say so.
            if (ns.Failure is not null)
                edgeFinding = edgeFinding with { Observation = edgeFinding.Observation.TrimEnd() + " " + NsLookupDidNotComplete };
            findings.Add(edgeFinding);
            findings.AddRange(EdgeSurface.CloudflareSurface(page.Body, headers, edge));
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            edge = new EdgeProfile(EdgeKind.Origin, "Origin", false, false, false);
            findings.Add(IncompleteFinding("Public edge"));
        }
        try
        {
            findings.AddRange(CveFindings(stack));
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            findings.Add(IncompleteFinding("Known CVEs (advertised versions)"));
        }
        findings.Add(SafeFinding("Mixed content", () => HtmlSurface.MixedContent(page.Body)));
        findings.Add(SafeFinding("Subresource Integrity", () => HtmlSurface.SubresourceIntegrity(page.Body)));
        findings.Add(SafeFinding("Tabnabbing", () => HtmlSurface.Tabnabbing(page.Body)));
        findings.Add(SafeFinding("Form action", () => HtmlSurface.InsecureForms(page.Body)));
        findings.Add(SafeFinding("Canonical URL", () => HtmlSurface.HttpCanonical(page.Body)));
        progress?.Report("Reading common public sign-in, admin, and private-file paths.");
        var loginHits = await ProbeLoginPathsAsync(hostname, ip, cancellationToken);
        findings.Add(SafeFinding("Sign-in pages", () => LoginSurface.Summary(loginHits, stack.Any(s => s.Product.Equals("WordPress", StringComparison.OrdinalIgnoreCase)))));
        findings.Add(SafeFinding("Admin pages", () => LoginSurface.AdminSummary(loginHits)));
        try
        {
            findings.AddRange(LoginSurface.Issues(loginHits));
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            findings.Add(IncompleteFinding("Sign-in pages"));
        }
        progress?.Report("Reading private-file, enterprise portal, and identity-metadata paths.");
        var extraPaths = ExposedSurface.Paths
            .Concat(PeopleSoftSurface.Paths)
            .Concat(EnterpriseSurface.AllPaths)
            .Concat(WellKnownIdpSurface.Paths)
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        var extraHits = await ProbeNamedPathsAsync(hostname, ip, extraPaths, 8 * 1024, cancellationToken);
        findings.Add(SafeFinding("Private files", () => ExposedSurface.Summary(extraHits)));
        findings.Add(SafeFinding(
            "Oracle PeopleSoft",
            () => PeopleSoftSurface.Summary(extraHits, page.Body, cookies)));
        try
        {
            findings.AddRange(EnterpriseSurface.Findings(extraHits, page.Body, cookies, headers));
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            findings.Add(IncompleteFinding("Internet-facing enterprise portals"));
        }
        try
        {
            findings.AddRange(WellKnownIdpSurface.Findings(extraHits));
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            findings.Add(IncompleteFinding("OpenID Provider"));
        }
        try
        {
            findings.Add(await ProbeHostPairAsync(hostname, cancellationToken));
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            findings.Add(IncompleteFinding("WWW and apex"));
        }
        if (scope == CheckScope.AuthorizedAssessment)
        {
            progress?.Report("Reading RFC public files and extra DNS (CAA, DKIM, MTA-STS, BIMI, TLS-RPT, DNSSEC).");
            var secTask = ReadPublicPathAsync(hostname, ip, "/.well-known/security.txt", 16 * 1024, cancellationToken);
            var robotsTask = ReadPublicPathAsync(hostname, ip, "/robots.txt", 16 * 1024, cancellationToken);
            var mtaFileTask = ReadMtaStsPolicyAsync(hostname, cancellationToken);
            var changeTask = ReadPublicPathAsync(hostname, ip, "/.well-known/change-password", 4 * 1024, cancellationToken);
            var caaTask = LookupCaaAsync(hostname, cancellationToken);
            var dkimTask = LookupDkimAsync(hostname, cancellationToken);
            var dnssecTask = LookupDnssecAsync(hostname, cancellationToken);
            var mtaDnsTask = LookupMtaStsDnsAsync(hostname, cancellationToken);
            var bimiTask = LookupBimiAsync(hostname, cancellationToken);
            var tlsRptTask = LookupTlsRptAsync(hostname, cancellationToken);
            await Task.WhenAll(secTask, robotsTask, mtaFileTask, changeTask, caaTask, dkimTask, dnssecTask, mtaDnsTask, bimiTask, tlsRptTask);
            findings.Add(PublicFileFinding("security.txt", await secTask, "RFC 9116 contact file at /.well-known/security.txt."));
            findings.Add(PublicFileFinding("robots.txt", await robotsTask, "Public robots.txt on the same address."));
            findings.Add(MtaStsFileFinding(await mtaFileTask));
            findings.Add(ChangePasswordFinding(await changeTask));
            findings.Add(CaaFinding(await caaTask));
            findings.Add(DkimFinding(await dkimTask));
            findings.Add(await dnssecTask);
            findings.Add(MtaStsDnsFinding(await mtaDnsTask));
            findings.Add(BimiFinding(await bimiTask));
            findings.Add(TlsRptFinding(await tlsRptTask));
        }
        if (plugins.Count > 0)
        {
            findings.Add(new Finding(
                "Plugins",
                FindingState.Attention,
                "Homepage URLs named these WordPress plugin directories: " + string.Join(", ", plugins) + ".",
                "Read script and link URLs from the first 256 KB of GET /. Plugin files were not downloaded.",
                "A path on the homepage is not proof the plugin is vulnerable. It is only evidence it is linked."));
        }

        var certDays = cert.NotAfter is null
            ? (int?)null
            : (int)Math.Floor((cert.NotAfter.Value - DateTimeOffset.UtcNow).TotalDays);

        IReadOnlyList<NextStep> next;
        try
        {
            next = Advice.Build(
                hostname,
                findings,
                stack,
                plugins,
                certDays,
                cert.TlsProtocol,
                http80.Status,
                http80.Location,
                edge);
        }
        catch (Exception)
        {
            next = Array.Empty<NextStep>();
        }

        var limits = new List<string>
        {
            "This is a read-only public-surface check of a hostname you attested you may test. It is not a penetration test, not an exploit kit, and not a guarantee.",
            "Industry red-team work includes attempting to exploit. This program does not send exploit traffic, guess passwords, or crawl.",
            "It contacts only public addresses for the hostname you typed, and only after both permission boxes are ticked.",
            "CVE matches use the local catalogue against versions this host advertised. Absence of a match is not clearance.",
            "Unauthorized use of a computer system can be an offence in Canada (Criminal Code section 342.1). Operation Locked In does not authorize use without the operator's permission.",
            "This program is not legal advice. Paid website work still begins after a written quote."
        };
        // TLS can fail on every attempt and the HTTPS HEAD or homepage GET still answer a moment
        // later; then HTTPS did answer, and the note must not say it did not.
        var proxyLimit = ProxyLimitFor(proxySet, HttpsAnsweredDirectly(workingIp is not null, http, page));
        if (proxyLimit is not null) limits.Add(proxyLimit);
        return new CheckReport(
            hostname,
            DateTimeOffset.UtcNow,
            publicIps.Select(a => a.ToString()).ToArray(),
            findings,
            next,
            stack,
            limits,
            LawfulUse.Record(scope, DateTimeOffset.UtcNow));
    }

    /// <summary>Why a hostname gave no address Rampart may contact.</summary>
    public enum LookupOutcome
    {
        /// <summary>At least one public address remained.</summary>
        Public,
        /// <summary>DNS answered: the name has no A or AAAA record, or does not exist.</summary>
        NoRecords,
        /// <summary>Every address DNS returned is private, reserved or special-purpose.</summary>
        OnlyBlocked,
        /// <summary>DNS did not answer (timeout, resolver failure).</summary>
        LookupFailed,
        /// <summary>No network interface is up, so this computer is offline.</summary>
        Offline,
    }

    /// <summary>
    /// Plain message for a run that stops before any connection. Each one says what happened,
    /// that nothing was sent, and what to do next.
    /// </summary>
    public static string NoPublicAddressMessage(LookupOutcome outcome) => outcome switch
    {
        LookupOutcome.LookupFailed =>
            "Rampart could not look up that hostname in DNS just now, so it did not connect and nothing was sent. Check the spelling and your internet connection, then try again in a minute.",
        LookupOutcome.NoRecords =>
            "DNS gave no public Internet address for that hostname (no A or AAAA record, or the name does not exist). Rampart did not connect, so nothing was sent. Check the spelling and your internet connection, then try again.",
        LookupOutcome.Offline =>
            "This computer does not seem to be connected to a network, so Rampart could not look up that hostname. Rampart did not connect, so nothing was sent. Check your internet connection, then try again.",
        _ =>
            "That hostname only points at private or reserved addresses, so Rampart did not connect and nothing was sent. Rampart never contacts private networks. If this is your public website, check that its DNS records (A or AAAA) point at a public address.",
    };

    /// <summary>Pure part of the lookup decision, so every branch has a test.</summary>
    public static (IReadOnlyList<IPAddress> Public, LookupOutcome Outcome) ClassifyLookup(IReadOnlyList<IPAddress> all)
    {
        if (all.Count == 0) return (Array.Empty<IPAddress>(), LookupOutcome.NoRecords);
        var open = all.Where(a => !PrivateIp.IsBlocked(a)).Distinct().ToArray();
        return open.Length > 0 ? (open, LookupOutcome.Public) : (open, LookupOutcome.OnlyBlocked);
    }

    /// <summary>
    /// Pure part of a failed lookup. "No network interface up, or none with an address beyond the local
    /// link" is a reliable offline signal (NetworkAvailable, HasUsableAddress); "up" is not proof of a working connection,
    /// because virtual and VPN adapters count, so a "host not found" stays NoRecords and that
    /// message also asks the person to check the connection.
    /// </summary>
    public static LookupOutcome ClassifyLookupError(SocketError? code, bool networkAvailable)
    {
        if (!networkAvailable) return LookupOutcome.Offline;
        return code is SocketError.HostNotFound or SocketError.NoData ? LookupOutcome.NoRecords : LookupOutcome.LookupFailed;
    }

    /// <summary>
    /// Pure part of the offline test: true when at least one address can reach beyond the local link.
    /// Loopback, IPv4 self-assigned (169.254.0.0/16), IPv6 link-local (fe80::/10) and the old IPv6
    /// site-local range (fec0::/10, which Windows lists as placeholder DNS servers) do not count. An
    /// adapter that is up with only these addresses got no address from the network (DHCP never answered),
    /// and Windows then reports every lookup as "host not found", which says nothing about the hostname.
    /// </summary>
    public static bool HasUsableAddress(IEnumerable<IPAddress> unicast)
    {
        foreach (var a in unicast)
        {
            if (IPAddress.IsLoopback(a)) continue;
            if (a.IsIPv4MappedToIPv6) { if (HasUsableAddress(new[] { a.MapToIPv4() })) return true; continue; }
            if (a.AddressFamily == AddressFamily.InterNetwork)
            {
                var b = a.GetAddressBytes();
                if (b[0] == 169 && b[1] == 254) continue;
                if (b[0] == 0) continue;
                return true;
            }
            if (a.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (a.IsIPv6LinkLocal || a.IsIPv6SiteLocal || a.Equals(IPAddress.IPv6None)) continue;
                return true;
            }
        }
        return false;
    }

    private static bool NetworkAvailable()
    {
        try
        {
            if (!NetworkInterface.GetIsNetworkAvailable()) return false;
            var addresses = NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .SelectMany(n => n.GetIPProperties().UnicastAddresses.Select(u => u.Address));
            return HasUsableAddress(addresses);
        }
        catch (Exception)
        {
            // Unknown is treated as available, so the plainer offline message is never claimed without evidence.
            return true;
        }
    }

    private static async Task<(IReadOnlyList<IPAddress> Public, LookupOutcome Outcome)> ResolveAsync(string hostname, CancellationToken ct)
    {
        IPAddress[] all;
        try
        {
            var fake = TestNetwork.Current.Value;
            all = fake is null ? await Dns.GetHostAddressesAsync(hostname, ct) : await fake.ResolveOrRefuse(hostname, ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (SocketException ex)
        {
            return (Array.Empty<IPAddress>(), ClassifyLookupError(ex.SocketErrorCode, NetworkAvailable()));
        }
        catch (Exception)
        {
            return (Array.Empty<IPAddress>(), ClassifyLookupError(null, NetworkAvailable()));
        }
        return ClassifyLookup(all);
    }

    /// <summary>Why the mta-sts policy host was not requested, as an HTTP-like status and note.</summary>
    public static (int? Status, string Note) PolicyHostStop(LookupOutcome outcome, string policyHost) => outcome switch
    {
        LookupOutcome.OnlyBlocked => (404, "The " + policyHost + " name points only at private or reserved addresses, so Rampart did not contact it."),
        LookupOutcome.LookupFailed or LookupOutcome.Offline => (null, "The DNS lookup for " + policyHost + " did not answer, so the policy file was not requested."),
        _ => (404, "The mta-sts subdomain has no public address."),
    };

    /// <summary>The www and apex finding when the sibling name gave no public address.</summary>
    public static Finding SiblingStop(LookupOutcome outcome, string hostname, string sibling) => outcome switch
    {
        LookupOutcome.LookupFailed or LookupOutcome.Offline => new Finding(
            "WWW and apex",
            FindingState.Incomplete,
            "The DNS lookup for " + sibling + " did not answer, so it was not requested.",
            "Resolve A and AAAA for the sibling name, then HEAD / only if a public address exists.",
            "A lookup that did not answer is not a finding about " + hostname + ". Try the check again."),
        _ => HostPair.Summary(hostname, sibling, null, null, false),
    };

    private sealed record CertResult(
        DateTimeOffset? NotAfter,
        IReadOnlyList<string> Names,
        string? Issuer,
        bool Trusted,
        string? TlsProtocol,
        string? Error,
        string? Cipher,
        string? Alpn,
        string? KeyAlgorithm,
        int? KeySize,
        string? SignatureAlgorithm);

    private static async Task<CertResult> ReadCertificateAsync(string hostname, IPAddress ip, CancellationToken ct)
    {
        // Tests with fakes on never open TLS: there is no fake for it, and it must not reach a real address.
        if (TestNetwork.Current.Value is not null)
            return new CertResult(null, Array.Empty<string>(), null, false, null, "TLS is not opened while test fakes are on.", null, null, null, null, null);
        try
        {
            PrivateIp.EnsureAllowed(ip);
            using var tcp = new TcpClient(ip.AddressFamily);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeoutMs);
            await tcp.ConnectAsync(ip, 443, cts.Token);
            await using var stream = tcp.GetStream();
            var trustErrors = SslPolicyErrors.None;
            await using var ssl = new SslStream(stream, false, (_, _, _, errors) =>
            {
                trustErrors = errors;
                return true;
            });
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = hostname,
                EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13
            }, cts.Token);

            if (ssl.RemoteCertificate is null)
            {
                return new CertResult(null, Array.Empty<string>(), null, false, ssl.SslProtocol.ToString(), "No certificate was presented.",
                    ssl.NegotiatedCipherSuite.ToString(), AlpnName(ssl), null, null, null);
            }

            using var cert = new X509Certificate2(ssl.RemoteCertificate);
            var names = ReadDnsNames(cert);
            var issuer = cert.GetNameInfo(X509NameType.SimpleName, true);
            if (string.IsNullOrWhiteSpace(issuer)) issuer = cert.Issuer;
            var notAfter = cert.NotAfter.Kind == DateTimeKind.Unspecified
                ? new DateTimeOffset(DateTime.SpecifyKind(cert.NotAfter, DateTimeKind.Local))
                : new DateTimeOffset(cert.NotAfter);
            var (keyAlg, keySize) = ReadPublicKey(cert);
            return new CertResult(
                notAfter.ToUniversalTime(),
                names,
                issuer,
                trustErrors == SslPolicyErrors.None,
                ssl.SslProtocol.ToString(),
                null,
                ssl.NegotiatedCipherSuite.ToString(),
                AlpnName(ssl),
                keyAlg,
                keySize,
                cert.SignatureAlgorithm.FriendlyName ?? cert.SignatureAlgorithm.Value);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is SocketException or AuthenticationException or IOException or OperationCanceledException)
        {
            return new CertResult(null, Array.Empty<string>(), null, false, null, "The TLS handshake did not complete.", null, null, null, null, null);
        }
    }

    private static IReadOnlyList<string> ReadDnsNames(X509Certificate2 cert)
    {
        var names = new List<string>();
        var cn = cert.GetNameInfo(X509NameType.DnsName, false);
        if (!string.IsNullOrWhiteSpace(cn)) names.Add(cn.ToLowerInvariant());
        foreach (var ext in cert.Extensions)
        {
            if (ext is X509SubjectAlternativeNameExtension san)
            {
                foreach (var dns in san.EnumerateDnsNames())
                {
                    names.Add(dns.ToLowerInvariant());
                }
            }
        }
        return names.Distinct().ToArray();
    }

    private static string? AlpnName(SslStream ssl)
    {
        var p = ssl.NegotiatedApplicationProtocol;
        if (p == default) return null;
        var s = p.ToString();
        return string.IsNullOrWhiteSpace(s) ? null : s;
    }

    private static (string? Algorithm, int? Bits) ReadPublicKey(X509Certificate2 cert)
    {
        try
        {
            using var rsa = cert.GetRSAPublicKey();
            if (rsa != null) return ("RSA", rsa.KeySize);
        }
        catch (CryptographicException)
        {
            // Fall through to ECDSA.
        }
        try
        {
            using var ecdsa = cert.GetECDsaPublicKey();
            if (ecdsa != null) return ("ECDSA", ecdsa.KeySize);
        }
        catch (CryptographicException)
        {
            // Unknown key type.
        }
        return (null, null);
    }

    internal sealed record HttpResult(
        int? Status,
        IReadOnlyDictionary<string, string> Headers,
        string Note,
        string? Body = null,
        string? Location = null,
        IReadOnlyList<string>? Cookies = null,
        bool ByProxy = false);

    private static Dictionary<string, string> MergeHeaders(
        IReadOnlyDictionary<string, string> a,
        IReadOnlyDictionary<string, string> b)
    {
        var d = new Dictionary<string, string>(a, StringComparer.OrdinalIgnoreCase);
        foreach (var kv in b)
        {
            if (!d.ContainsKey(kv.Key)) d[kv.Key] = kv.Value;
        }
        return d;
    }

    /// <summary>
    /// Shown when no address answered directly and this computer has a proxy set. Rampart pins
    /// every connection to the public address it checked, so it cannot honour a proxy safely:
    /// a proxy would choose its own address and turn each HEAD or GET into a CONNECT request.
    /// </summary>
    public const string ProxyOnlyMessage =
        "Rampart could not connect directly to that hostname on port 443 (HTTPS) or port 80 (HTTP), and this computer is set to send web traffic through a proxy server. " +
        "Rampart connects only directly to the public address it checked, so it cannot run through a proxy. No report was made. " +
        "If your network allows web traffic only through a proxy, run Rampart from a network that allows direct connections. " +
        "If you do not use a proxy, the site may be down or blocking both ports, so try again later.";

    /// <summary>Added to the report limits when a proxy is set but the direct connection worked.</summary>
    public const string ProxyIgnoredLimit =
        "This computer has a proxy server set. Rampart did not use it: it connected directly to the checked public address, because a proxy cannot be held to that address.";

    /// <summary>Added to the report limits when a proxy is set, HTTPS did not answer directly, but something answered on port 80.</summary>
    public const string ProxyNoHttpsLimit =
        "This computer has a proxy server set. Rampart did not use it: this report was made from direct connections only. HTTPS on port 443 did not answer, but something answered on port 80. " +
        "Because a proxy is set, that port 80 answer may have come from your network (a proxy or firewall that intercepts web traffic) rather than from the site, and the HTTPS results may describe your network too. " +
        "To be sure, run Rampart again from a network that allows direct connections.";

    /// <summary>The port 80 note when the answer came from a proxy on this network, not from the site.</summary>
    public const string Port80ProxyNote =
        "Port 80 was answered by a proxy on this network (it asked for proxy sign-in), not by the site, so this result says nothing about the site's port 80.";

    /// <summary>
    /// True when a port 80 answer looks like a proxy's answer rather than the site's. Only signals that
    /// normally come from a proxy count (RFC 9110): status 407 (section 15.5.8) and the
    /// Proxy-Authenticate header (section 11.7.1). Via is not used: CDNs and reverse proxies in front
    /// of a site send it too (section 7.6.3), so it cannot tell this network's proxy from the site.
    /// </summary>
    internal static bool IsProxyAnswer(int status, IReadOnlyDictionary<string, string> headers) =>
        status == 407 || headers.Keys.Any(k => k.Equals("Proxy-Authenticate", StringComparison.OrdinalIgnoreCase));
    // Port80Result uses this only when a proxy is set: a site can send these too, and with no proxy
    // set the answer is reported as the site's own.

    /// <summary>
    /// The port 80 result for a response. Only when this computer has a proxy set does a proxy answer
    /// (<see cref="IsProxyAnswer"/>) count as no answer from the site. With no proxy set, nothing on
    /// this network is expected to answer for the site, so a 407 or a Proxy-Authenticate header is
    /// reported as the site's own port 80 answer, like any other status.
    /// </summary>
    internal static HttpResult Port80Result(int status, IReadOnlyDictionary<string, string> headers, string? location, bool proxySet) =>
        proxySet && IsProxyAnswer(status, headers)
            ? new HttpResult(null, new Dictionary<string, string>(), Port80ProxyNote, ByProxy: true)
            : new HttpResult(status, headers, "Port 80 answered.", Location: location);

    /// <summary>True when HTTPS answered a direct connection at any point: TLS, the HEAD or the homepage GET.</summary>
    internal static bool HttpsAnsweredDirectly(bool tlsAnswered, HttpResult https, HttpResult page) =>
        tlsAnswered || https.Status is not null || page.Status is not null;

    /// <summary>
    /// The port 80 step between TLS and the report. With a proxy set and no direct HTTPS answer,
    /// port 80 is asked first and the check stops with <see cref="ProxyOnlyMessage"/> when the site
    /// does not answer it (a proxy answer does not count). Otherwise the probe is started to run
    /// with the others. Returns the one port 80 task the report uses, so port 80 is asked once.
    /// </summary>
    internal static async Task<Task<HttpResult>> Port80StepAsync(
        bool httpsAnswered,
        bool proxySet,
        Func<Task<HttpResult>> probe80,
        IProgress<string>? progress)
    {
        if (httpsAnswered || !proxySet) return probe80();
        progress?.Report("HTTPS did not answer directly. Trying HTTP on port 80.");
        var early = probe80();
        var answered80 = (await early).Status is not null;
        if (StopsForProxy(httpsAnswered: false, port80Answered: answered80, proxySet: true))
        {
            throw new CheckException(ProxyOnlyMessage);
        }
        return early;
    }

    /// <summary>The proxy note for the report limits, or null when no proxy is set.</summary>
    public static string? ProxyLimitFor(bool proxySet, bool httpsAnswered) =>
        !proxySet ? null : httpsAnswered ? ProxyIgnoredLimit : ProxyNoHttpsLimit;

    /// <summary>
    /// Reads the proxy setting on a thread-pool thread, never on the caller's (UI) context, because
    /// Windows can block on WPAD or PAC discovery. Cancelling ends the wait at once; the lookup
    /// itself finishes in the background and its answer is dropped.
    /// </summary>
    internal static Task<bool> ProxySetForAsync(string hostname, CancellationToken ct, Func<string, bool>? probe = null)
    {
        var fake = TestNetwork.Current.Value;
        Func<string, bool> read = probe ?? (fake is null ? SystemProxySetFor : _ => fake.ProxySet);
        return Task.Run(() => read(hostname), CancellationToken.None).WaitAsync(ct);
    }

    /// <summary>True when <paramref name="proxy"/> would carry a request for <paramref name="target"/>.</summary>
    public static bool ProxyConfiguredFor(Uri target, IWebProxy? proxy)
    {
        if (proxy is null) return false;
        try
        {
            if (proxy.IsBypassed(target)) return false;
            var via = proxy.GetProxy(target);
            return via is not null && via != target;
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>Whether this computer's own proxy settings (environment or Windows settings) name a proxy for the hostname.</summary>
    private static bool SystemProxySetFor(string hostname)
    {
        try
        {
            return ProxyConfiguredFor(new Uri($"https://{hostname}/"), HttpClient.DefaultProxy);
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>
    /// Stop with <see cref="ProxyOnlyMessage"/> only when a proxy is set and neither HTTPS on port 443
    /// nor HTTP on port 80 answered directly.
    /// </summary>
    public static bool StopsForProxy(bool httpsAnswered, bool port80Answered, bool proxySet) =>
        proxySet && !httpsAnswered && !port80Answered;

    /// <summary>
    /// The note for a failed request: <see cref="PrivateIp.RefusedMessage"/> when the connect
    /// callback refused a private or reserved address (HttpClient wraps that CheckException),
    /// otherwise the usual timeout or no-answer note.
    /// </summary>
    internal static string FailureNote(Exception ex, string otherwise)
    {
        for (Exception? e = ex; e is not null; e = e.InnerException)
        {
            if (e is CheckException check && check.Message == PrivateIp.RefusedMessage) return PrivateIp.RefusedMessage;
        }
        return otherwise;
    }

    /// <summary>The handler for one hostname and address: <see cref="PinnedHandler"/>, or a test fake (TestNetwork).</summary>
    internal static HttpMessageHandler Handler(string hostname, IPAddress ip, int port) =>
        TestNetwork.Current.Value is { } fake ? fake.HandlerOrRefuse(hostname, ip, port) : PinnedHandler(hostname, ip, port);

    /// <summary>
    /// The only place Checker makes an HttpClient, so every request has the same <see cref="TimeoutMs"/> limit
    /// (tests read it from each client; a test also fails if Checker.cs makes an HttpClient anywhere else).
    /// </summary>
    internal static HttpClient NewClient(HttpMessageHandler handler)
    {
        var client = new HttpClient(handler) { Timeout = TimeSpan.FromMilliseconds(TimeoutMs) };
        TestNetwork.Current.Value?.ClientCreated?.Invoke(client);
        return client;
    }

    internal static SocketsHttpHandler PinnedHandler(string hostname, IPAddress ip, int port) =>
        new()
        {
            AllowAutoRedirect = false,
            // Never through a proxy. ConnectCallback pins the socket to the checked address, so a
            // proxy would get a CONNECT (or an absolute-form request) sent to the website itself.
            UseProxy = false,
            AutomaticDecompression = DecompressionMethods.All,
            ConnectTimeout = TimeSpan.FromMilliseconds(TimeoutMs),
            SslOptions =
            {
                TargetHost = hostname,
                RemoteCertificateValidationCallback = (_, _, _, _) => true
            },
            ConnectCallback = async (_, token) =>
            {
                PrivateIp.EnsureAllowed(ip);
                var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    await socket.ConnectAsync(ip, port, token);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            }
        };

    internal static async Task<HttpResult> ProbeHttpsAsync(string hostname, IPAddress ip, CancellationToken ct)
    {
        try
        {
            using var handler = Handler(hostname, ip, 443);
            using var client = NewClient(handler);
            using var request = new HttpRequestMessage(HttpMethod.Head, $"https://{hostname}/");
            request.Headers.TryAddWithoutValidation("User-Agent", UserAgent);
            request.Headers.TryAddWithoutValidation("Accept", "text/html,application/xhtml+xml");
            request.Headers.Host = hostname;
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            var (headers, cookies) = ReadHeaders(response);
            var status = (int)response.StatusCode;
            var note = status is >= 300 and < 400
                ? $"HTTPS answered with a redirect ({status}). This program does not follow redirects."
                : "The hostname answered on HTTPS at a public address.";
            headers.TryGetValue("location", out var loc);
            return new HttpResult(status, headers, note, Location: loc, Cookies: cookies);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            return new HttpResult(null, new Dictionary<string, string>(), FailureNote(ex, "HTTPS did not complete within the time limit."));
        }
    }

    internal static async Task<HttpResult> ReadHomepageAsync(string hostname, IPAddress ip, CancellationToken ct)
    {
        try
        {
            using var handler = Handler(hostname, ip, 443);
            using var client = NewClient(handler);
            using var request = new HttpRequestMessage(HttpMethod.Get, $"https://{hostname}/");
            request.Headers.TryAddWithoutValidation("User-Agent", UserAgent);
            request.Headers.TryAddWithoutValidation("Accept", "text/html,application/xhtml+xml");
            request.Headers.Host = hostname;
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            var (headers, cookies) = ReadHeaders(response);
            var body = await ReadCappedBodyAsync(response, MaxBodyBytes, ct);
            return new HttpResult((int)response.StatusCode, headers, "Read the homepage body.", body, Cookies: cookies);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            return new HttpResult(null, new Dictionary<string, string>(), FailureNote(ex, "Homepage GET did not complete."));
        }
    }

    internal static async Task<HttpResult> ProbeHttpPort80Async(string hostname, IPAddress ip, bool proxySet, CancellationToken ct)
    {
        try
        {
            using var handler = Handler(hostname, ip, 80);
            using var client = NewClient(handler);
            using var request = new HttpRequestMessage(HttpMethod.Head, $"http://{hostname}/");
            request.Headers.TryAddWithoutValidation("User-Agent", UserAgent);
            request.Headers.Host = hostname;
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            var (headers, _) = ReadHeaders(response);
            headers.TryGetValue("location", out var loc);
            return Port80Result((int)response.StatusCode, headers, loc, proxySet);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            return new HttpResult(null, new Dictionary<string, string>(), FailureNote(ex, "Port 80 did not answer. That can be correct if the host only speaks HTTPS."));
        }
    }

    private static (Dictionary<string, string> Headers, string[] Cookies) ReadHeaders(HttpResponseMessage response)
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var cookies = new List<string>();
        foreach (var h in response.Headers)
        {
            if (h.Key.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase))
            {
                cookies.AddRange(h.Value);
                continue;
            }
            headers[h.Key] = string.Join(", ", h.Value);
        }
        foreach (var h in response.Content.Headers)
            headers[h.Key] = string.Join(", ", h.Value);
        return (headers, cookies.ToArray());
    }

    private static async Task<string> ReadCappedBodyAsync(HttpResponseMessage response, int cap, CancellationToken ct)
    {
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        var buffer = new byte[cap];
        var read = 0;
        while (read < cap)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(read, cap - read), ct);
            if (n == 0) break;
            read += n;
        }
        return DecodeBody(buffer, read);
    }

    /// <summary>
    /// The capped body as UTF-8 text, with one leading byte-order mark (U+FEFF) dropped. Notepad and
    /// other editors save one, and every check reads the text after it (a security.txt Contact line,
    /// whether a private file starts with HTML).
    /// </summary>
    internal static string DecodeBody(byte[] buffer, int read)
    {
        var text = Encoding.UTF8.GetString(buffer, 0, read);
        return text.Length > 0 && text[0] == '\uFEFF' ? text[1..] : text;
    }

    /// <summary>A DNS check: the names asked, the record found, or why a lookup did not complete (then Record is null
    /// and the finding must say "could not complete", never "not found").</summary>
    private sealed record SpfResult(IReadOnlyList<string> Names, string? Record, string? Failure = null);

    private static async Task<SpfResult> LookupSpfAsync(string hostname, CancellationToken ct)
    {
        var names = Hostname.SpfLookupNames(hostname);
        string? failure = null;
        foreach (var name in names)
        {
            ct.ThrowIfCancellationRequested();
            var answer = await DnsTxt.AskTxtAsync(name, ct);
            failure ??= answer.Failure is null ? null : name + ": " + answer.Failure;
            var spf = answer.Records.FirstOrDefault(r => r.StartsWith("v=spf1", StringComparison.OrdinalIgnoreCase));
            if (spf != null) return new SpfResult(names, spf.Length > 240 ? spf[..240] : spf, failure);
        }
        return new SpfResult(names, null, failure);
    }

    internal const string NsLookupDidNotComplete = "(the nameserver lookup did not complete)";

    /// <summary>For a record found on one name while the lookup on another name did not complete.</summary>
    private static string PartialLookupNote(SpfResult result) => result.Failure is null
        ? ""
        : $" We could not complete the lookup for {result.Failure}; the record above was found on another name.";

    /// <summary>The Incomplete finding for a DNS check whose lookup did not complete.</summary>
    private static Finding DnsLookupIncomplete(string title, SpfResult result, string method) => new(
        title,
        FindingState.Incomplete,
        $"We could not complete the DNS check for {title}: {result.Failure}. This is not the same as no record. Please run the check again.",
        method,
        $"A lookup that did not complete says nothing about whether {title} is published.");

    private static async Task<SpfResult> LookupDmarcAsync(string hostname, CancellationToken ct)
    {
        var apex = hostname.StartsWith("www.", StringComparison.Ordinal) && hostname.Split('.').Length > 2
            ? hostname[4..]
            : hostname;
        var name = "_dmarc." + apex;
        var answer = await DnsTxt.AskTxtAsync(name, ct);
        var rec = answer.Records.FirstOrDefault(r => r.StartsWith("v=DMARC1", StringComparison.OrdinalIgnoreCase));
        return new SpfResult(new[] { name }, rec is null ? null : rec.Length > 240 ? rec[..240] : rec,
            rec is null && answer.Failure is not null ? name + ": " + answer.Failure : null);
    }

    private static async Task<HttpResult> ReadMtaStsPolicyAsync(string hostname, CancellationToken ct)
    {
        var policyHost = "mta-sts." + Hostname.Apex(hostname);
        if (Hostname.Parse(policyHost) is null)
        {
            return new HttpResult(null, new Dictionary<string, string>(), "The MTA-STS policy hostname could not be parsed.");
        }
        var lookup = await ResolveAsync(policyHost, ct);
        if (lookup.Public.Count == 0)
        {
            var (status, note) = PolicyHostStop(lookup.Outcome, policyHost);
            return new HttpResult(status, new Dictionary<string, string>(), note);
        }
        var policyIp = lookup.Public
            .OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1)
            .First();
        return await ReadPublicPathAsync(policyHost, policyIp, "/.well-known/mta-sts.txt", 16 * 1024, ct);
    }

    private static async Task<HttpResult> ReadPublicPathAsync(
        string hostname, IPAddress ip, string path, int cap, CancellationToken ct)
    {
        if (!PublicPaths.Contains(path))
            return new HttpResult(null, new Dictionary<string, string>(), "That path is not in the allowlist.");
        try
        {
            using var handler = Handler(hostname, ip, 443);
            using var client = NewClient(handler);
            using var request = new HttpRequestMessage(HttpMethod.Get, $"https://{hostname}{path}");
            request.Headers.TryAddWithoutValidation("User-Agent", UserAgent);
            request.Headers.Host = hostname;
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            var (headers, _) = ReadHeaders(response);
            var body = await ReadCappedBodyAsync(response, cap, ct);
            return new HttpResult((int)response.StatusCode, headers, "Read " + path, body, response.Headers.Location?.ToString());
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            return new HttpResult(null, new Dictionary<string, string>(), path + " did not complete.");
        }
    }

    private static async Task<IReadOnlyList<LoginHit>> ProbeLoginPathsAsync(
        string hostname, IPAddress ip, CancellationToken ct)
    {
        using var handler = Handler(hostname, ip, 443);
        using var client = NewClient(handler);
        var tasks = LoginSurface.Paths.Select(async path =>
        {
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, $"https://{hostname}{path}");
                request.Headers.TryAddWithoutValidation("User-Agent", UserAgent);
                request.Headers.Host = hostname;
                using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
                var (headers, cookies) = ReadHeaders(response);
                headers.TryGetValue("location", out var loc);
                var body = await ReadCappedBodyAsync(response, 64 * 1024, ct);
                return new LoginHit(path, (int)response.StatusCode, loc, body, headers, cookies);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                return new LoginHit(path, null, null, null, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase), Array.Empty<string>());
            }
        });
        return await Task.WhenAll(tasks);
    }

    private static async Task<IReadOnlyList<FileHit>> ProbeNamedPathsAsync(
        string hostname, IPAddress ip, IReadOnlyList<string> paths, int cap, CancellationToken ct)
    {
        using var handler = Handler(hostname, ip, 443);
        using var client = NewClient(handler);
        var tasks = paths.Select(async path =>
        {
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, $"https://{hostname}{path}");
                request.Headers.TryAddWithoutValidation("User-Agent", UserAgent);
                request.Headers.Host = hostname;
                using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
                var body = await ReadCappedBodyAsync(response, cap, ct);
                var location = response.Headers.Location?.ToString();
                return new FileHit(path, (int)response.StatusCode, body, location);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                return new FileHit(path, null, null);
            }
        });
        return await Task.WhenAll(tasks);
    }

    private static async Task<Finding> ProbeHostPairAsync(string hostname, CancellationToken ct)
    {
        var sibling = HostPair.Sibling(hostname);
        if (sibling is null) return HostPair.Summary(hostname, null, null, null, false);
        var lookup = await ResolveAsync(sibling, ct);
        if (lookup.Public.Count == 0) return SiblingStop(lookup.Outcome, hostname, sibling);
        var ip = lookup.Public.OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1).First();
        try
        {
            using var handler = Handler(sibling, ip, 443);
            using var client = NewClient(handler);
            using var request = new HttpRequestMessage(HttpMethod.Head, $"https://{sibling}/");
            request.Headers.TryAddWithoutValidation("User-Agent", UserAgent);
            request.Headers.Host = sibling;
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            var (headers, _) = ReadHeaders(response);
            headers.TryGetValue("location", out var loc);
            return HostPair.Summary(hostname, sibling, (int)response.StatusCode, loc, true);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            return HostPair.Summary(hostname, sibling, null, null, true);
        }
    }

    private static async Task<SpfResult> LookupCaaAsync(string hostname, CancellationToken ct)
    {
        var names = Hostname.SpfLookupNames(hostname);
        var found = new List<string>();
        string? failure = null;
        foreach (var name in names)
        {
            ct.ThrowIfCancellationRequested();
            var answer = await DnsTxt.AskCaaAsync(name, ct);
            failure ??= answer.Failure is null ? null : name + ": " + answer.Failure;
            if (answer.Records.Count > 0) found.AddRange(answer.Records.Take(4));
        }
        return new SpfResult(names, found.Count == 0 ? null : string.Join("; ", found.Take(8)), failure);
    }

    private static async Task<SpfResult> LookupDkimAsync(string hostname, CancellationToken ct)
    {
        var apex = Hostname.Apex(hostname);
        var names = new[]
        {
            "default._domainkey." + apex,
            "google._domainkey." + apex,
            "selector1._domainkey." + apex,
            "selector2._domainkey." + apex,
            "k1._domainkey." + apex,
            "s1._domainkey." + apex,
            "s2._domainkey." + apex,
            "mail._domainkey." + apex,
            "dkim._domainkey." + apex,
            "smtp._domainkey." + apex
        };
        var tasks = names.Select(async name =>
        {
            var answer = await DnsTxt.AskTxtAsync(name, ct);
            var hit = answer.Records.Any(r => r.Contains("v=DKIM1", StringComparison.OrdinalIgnoreCase) || r.Contains("p=", StringComparison.OrdinalIgnoreCase));
            return (Found: hit ? name : null, Failure: answer.Failure is null ? null : name + ": " + answer.Failure);
        });
        var results = await Task.WhenAll(tasks);
        var found = results.Where(x => x.Found != null).Select(x => x.Found!).ToArray();
        // No selector found and any lookup failed: the missing one may be the one that failed, so say so.
        var failure = results.Select(x => x.Failure).FirstOrDefault(x => x != null);
        return new SpfResult(names, found.Length == 0 ? null : string.Join(", ", found), found.Length == 0 ? failure : null);
    }

    /// <summary>A public file answered 429, 5xx or another status that proves nothing: Incomplete, never NotFound.</summary>
    private static Finding UnclearFileFinding(string title, string file, int? status, string method, string? extra = null) =>
        new(title, FindingState.Incomplete,
            file + " answered " + PathAnswer.Reason(status) + ", so Rampart could not tell whether it is published. "
                + (extra is null ? "" : extra + " ") + PathAnswer.TryAgain,
            method,
            PathAnswer.UnclearCaveat);

    /// <summary>Where a 3xx pointed, from the Location header, or a plain note when it had none.</summary>
    private static string LocationOf(HttpResult result)
    {
        var loc = result.Location;
        if (string.IsNullOrWhiteSpace(loc) && result.Headers.TryGetValue("location", out var h)) loc = h;
        return string.IsNullOrWhiteSpace(loc) ? "no Location header" : "Location " + loc;
    }

    /// <summary>
    /// security.txt and robots.txt. A redirect (301, 302, 303, 307, 308) is not followed, so it is
    /// Could not complete with where it pointed (RFC 9116 and RFC 9309 both allow one).
    /// robots.txt: any 4xx except 429 is Not found, because RFC 9309 section 2.3.1.3 treats it as
    /// unavailable (crawlers may crawl everything, as with no file). security.txt: 404 or 410 is
    /// Not found, 401 or 403 is Not found worded "refused or not found", and a 200 is Present only
    /// when it is a plain text file with a Contact line (RFC 9116 section 2.5.3). Anything else is
    /// Could not complete.
    /// </summary>
    internal static Finding PublicFileFinding(string title, HttpResult result, string method)
    {
        const string hygiene = "This is a public RFC or convention file. Its absence is hygiene, not a breach.";
        var robots = title.Equals("robots.txt", StringComparison.OrdinalIgnoreCase);
        if (result.Status is null)
        {
            return new Finding(title, FindingState.Incomplete, result.Note, method,
                "A timeout is not proof the file is missing.");
        }

        var status = result.Status.Value;
        if (status is 301 or 302 or 303 or 307 or 308)
        {
            return new Finding(
                title,
                FindingState.Incomplete,
                title + " answered HTTP " + status + " with " + LocationOf(result) + ". Rampart does not follow redirects, so it did not read the file at that address. "
                    + (robots
                        ? "RFC 9309 section 2.3.1.2 says crawlers \"SHOULD follow at least five consecutive redirects\", so a robots.txt at the end of the redirect still counts."
                        : "RFC 9116 allows security.txt to redirect, and asks people to check where a redirect leads before they trust the file."),
                method,
                "A redirect is neither a missing file nor a published one until the target is read.");
        }

        if (robots && status is >= 400 and < 500 && status != 429)
        {
            var what = status switch
            {
                401 or 403 => "robots.txt was refused (HTTP " + status + "). ",
                404 or 410 => "robots.txt was not found (HTTP " + status + "). ",
                _ => "robots.txt answered HTTP " + status + ". "
            };
            return new Finding(title, FindingState.NotFound,
                what + "RFC 9309 section 2.3.1.3 treats any 4xx answer as unavailable: crawlers may then crawl everything, the same as with no robots.txt.",
                method,
                status is 401 or 403
                    ? "A refusal can be a firewall or CDN rule rather than the site itself. Rampart did not sign in. " + hygiene
                    : hygiene);
        }

        var kind = status is >= 300 and < 400 ? PathAnswerKind.Unclear : PathAnswer.Classify(status);
        switch (kind)
        {
            case PathAnswerKind.Unclear:
                return UnclearFileFinding(title, title, status, method,
                    robots && status is >= 500 and < 600
                        ? "Under RFC 9309, crawlers treat a server error on robots.txt as \"do not crawl anything\" until it answers again."
                        : null);
            case PathAnswerKind.Refused:
                return new Finding(title, FindingState.NotFound,
                    title + " was refused or not found (HTTP " + status + "). It is meant to be read by anyone without signing in, so people who want to report a security problem cannot read it.",
                    method,
                    "A refusal can be a firewall or CDN rule rather than the site itself. Rampart did not sign in. " + hygiene);
            case PathAnswerKind.NotFound:
                return new Finding(title, FindingState.NotFound,
                    title + " was not found (HTTP " + status + ").",
                    method,
                    hygiene);
        }

        if (string.IsNullOrWhiteSpace(result.Body))
        {
            return new Finding(title, FindingState.NotFound,
                title + " answered HTTP " + status + " with an empty body.", method, hygiene);
        }

        if (!robots)
        {
            if (result.Body.TrimStart().StartsWith("<", StringComparison.Ordinal))
            {
                return new Finding(title, FindingState.NotFound,
                    "security.txt answered HTTP " + status + " with an HTML page, not a security.txt file. RFC 9116 asks for a plain text file, so this does not count as published.",
                    method,
                    "Many sites answer every address with their main web page. " + hygiene);
            }
            if (!SecurityTxtContact.IsMatch(result.Body))
            {
                return new Finding(title, FindingState.NotFound,
                    "security.txt answered HTTP " + status + " but has no Contact line, which RFC 9116 section 2.5.3 requires, so it is not a valid file.",
                    method,
                    hygiene);
            }
        }

        return new Finding(title, FindingState.Present,
            title + " answered HTTP " + status + " on this public address.", method, hygiene);
    }

    private static readonly System.Text.RegularExpressions.Regex SecurityTxtContact = new(
        @"^[ \t]*Contact:[ \t]*\S",
        System.Text.RegularExpressions.RegexOptions.Multiline | System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(100));

    private static async Task<Finding> LookupDnssecAsync(string hostname, CancellationToken ct)
    {
        var apex = Hostname.Apex(hostname);
        var dsTask = DnsTxt.AskDsAsync(apex, ct);
        var keyTask = DnsTxt.AskDnsKeyAsync(apex, ct);
        await Task.WhenAll(dsTask, keyTask);
        var dsAnswer = await dsTask;
        var keyAnswer = await keyTask;
        var ds = dsAnswer.Records;
        var keys = keyAnswer.Records;
        // "No DS" and "DNSKEY without DS" both need both answers; a DS record found is enough on its own.
        if (ds.Count == 0 && (dsAnswer.Failure ?? keyAnswer.Failure) is { } failure)
            return DnsLookupIncomplete("DNSSEC", new SpfResult(new[] { apex }, null, apex + ": " + failure),
                "Asked the system resolver for DS and DNSKEY on the apex name.");
        if (ds.Count == 0 && keys.Count == 0)
        {
            return new Finding(
                "DNSSEC",
                FindingState.NotFound,
                "No DS or DNSKEY record was found on the apex. The parent zone may not have a Delegation Signer for this name.",
                "Asked the system resolver for DS and DNSKEY on the apex name.",
                "A missing DS record is common. It does not mean DNS is forged. Enabling DNSSEC is a registrar and DNS-host task.");
        }
        if (ds.Count == 0)
        {
            return new Finding(
                "DNSSEC",
                FindingState.Attention,
                "A DNSKEY is published on the apex (" + keys.Count + " answer(s)), but no DS record was found at the parent. The chain is incomplete until the registrar publishes DS.",
                "Asked the system resolver for DS and DNSKEY on the apex name.",
                "Presence of DNSKEY without DS usually means DNSSEC was turned on at the DNS host but not at the registrar.");
        }
        return new Finding(
            "DNSSEC",
            FindingState.Present,
            "A DS record is published on the apex (" + ds.Count + " answer(s))"
                + (keys.Count > 0 ? " and DNSKEY is present (" + keys.Count + " answer(s))." : "."),
            "Asked the system resolver for DS and DNSKEY on the apex name.",
            "Presence of DS is not a full chain validation. This program does not walk the DNSSEC chain to the root.");
    }

    private static Finding CaaFinding(SpfResult caa)
    {
        if (caa.Record is null && caa.Failure is not null)
            return DnsLookupIncomplete("CAA", caa, "Asked the system resolver for CAA on the typed hostname.");
        if (caa.Record is null)
        {
            return new Finding(
                "CAA",
                FindingState.NotFound,
                "No CAA record was found on " + string.Join(" or ", caa.Names) + ".",
                "Asked the system resolver for CAA on the typed hostname.",
                "Missing CAA does not mean a certificate was issued wrongly. It means this name does not restrict which CAs may issue.");
        }
        return new Finding(
            "CAA",
            FindingState.Present,
            "CAA is published: " + caa.Record + "." + PartialLookupNote(caa),
            "Asked the system resolver for CAA on the typed hostname.",
            "This program does not evaluate issuewild or iodef mailboxes.");
    }

    private static Finding DkimFinding(SpfResult dkim)
    {
        if (dkim.Failure is not null)
            return DnsLookupIncomplete("DKIM", dkim, "Requested TXT on common selectors (default, google, selector1, selector2, k1, s1, s2, mail, dkim, smtp) under _domainkey plus the apex. Only parsed names are queried.");
        if (dkim.Record is null)
        {
            return new Finding(
                "DKIM",
                FindingState.NotFound,
                "No DKIM TXT was found on the common selectors " + string.Join(", ", dkim.Names) + ".",
                "Requested TXT on common selectors (default, google, selector1, selector2, k1, s1, s2, mail, dkim, smtp) under _domainkey plus the apex. Only parsed names are queried.",
                "Many hosts use a different selector. Absence here is not proof DKIM is unpublished.");
        }
        return new Finding(
            "DKIM",
            FindingState.Present,
            "A DKIM-like TXT record was found on: " + dkim.Record + ".",
            "Requested TXT on common selectors (default, google, selector1, selector2, k1, s1, s2, mail, dkim, smtp) under _domainkey plus the apex. Only parsed names are queried.",
            "This program does not validate signatures or rotate keys.");
    }

    internal static Finding HttpsFinding(HttpResult http)
    {
        var ok = http.Status is >= 100 and < 500;
        return new Finding(
            "HTTPS",
            ok ? FindingState.Present : FindingState.Incomplete,
            ok ? http.Note + (http.Status is null ? "" : $" HTTP status {http.Status}.") : http.Note,
            "Opened a TLS connection to a public address on port 443 (IPv4 first, then at most two further addresses if needed), then sent HTTP HEAD / with no request body and no redirect following.",
            "A response on HTTPS does not mean the site is well configured or that other ports and paths are safe.");
    }

    private static Finding CertificateFinding(string hostname, CertResult cert)
    {
        if (cert.NotAfter is null)
        {
            return new Finding(
                "Certificate",
                FindingState.Incomplete,
                cert.Error ?? "No certificate could be read.",
                "Completed a TLS handshake to a public address using this hostname as SNI, then read the leaf certificate. IPv4 is tried before IPv6. Up to three public addresses are tried.",
                "A failed handshake can be a timeout, a firewall, or a name mismatch.");
        }

        var days = (int)Math.Floor((cert.NotAfter.Value - DateTimeOffset.UtcNow).TotalDays);
        var covers = Hostname.CertificateCoversHost(hostname, cert.Names);
        var weakKey = string.Equals(cert.KeyAlgorithm, "RSA", StringComparison.OrdinalIgnoreCase)
            && cert.KeySize is int rsaBits && rsaBits < 2048;
        var state = days < 0 || !covers
            ? FindingState.NotFound
            : weakKey
                ? FindingState.Attention
                : FindingState.Present;
        var obs = new StringBuilder();
        obs.Append(days >= 0 ? $"{days} day{(days == 1 ? "" : "s")} remaining (UTC {cert.NotAfter.Value:yyyy-MM-dd})." : $"Expired {Math.Abs(days)} day{(Math.Abs(days) == 1 ? "" : "s")} ago.");
        if (!string.IsNullOrWhiteSpace(cert.Issuer)) obs.Append($" Issuer: {cert.Issuer}.");
        if (!string.IsNullOrWhiteSpace(cert.KeyAlgorithm))
        {
            obs.Append($" Leaf key: {cert.KeyAlgorithm}");
            if (cert.KeySize is int bits) obs.Append($" {bits} bits");
            obs.Append('.');
        }
        if (weakKey) obs.Append(" The RSA leaf key is shorter than 2048 bits.");
        obs.Append(covers ? " The certificate names this hostname." : " The certificate does not clearly name this hostname.");
        obs.Append(cert.Trusted ? " Windows trusted the certification path." : " Windows did not fully trust the certification path.");
        return new Finding(
            "Certificate",
            state,
            obs.ToString(),
            "Read NotAfter and subject alternative names from the leaf certificate presented in the TLS handshake. Trust used the Windows certificate store. Days remaining are whole UTC days.",
            "A named, unexpired certificate does not prove every subdomain or mail server is covered, and it does not prove the operator of the site is who they claim.");
    }

    private static IEnumerable<Finding> HeaderFindings(int? status, IReadOnlyDictionary<string, string> headers)
    {
        var csp = headers.TryGetValue("Content-Security-Policy", out var cspVal) ? cspVal : "";
        foreach (var name in HeaderNames)
        {
            var present = headers.ContainsKey(name);
            if (name == "X-Frame-Options" && csp.Contains("frame-ancestors", StringComparison.OrdinalIgnoreCase))
            {
                present = true;
            }
            var hstsDisabled = name == "Strict-Transport-Security"
                && present
                && HeaderFacts.HstsDisablesHttps(headers[name]);
            var hstsShort = name == "Strict-Transport-Security"
                && present
                && !hstsDisabled
                && HeaderFacts.HstsMaxAgeIsShort(headers[name]);
            var hstsNoSub = name == "Strict-Transport-Security"
                && present
                && !hstsDisabled
                && !hstsShort
                && !HeaderFacts.HstsHasIncludeSubDomains(headers[name]);
            var cspUnsafe = name == "Content-Security-Policy"
                && present
                && HeaderFacts.CspAllowsUnsafeInline(headers[name]);
            var hint = name switch
            {
                "Strict-Transport-Security" => "Tells browsers to keep using HTTPS.",
                "Content-Security-Policy" => "Limits scripts, frames, and other sources.",
                "X-Content-Type-Options" => "Stops the browser guessing file types.",
                "X-Frame-Options" => "Clickjacking control. CSP frame-ancestors can cover this too.",
                "Referrer-Policy" => "Limits what other sites see in the Referer header.",
                "Permissions-Policy" => "Turns off camera, microphone, and similar features.",
                "Cross-Origin-Opener-Policy" => "Isolates the browsing context from cross-origin popups.",
                "Cross-Origin-Resource-Policy" => "Limits which other origins can load this response as a resource.",
                "Cross-Origin-Embedder-Policy" => "Required together with COOP for a cross-origin isolated context (SharedArrayBuffer). Many brochure sites do not need it.",
                _ => name
            };
            var state = status is null
                ? FindingState.Incomplete
                : hstsDisabled || hstsShort || cspUnsafe
                    ? FindingState.Attention
                    : present
                        ? FindingState.Present
                        : FindingState.NotFound;
            var observation = status is null
                ? "Headers were not read because HTTPS did not complete."
                : hstsDisabled
                    ? $"{name} is present with max-age at or below zero, which tells browsers to forget HTTPS. {hint}"
                    : hstsShort
                        ? $"{name} is present with max-age {HeaderFacts.HstsMaxAge(headers[name])} seconds, which is shorter than 180 days. {hint}"
                        : hstsNoSub
                            ? $"{name} is present without includeSubDomains. Child names will not inherit this policy. That is recorded; it is not a defect by itself. {hint}"
                            : cspUnsafe
                                ? $"{name} is present. script-src includes unsafe-inline. {hint}"
                                : present
                                    ? $"{name} is present. {hint}"
                                    : $"{name} was not present on HEAD / or GET /. {hint}";
            yield return new Finding(
                name,
                state,
                observation,
                "Read response headers from HTTPS HEAD / and GET /. Names are compared without regard to case. Redirects are not followed. Compressed bodies are decompressed before HTML is read.",
                "A missing header is a fact about this response, not proof of a breach. Extra headers on other paths are not shown.");
        }
    }

    /// <summary>The stack was read, but the version of these products took too long to read from the homepage.</summary>
    internal static Finding VersionTimeoutFinding(IReadOnlyCollection<string> products) =>
        new(
            "Advertised stack",
            FindingState.Incomplete,
            "Rampart could not read the version of " + NameSome(products) + " from the homepage in time (each version pattern has "
                + AdvisoryDb.ExtractorTimeout.TotalSeconds + " seconds, and all of them together " + AdvisoryDb.DetectionBudget.TotalSeconds
                + " seconds), so known advisories for " + (products.Count == 1 ? "it" : "them") + " are not shown.",
            "The rest of the advertised stack, and the rest of the report, still apply.",
            "Run the check again. A computer that is very busy can make this happen once; if it happens every time, the homepage may be unusually large.");

    /// <summary>Up to five names, then how many more, so a long list stays readable.</summary>
    private static string NameSome(IReadOnlyCollection<string> names) =>
        names.Count <= 5 ? string.Join(", ", names) : string.Join(", ", names.Take(5)) + " and " + (names.Count - 5) + " more";

    private static Finding IncompleteFinding(string title) =>
        new(
            title,
            FindingState.Incomplete,
            "This check did not finish.",
            "The rest of the report still applies.",
            "A failed parser is not a finding about the hostname.");

    private static Finding SafeFinding(string title, Func<Finding> make)
    {
        try
        {
            return make();
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            return IncompleteFinding(title);
        }
    }

    private static Finding TlsFinding(CertResult cert)
    {
        if (string.IsNullOrEmpty(cert.TlsProtocol))
        {
            return new Finding(
                "TLS",
                FindingState.Incomplete,
                "No TLS protocol was recorded.",
                "Read SslStream.SslProtocol after AuthenticateAsClient with TLS 1.2 and 1.3 offered.",
                "The client offered only TLS 1.2 and 1.3. An old-only server may fail the handshake instead of negotiating TLS 1.0.");
        }
        var old = cert.TlsProtocol is "Tls" or "Tls11" or "Ssl2" or "Ssl3";
        var weakCipher = TlsFacts.CipherLacksForwardSecrecy(cert.Cipher) || TlsFacts.CipherUsesLegacyBulk(cert.Cipher);
        var weakKey = TlsFacts.RsaKeyIsWeak(cert.KeyAlgorithm, cert.KeySize);
        var attention = old || weakCipher || weakKey;
        var obs = new StringBuilder();
        obs.Append($"The handshake used {cert.TlsProtocol}.");
        if (!string.IsNullOrWhiteSpace(cert.Cipher)) obs.Append($" Cipher: {cert.Cipher}.");
        if (!string.IsNullOrWhiteSpace(cert.Alpn)) obs.Append($" ALPN: {cert.Alpn}.");
        if (!string.IsNullOrWhiteSpace(cert.KeyAlgorithm))
        {
            obs.Append($" Leaf key: {cert.KeyAlgorithm}");
            if (cert.KeySize is int bits) obs.Append($" {bits} bits");
            obs.Append('.');
        }
        if (!string.IsNullOrWhiteSpace(cert.SignatureAlgorithm)) obs.Append($" Signature: {cert.SignatureAlgorithm}.");
        if (weakCipher) obs.Append(" The cipher is CBC, RC4, 3DES, or RSA key-exchange without forward secrecy.");
        if (weakKey) obs.Append(" The RSA public key is shorter than 2048 bits.");
        return new Finding(
            "TLS",
            attention ? FindingState.Attention : FindingState.Present,
            obs.ToString(),
            "Read SslStream.SslProtocol, NegotiatedCipherSuite, and NegotiatedApplicationProtocol after AuthenticateAsClient. The leaf public key size was read from the certificate. The client offered TLS 1.2 and 1.3 only.",
            "This is the version and cipher used for this one connection. It is not a scan of every cipher the server still offers.");
    }

    internal static Finding HttpRedirectFinding(HttpResult http80)
    {
        if (http80.ByProxy)
        {
            return new Finding(
                "HTTP",
                FindingState.Incomplete,
                "Port 80 was answered by a proxy on this network, not from the site, so the site's port 80 was not seen.",
                "Opened the same public address on port 80 and sent HEAD /. This computer has a proxy set, and the answer was an answer that normally comes from a proxy (status 407 or a Proxy-Authenticate header).",
                "Run Rampart from a network without an intercepting proxy to see the site's own answer on port 80.");
        }
        if (http80.Status is null)
        {
            return new Finding(
                "HTTP",
                FindingState.Present,
                http80.Note,
                "Opened the same public address on port 80 and sent HEAD /. No other ports were tried.",
                "A closed port 80 is common. It does not prove HTTPS is forced from every client.");
        }
        var toHttps = http80.Location != null && http80.Location.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
        var state = toHttps ? FindingState.Present : FindingState.NotFound;
        return new Finding(
            "HTTP",
            state,
            toHttps
                ? $"Port 80 redirected to HTTPS ({http80.Status})."
                : $"Port 80 answered with status {http80.Status}" + (http80.Location is null ? "." : $" and Location {http80.Location}."),
            "Opened the same public address on port 80 and sent HEAD /. Redirects were not followed.",
            "This is not a full HTTP site crawl.");
    }

    private static Finding ServerDisclosureFinding(IReadOnlyDictionary<string, string> headers)
    {
        headers.TryGetValue("Server", out var server);
        headers.TryGetValue("X-Powered-By", out var powered);
        if (string.IsNullOrEmpty(server) && string.IsNullOrEmpty(powered))
        {
            return new Finding(
                "Server disclosure",
                FindingState.Present,
                "No Server or X-Powered-By header on this response.",
                "Read Server and X-Powered-By on HTTPS HEAD / and GET /.",
                "Other headers can still name a framework.");
        }
        var bits = new List<string>();
        if (!string.IsNullOrEmpty(server)) bits.Add("Server=" + server);
        if (!string.IsNullOrEmpty(powered)) bits.Add("X-Powered-By=" + powered);
        var cloudflareOnly =
            string.IsNullOrEmpty(powered)
            && server != null
            && server.Equals("cloudflare", StringComparison.OrdinalIgnoreCase);
        if (cloudflareOnly)
        {
            return new Finding(
                "Server disclosure",
                FindingState.Present,
                "Server is cloudflare. That is expected when Cloudflare is the public edge. It is not a version string.",
                "Read Server and X-Powered-By on HTTPS HEAD / and GET /.",
                "Hiding Server on Cloudflare is a Transform Rule at the edge. next.config.ts cannot remove it.");
        }
        return new Finding(
            "Server disclosure",
            FindingState.Attention,
            "This response names the stack: " + string.Join("; ", bits) + ".",
            "Read Server and X-Powered-By on HTTPS HEAD / and GET /.",
            "Removing a header is hygiene. It does not hide a vulnerable version by itself.");
    }

    private static IEnumerable<Finding> CveFindings(IReadOnlyList<StackHint> stack)
    {
        if (!AdvisoryDb.CatalogueLoaded)
        {
            yield return new Finding(
                "Known CVEs (advertised versions)",
                FindingState.Incomplete,
                "The local advisory catalogue could not be read, so advertised versions were not compared.",
                "The catalogue is embedded in the executable and is not fetched at run time.",
                "This is a program defect, not a finding about the hostname.");
            yield break;
        }
        var hits = CveCatalog.Match(stack);
        if (hits.Count == 0)
        {
            yield return new Finding(
                "Known CVEs (advertised versions)",
                FindingState.Present,
                stack.Count == 0
                    ? "The homepage and headers did not advertise a product version this catalogue knows."
                    : "Advertised versions did not match the small sourced catalogue in this program.",
                $"Compared advertised versions from headers and homepage HTML with a local catalogue of {AdvisoryDb.ProductCount} products and {AdvisoryDb.AdvisoryCount} advisories (built {AdvisoryDb.Built}). JavaScript matches use Retire.js ranges on homepage URLs. Next.js, React, Vue, Nuxt, jQuery, Bootstrap, and WordPress core use GitHub Advisory ranges when a version is advertised. PHP end of life is included. Plugin files were not downloaded. NVD was not queried live.",
                "A clean result is not clearance. The catalogue is short on purpose so we do not invent matches.");
            yield break;
        }
        foreach (var (entry, hint) in hits)
        {
            yield return new Finding(
                entry.Id,
                FindingState.Attention,
                $"{entry.Product} {hint.Version} matches {entry.Id}. {entry.Summary}",
                $"Version {hint.Version} was taken from: {hint.Evidence}. Matched locally against {entry.SourceUrl}.",
                "A catalogue match is a prompt to upgrade. It is not proof that this host is exploitable, and this program does not send exploit traffic.");
        }
    }

    private static Finding DmarcFinding(SpfResult dmarc)
    {
        if (dmarc.Failure is not null)
            return DnsLookupIncomplete("DMARC", dmarc,
                "Requested TXT through the system DNS resolver (DnsClient) on _dmarc. plus the apex name. Only a parsed hostname is queried.");
        if (dmarc.Record is null)
        {
            return new Finding(
                "DMARC",
                FindingState.NotFound,
                $"No v=DMARC1 TXT record was found on {string.Join(" or ", dmarc.Names)}.",
                "Requested TXT through the system DNS resolver (DnsClient) on _dmarc. plus the apex name. Only a parsed hostname is queried.",
                "Missing DMARC is not proof that mail is forged. Publish SPF first.");
        }
        var monitor = HeaderFacts.DmarcIsMonitorOnly(dmarc.Record);
        return new Finding(
            "DMARC",
            monitor ? FindingState.Attention : FindingState.Present,
            monitor
                ? "A DMARC record is published with p=none (monitor only) on " + string.Join(", ", dmarc.Names) + "."
                : "A DMARC record is published on " + string.Join(", ", dmarc.Names) + ".",
            "Requested TXT through the system DNS resolver (DnsClient) on _dmarc. plus the apex name. Only a parsed hostname is queried.",
            "This program does not evaluate rua mailboxes or forensic reporting.");
    }

    private static Finding SpfFinding(SpfResult spf)
    {
        if (spf.Record is null && spf.Failure is not null)
            return DnsLookupIncomplete("SPF", spf,
                "Requested TXT through the system DNS resolver (DnsClient) on the hostname and, when the name starts with www, on the parent name. Only records that begin with v=spf1 are counted. Only parsed hostnames are queried.");
        if (spf.Record is null)
        {
            return new Finding(
                "SPF",
                FindingState.NotFound,
                $"No v=spf1 TXT record was found on {string.Join(" or ", spf.Names)}.",
                "Requested TXT through the system DNS resolver (DnsClient) on the hostname and, when the name starts with www, on the parent name. Only records that begin with v=spf1 are counted. Only parsed hostnames are queried.",
                "The absence of SPF is not proof that mail is forged. DKIM is not checked here.");
        }
        var open = HeaderFacts.SpfAllIsPermissive(spf.Record);
        return new Finding(
            "SPF",
            open ? FindingState.Attention : FindingState.Present,
            open
                ? "An SPF record is published, but the all mechanism is +all, all, or ?all, which permits or does not restrict unexpected senders: " + spf.Record + "." + PartialLookupNote(spf)
                : $"An SPF record is published on one of: {string.Join(", ", spf.Names)}." + PartialLookupNote(spf),
            "Requested TXT through the system DNS resolver (DnsClient) on the hostname and, when the name starts with www, on the parent name. Only records that begin with v=spf1 are counted. Only parsed hostnames are queried.",
            "Publishing SPF does not prove mail will pass, and this program does not evaluate include: chains.");
    }

    private static async Task<SpfResult> LookupMxAsync(string hostname, CancellationToken ct)
    {
        var apex = Hostname.Apex(hostname);
        var answer = await DnsTxt.AskMxAsync(apex, ct);
        var recs = answer.Records;
        return new SpfResult(new[] { apex }, recs.Count == 0 ? null : string.Join("; ", recs.Take(8)),
            recs.Count == 0 && answer.Failure is not null ? apex + ": " + answer.Failure : null);
    }

    private static async Task<SpfResult> LookupNsAsync(string hostname, CancellationToken ct)
    {
        var apex = Hostname.Apex(hostname);
        var answer = await DnsTxt.AskNsAsync(apex, ct);
        var recs = answer.Records;
        return new SpfResult(new[] { apex }, recs.Count == 0 ? null : string.Join(", ", recs.Take(8)),
            recs.Count == 0 && answer.Failure is not null ? apex + ": " + answer.Failure : null);
    }

    private static Finding MxFinding(SpfResult mx)
    {
        if (mx.Failure is not null)
            return DnsLookupIncomplete("MX", mx, "Asked the system resolver for MX on the apex name.");
        if (mx.Record is null)
        {
            return new Finding(
                "MX",
                FindingState.NotFound,
                "No MX record was found on " + string.Join(" or ", mx.Names) + ".",
                "Asked the system resolver for MX on the apex name.",
                "Some hosts accept mail on the A record instead. Absence of MX is not proof that mail cannot be delivered. A null MX (preference 0 and a dot) is a published refusal to accept mail.");
        }
        var nullMx = mx.Record.Contains(" 0 .", StringComparison.Ordinal) || mx.Record.TrimEnd().EndsWith(" 0 .", StringComparison.Ordinal);
        return new Finding(
            "MX",
            FindingState.Present,
            (nullMx ? "A null MX is published (this name does not accept mail): " : "MX is published: ") + mx.Record,
            "Asked the system resolver for MX on the apex name. Preference and exchange are recorded. The mail server itself is not contacted.",
            "This program does not open port 25, 465, or 587, and it does not send mail.");
    }

    private static Finding NsFinding(SpfResult ns)
    {
        if (ns.Failure is not null)
            return DnsLookupIncomplete("Nameservers", ns, "Asked the system resolver for NS on the apex name.");
        if (ns.Record is null)
        {
            return new Finding(
                "Nameservers",
                FindingState.Incomplete,
                "No NS record was returned for " + string.Join(" or ", ns.Names) + ".",
                "Asked the system resolver for NS on the apex name.",
                "A resolver can omit NS from the answer section. That is not proof the zone has no nameservers.");
        }
        return new Finding(
            "Nameservers",
            FindingState.Present,
            "Apex nameservers: " + ns.Record + ".",
            "Asked the system resolver for NS on the apex name.",
            "This is who currently answers DNS for the zone, not a registrar transfer check.");
    }

    private static Finding AddressFamilyFinding(IReadOnlyList<IPAddress> publicIps, IPAddress working)
    {
        var v4 = publicIps.Any(a => a.AddressFamily == AddressFamily.InterNetwork);
        var v6 = publicIps.Any(a => a.AddressFamily == AddressFamily.InterNetworkV6);
        var used = working.AddressFamily == AddressFamily.InterNetwork ? "IPv4" : "IPv6";
        var obs = v4 && v6
            ? $"Public addresses include IPv4 and IPv6. This run used {used} ({working}) for HTTPS."
            : v4
                ? $"Public addresses are IPv4 only. This run used {working}."
                : $"Public addresses are IPv6 only. This run used {working}.";
        return new Finding(
            "Address family",
            FindingState.Present,
            obs,
            "Resolved A and AAAA, dropped blocked addresses, then opened TLS on IPv4 first.",
            "IPv4-only is common for small sites. This is not a dual-stack compliance audit.");
    }

    private static Finding HomepageTypeFinding(HttpResult page)
    {
        if (page.Status is null)
        {
            return new Finding(
                "Homepage",
                FindingState.Incomplete,
                "GET / did not complete, so the homepage type was not recorded.",
                "Read Content-Type and the capped body length from GET /.",
                "A timeout is not proof the homepage is missing.");
        }
        page.Headers.TryGetValue("Content-Type", out var type);
        var bytes = page.Body?.Length ?? 0;
        var typeText = string.IsNullOrWhiteSpace(type) ? "no Content-Type header" : type;
        return new Finding(
            "Homepage",
            FindingState.Present,
            $"GET / answered HTTP {page.Status} with {typeText}. {bytes} character(s) of the body were kept (cap {MaxBodyBytes}).",
            "Read Content-Type and a capped UTF-8 body from GET / with redirects disabled.",
            "A 3xx status is recorded and not followed. Later paths are not fetched.");
    }

    private static Finding CorsFinding(IReadOnlyDictionary<string, string> headers)
    {
        headers.TryGetValue("Access-Control-Allow-Origin", out var acao);
        if (string.IsNullOrWhiteSpace(acao))
        {
            return new Finding(
                "CORS",
                FindingState.Present,
                "No Access-Control-Allow-Origin header on this response.",
                "Read Access-Control-Allow-Origin on HTTPS HEAD / and GET /.",
                "APIs on other paths can still send CORS headers. This check is the homepage only.");
        }
        if (HeaderFacts.CorsAllowsAnyOrigin(acao))
        {
            return new Finding(
                "CORS",
                FindingState.Attention,
                "Access-Control-Allow-Origin is * on the homepage response.",
                "Read Access-Control-Allow-Origin on HTTPS HEAD / and GET /.",
                "A public brochure page can use *. Treat this as a prompt to confirm no authenticated API lives on the same origin with the same header.");
        }
        return new Finding(
            "CORS",
            FindingState.Present,
            "Access-Control-Allow-Origin is set to a specific origin: " + acao + ".",
            "Read Access-Control-Allow-Origin on HTTPS HEAD / and GET /.",
            "This is not a full CORS preflight test. OPTIONS is not sent.");
    }

    private static Finding XssProtectionFinding(IReadOnlyDictionary<string, string> headers)
    {
        headers.TryGetValue("X-XSS-Protection", out var xss);
        if (string.IsNullOrWhiteSpace(xss))
        {
            return new Finding(
                "X-XSS-Protection",
                FindingState.Present,
                "No X-XSS-Protection header. Modern browsers ignore this header; omitting it is correct.",
                "Read X-XSS-Protection on HTTPS HEAD / and GET /.",
                "Do not add this header to new sites. Use Content-Security-Policy instead.");
        }
        if (HeaderFacts.XssProtectionIsLegacyEnabled(xss))
        {
            return new Finding(
                "X-XSS-Protection",
                FindingState.Attention,
                "X-XSS-Protection is present with a non-zero value (" + xss + "). Old Internet Explorer XSS filters can introduce XSS. Prefer omitting the header or setting it to 0.",
                "Read X-XSS-Protection on HTTPS HEAD / and GET /.",
                "Current Chrome, Firefox, and Edge ignore this header.");
        }
        return new Finding(
            "X-XSS-Protection",
            FindingState.Present,
            "X-XSS-Protection is present and disabled (" + xss + ").",
            "Read X-XSS-Protection on HTTPS HEAD / and GET /.",
            "Omitting the header entirely is also correct.");
    }

    internal static Finding MtaStsFileFinding(HttpResult result)
    {
        const string where = "GET /.well-known/mta-sts.txt on the same public address.";
        if (result.Status is null)
        {
            return new Finding("MTA-STS policy", FindingState.Incomplete, result.Note, where,
                "A timeout is not proof the file is missing.");
        }
        if (result.Status is >= 300 and < 400)
        {
            return new Finding("MTA-STS policy", FindingState.NotFound,
                "mta-sts.txt answered HTTP " + result.Status + " with " + LocationOf(result)
                    + ". RFC 8461 section 3.3 says mail servers must not follow redirects for this policy and accept only HTTP 200, so a redirect counts as no policy.",
                "Resolved mta-sts. plus the apex, then GET /.well-known/mta-sts.txt on that public hostname (RFC 8461), body capped, no redirect.",
                "Serve the policy directly on the mta-sts subdomain with HTTP 200.");
        }
        var kind = PathAnswer.Classify(result.Status);
        if (kind == PathAnswerKind.Unclear)
        {
            return UnclearFileFinding("MTA-STS policy", "mta-sts.txt", result.Status, where);
        }
        var ok = kind == PathAnswerKind.Served
            && result.Body != null
            && result.Body.Contains("STSv1", StringComparison.OrdinalIgnoreCase);
        // A real response carries the note "Read <path>"; a stop before the request (no address) carries its reason.
        var stopNote = !string.IsNullOrWhiteSpace(result.Note) && !result.Note.StartsWith("Read ", StringComparison.Ordinal);
        string observation;
        if (ok) observation = "mta-sts.txt answered HTTP " + result.Status + " and named STSv1.";
        else if (stopNote) observation = result.Note;
        else if (kind == PathAnswerKind.Refused) observation = "mta-sts.txt was refused or not found (HTTP " + result.Status + "). Mail servers fetch it without signing in, so a refusal counts as no policy.";
        else if (kind == PathAnswerKind.NotFound) observation = "mta-sts.txt was not found (HTTP " + result.Status + ").";
        else observation = "mta-sts.txt answered HTTP " + result.Status + " but did not name STSv1, so it is not a valid policy.";
        return new Finding(
            "MTA-STS policy",
            ok ? FindingState.Present : FindingState.NotFound,
            observation,
            "Resolved mta-sts. plus the apex, then GET /.well-known/mta-sts.txt on that public hostname (RFC 8461), body capped, no redirect.",
            "MTA-STS is for inbound SMTP on the apex. It does not replace SPF, DKIM, or DMARC. The policy host is a subdomain of the attested apex, not a third-party name.");
    }

    internal static Finding ChangePasswordFinding(HttpResult result)
    {
        if (result.Status is null)
        {
            return new Finding("change-password", FindingState.Incomplete, result.Note,
                "GET /.well-known/change-password on the same public address.",
                "A timeout is not proof the well-known URL is missing.");
        }
        var kind = PathAnswer.Classify(result.Status);
        if (kind == PathAnswerKind.Unclear)
        {
            return UnclearFileFinding("change-password", "change-password", result.Status,
                "GET /.well-known/change-password on the same public address.");
        }
        var ok = kind == PathAnswerKind.Served;
        return new Finding(
            "change-password",
            ok ? FindingState.Present : FindingState.NotFound,
            ok
                ? "change-password answered HTTP " + result.Status + ". Browsers can send a person to this URL to update a saved password."
                : kind == PathAnswerKind.Refused
                    ? "change-password was refused or not found (HTTP " + result.Status + "). A browser cannot use it to send a person to the password page."
                    : "change-password was not found (HTTP " + result.Status + ").",
            "GET /.well-known/change-password on the same public address. Redirects are not followed; a 3xx still counts as a published pointer.",
            "This well-known URL is useful when the site has accounts. A marketing site without logins can omit it.");
    }

    private static Finding MtaStsDnsFinding(SpfResult rec)
    {
        if (rec.Failure is not null)
            return DnsLookupIncomplete("MTA-STS DNS", rec, "Requested TXT on _mta-sts. plus the apex. Only parsed names are queried.");
        if (rec.Record is null)
        {
            return new Finding(
                "MTA-STS DNS",
                FindingState.NotFound,
                "No MTA-STS TXT was found on " + string.Join(" or ", rec.Names) + ".",
                "Requested TXT on _mta-sts. plus the apex. Only parsed names are queried.",
                "MTA-STS needs both this TXT record and /.well-known/mta-sts.txt. Many small hosts omit both.");
        }
        return new Finding(
            "MTA-STS DNS",
            FindingState.Present,
            "MTA-STS TXT is published: " + rec.Record,
            "Requested TXT on _mta-sts. plus the apex.",
            "This program does not contact inbound MX over TLS to verify the policy.");
    }

    private static Finding BimiFinding(SpfResult rec)
    {
        if (rec.Failure is not null)
            return DnsLookupIncomplete("BIMI", rec, "Requested TXT on default._bimi. plus the apex. Only parsed names are queried.");
        if (rec.Record is null)
        {
            return new Finding(
                "BIMI",
                FindingState.NotFound,
                "No BIMI TXT was found on " + string.Join(" or ", rec.Names) + ".",
                "Requested TXT on default._bimi. plus the apex. Only parsed names are queried.",
                "BIMI is a brand-indicator for mailbox providers. It is optional. DMARC at quarantine or reject is usually required first.");
        }
        return new Finding(
            "BIMI",
            FindingState.Present,
            "BIMI TXT is published: " + rec.Record,
            "Requested TXT on default._bimi. plus the apex.",
            "This program does not fetch the SVG logo or validate a VMC certificate.");
    }

    private static Finding TlsRptFinding(SpfResult rec)
    {
        if (rec.Failure is not null)
            return DnsLookupIncomplete("TLS-RPT", rec, "Requested TXT on _smtp._tls. plus the apex. Only parsed names are queried.");
        if (rec.Record is null)
        {
            return new Finding(
                "TLS-RPT",
                FindingState.NotFound,
                "No SMTP TLS reporting TXT was found on " + string.Join(" or ", rec.Names) + ".",
                "Requested TXT on _smtp._tls. plus the apex. Only parsed names are queried.",
                "TLS-RPT is a mailbox for reports about failed SMTP TLS. It is optional and pairs with MTA-STS.");
        }
        return new Finding(
            "TLS-RPT",
            FindingState.Present,
            "TLS-RPT is published: " + rec.Record,
            "Requested TXT on _smtp._tls. plus the apex.",
            "This program does not send a test report to the rua mailbox.");
    }

    private static async Task<SpfResult> LookupMtaStsDnsAsync(string hostname, CancellationToken ct)
    {
        var name = "_mta-sts." + Hostname.Apex(hostname);
        var answer = await DnsTxt.AskTxtAsync(name, ct);
        var rec = answer.Records.FirstOrDefault(r => r.Contains("STSv1", StringComparison.OrdinalIgnoreCase));
        return new SpfResult(new[] { name }, rec is null ? null : rec.Length > 240 ? rec[..240] : rec,
            rec is null && answer.Failure is not null ? name + ": " + answer.Failure : null);
    }

    private static async Task<SpfResult> LookupBimiAsync(string hostname, CancellationToken ct)
    {
        var name = "default._bimi." + Hostname.Apex(hostname);
        var answer = await DnsTxt.AskTxtAsync(name, ct);
        var rec = answer.Records.FirstOrDefault(r => r.Contains("v=BIMI1", StringComparison.OrdinalIgnoreCase) || r.Contains("l=", StringComparison.OrdinalIgnoreCase));
        return new SpfResult(new[] { name }, rec is null ? null : rec.Length > 240 ? rec[..240] : rec,
            rec is null && answer.Failure is not null ? name + ": " + answer.Failure : null);
    }

    private static async Task<SpfResult> LookupTlsRptAsync(string hostname, CancellationToken ct)
    {
        var name = "_smtp._tls." + Hostname.Apex(hostname);
        var answer = await DnsTxt.AskTxtAsync(name, ct);
        var rec = answer.Records.FirstOrDefault(r => r.Contains("TLSRPT", StringComparison.OrdinalIgnoreCase));
        return new SpfResult(new[] { name }, rec is null ? null : rec.Length > 240 ? rec[..240] : rec,
            rec is null && answer.Failure is not null ? name + ": " + answer.Failure : null);
    }
}
