# What is checked, and how

Every observation in Rampart is paired with a method and a caveat. If a method cannot run, the state is **Could not complete**, not **Not found**. Next steps are generated only from findings that are not **Present**, with one exception: incomplete header reads (because HTTPS never finished) do not invent a list of header fixes on top of the HTTPS failure. Findings that need work include a **How to fix this** panel with full sentences and copyable lines for this hostname only.

## Addresses

The hostname is parsed to a DNS name of at most 253 characters and at most ten labels (the parts between dots), each label 1 to 63 letters, digits or hyphens, not starting or ending with a hyphen. IP literals, localhost, ports, and home-network suffixes are refused. International names are converted to ASCII (punycode). Userinfo in a pasted URL is discarded and never sent.

Windows then resolves A and AAAA records. Only public addresses are kept. For IPv4 that means dropping loopback, RFC 1918, link-local (including the cloud metadata address 169.254.169.254), CGNAT (100.64.0.0/10), the IETF protocol block 192.0.0.0/24, benchmarking, documentation prefixes, multicast, reserved space and broadcast. For IPv6 only global unicast (2000::/3) is kept, minus the special-purpose blocks inside it: 2001::/23 (including Teredo), documentation 2001:db8::/32 and 3fff::/20, and 6to4 2002::/16. Every IPv6 form that carries an IPv4 address inside it (mapped, compatible, translated, NAT64 and 6to4) is dropped whatever IPv4 address it carries, and so is any address with a zone id. These rules follow the IANA special-purpose address registries (checked December 14, 2026) and match the company website's own site check row for row. Remaining addresses are treated as public Internet addresses. IPv4 is tried before IPv6 for the TLS handshake. Up to three public addresses are tried if the first handshake does not complete.

The program never connects to an address that failed that filter. HTTP and TLS are pinned to the chosen address so a later DNS change cannot redirect the socket onto a private network.

## Public edge

Apex NS records and HTTPS headers classify the public edge:

- Cloudflare nameservers plus `cf-ray` or `cf-cache-status`: proxied (orange cloud).
- Cloudflare nameservers without those headers: DNS only (grey cloud).
- Vercel headers without Cloudflare: Vercel as the public edge.
- Other CDN headers (CloudFront, Fastly, Akamai, and similar): already behind that edge.
- None of the above: origin or host directly.

When Cloudflare is proxied, the homepage HTML is also searched for `email-decode.min.js`, Cloudflare Web Analytics, and Rocket Loader, and `cf-cache-status: HIT` on HTML is flagged. Rampart does not log in to Cloudflare. It cannot see WAF rule contents, Bot Fight Mode, or SSL mode from the dashboard. Those stay operator steps in the how-to when the public surface implies them.

## HTTPS and the homepage

A TLS connection is opened to the working public address on port 443, using the typed hostname as SNI. The client offers TLS 1.2 and TLS 1.3 only. The leaf certificate is read from that handshake. Trust is evaluated against the Windows certificate store; the connection still records the certificate if trust fails, and the report says so.

HTTP HEAD `/` is sent on that same address with no body and with redirects disabled. HTTP GET `/` is sent the same way. Compressed responses (gzip, deflate, Brotli) are decompressed before HTML is read, so fingerprints are taken from real markup. The body is truncated at 256 kilobytes.

The program then GETs a short **allowlist** of common public account, sign-in, and admin paths on that same address (`/account/sign-in`, `/account/sign-up`, `/account`, `/login`, `/signin`, `/sign-in`, `/signup`, `/register`, `/wp-login.php`, `/user/login`, `/auth/login`, `/wp-admin/`, `/admin`). Redirects are not followed. The body is capped at 64 kilobytes. Passwords are never sent. Those responses are checked for an `http://` form action, an `http://` Location, mixed `http://` resources, missing frame protection, weak Set-Cookie flags when a cookie was already set, and `Cache-Control: public` on login HTML. A custom login URL outside that list is not found. That is not proof the site has no accounts.

Port 80 receives a single HEAD `/` on the same public address, only to see whether HTTP redirects to HTTPS.

An **Authorized public-surface assessment** also requests `/.well-known/security.txt`, `/robots.txt`, and `/.well-known/change-password` on the typed hostname (capped, no redirect), plus `/.well-known/mta-sts.txt` on the RFC 8461 policy host `mta-sts.` plus the apex. It asks DNS for CAA on the hostname and apex, TXT on common DKIM selectors under `_domainkey`, DS and DNSKEY on the apex, MTA-STS (`_mta-sts.`), BIMI (`default._bimi.`), and SMTP TLS reporting (`_smtp._tls.`). Those names must still pass `IsSafeDnsName`. The `mta-sts` subdomain is resolved and contacted only if it has a public address.

## Mail records

TXT records are requested through the system DNS resolver (DnsClient) for the hostname and, when the name starts with `www`, for the parent. Only records that begin with `v=spf1` count as SPF. An SPF `all` mechanism of `+all`, `all`, or `?all` is **Needs attention**. DMARC is requested on `_dmarc.` plus the apex. Only `v=DMARC1` counts. Include chains are not evaluated. A DMARC record with `p=none` is reported as **Needs attention** (monitor-only), not as a finished policy.

MX and NS are requested on the apex. The mail server itself is not contacted. A null MX (preference 0 and a dot) is recorded as a published refusal to accept mail.

DNS names passed to the resolver are a parsed hostname, `_dmarc.` plus a parsed apex, `_mta-sts.` plus a parsed apex, `_smtp._tls.` plus a parsed apex, or a selector under `_domainkey` or `_bimi` plus a parsed apex. Arbitrary strings are not sent.

## TLS details

The handshake records the protocol, the negotiated cipher suite, ALPN, and the leaf public-key algorithm and size. TLS 1.0/1.1, CBC/RC4/3DES, RSA key-exchange without forward secrecy, and RSA keys shorter than 2048 bits are **Needs attention**. This is the suite used for this one connection, not a scan of every suite the server still offers.

## Headers and cookies

The program looks for Strict-Transport-Security, Content-Security-Policy, X-Content-Type-Options, X-Frame-Options (or CSP `frame-ancestors`), Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy, and Cross-Origin-Embedder-Policy. HSTS with `max-age` at or below zero, or shorter than 180 days, is **Needs attention**. Access-Control-Allow-Origin `*` on the homepage is **Needs attention**. A non-zero X-XSS-Protection value is **Needs attention**; omitting that header is correct.

Each `Set-Cookie` value is read as its own cookie. Expires dates contain commas, so cookies are never split on commas. HttpOnly and Secure are the required flags on this check. Cookies on other paths are not shown.

Homepage HTML is also searched for mixed `http://` resources, third-party scripts without integrity, `target=_blank` without `rel=noopener`, forms that post to `http://`, and an `http://` canonical URL.

## Fingerprints and CVEs

Product names and versions are taken only from:

- `Server` and `X-Powered-By`
- Vercel or Cloudflare headers if present
- HTML `meta name="generator"`
- jQuery version strings in homepage script URLs
- WordPress plugin directory names already present in homepage URLs

Plugin files and `readme.html` are not fetched. A GET of `/wp-admin/` is only a public-surface check for a login wall; plugin zip files are not downloaded. If `/wp-admin/` and `/admin` do not answer 2xx or 3xx, that finding is **Present**: those common dashboards are not published. An open dashboard HTML response is **Needs attention**.

**Private files.** GET `/.env`, `/.env.local`, `/.git/HEAD`, `/wp-config.php`, `/phpinfo.php`, `/server-status`, `/composer.json`, and `/package.json`. A 200 with a **non-HTML** body is **Needs attention**. HTML, including an HTML 404 page that still returns 200, is treated as not leaked.

**OpenID Provider.** GET `/.well-known/openid-configuration` and `/.well-known/oauth-authorization-server`. A card appears **only** when the body is JSON with an `issuer`. An `http://` issuer needs attention. No token is requested. Brochure 404s stay silent.

**WWW and apex.** One extra HEAD `/` on the sibling www or apex name when that name has a public address. An `http://` Location is **Needs attention**. A 404 on the sibling means that name is not published and is **Present**.

**HSTS includeSubDomains.** When Strict-Transport-Security is present without `includeSubDomains`, the observation records that child names will not inherit the policy. That alone is not **Needs attention**.

**Certificate key size.** An RSA leaf shorter than 2048 bits is **Needs attention**.

**Oracle PeopleSoft.** GET `/psp/`, `/psc/`, `/ps/`, `/PSIGW/`, `/PSEMHUB/`. `PSJSESSIONID` is also read. The card is **Needs attention** only when those responses look like a PeopleSoft portal or that cookie is present. A page that merely writes the word PeopleSoft stays **Present**. CVE-2026-35273 is named as a patch prompt. Rampart does not send exploit traffic.

**Internet-facing enterprise portals.** The same GET batch also asks a short allowlist of distinctive public paths for on-premises products that CISA currently lists as known exploited when they are left on the internet: Microsoft SharePoint (`/_layouts/15/start.aspx`, never ToolPane), Citrix NetScaler Gateway, FortiGate SSL-VPN (`/remote/login` only), F5 BIG-IP TMUI/APM, Ivanti Connect Secure (`/dana-na/`), Palo Alto GlobalProtect, Confluence `/login.action`, Jira `/secure/Dashboard.jspa`, Microsoft Exchange `/owa/` and `/ecp/`, Jenkins (`X-Jenkins`), WSO2 Carbon, phpMyAdmin, Grafana, MOVEit Transfer, ScreenConnect SetupWizard, JFrog Artifactory, GitLab `/users/sign_in`, Adobe Commerce (homepage `X-Magento-Vary` / mage cookies), Oracle WebLogic `/console/` (never `/wls-wsat/`), Oracle E-Business Suite `OA_HTML`, SAP NetWeaver Web GUI, SonicWall SMA, VMware vSphere Client, and Zimbra. A card appears **only when that product was advertised**. Spring Boot `/actuator/env` and `/actuator/configprops` are treated as private files when they return non-HTML 200. A Next.js brochure that 404s those paths stays quiet. Each Attention card names the CISA KEV CVE as a **patch prompt**. It is not proof of RCE. A WAF rule is not the patch.

CVE matching uses the embedded file `data/advisories.json` (Retire.js JavaScript ranges, GitHub Advisory ranges for Next.js, React, Vue, Nuxt, jQuery, Bootstrap, and WordPress core when a version is advertised, and PHP end of life). See `docs/cve-catalogue.md`. Homepage script URLs are compared with Retire.js extractors. Plugin files are not downloaded. NVD is not queried live. A library with no advertised version is not matched.

A match is a prompt to upgrade. It is not proof of exploitability. Absence of a match is not clearance.

## Next steps

`Advice.Build` emits a step only when the related finding is not **Present**, or when certificate days are under 45, or when HTTP on port 80 does not redirect to HTTPS, or when the catalogue matched, or when DMARC is monitor-only. WordPress and Next.js wording is chosen only if that stack was advertised on this run. Incomplete header findings do not generate header fixes; they wait until HTTPS works.
