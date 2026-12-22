# Rampart code map

Read this first if you did not write this code. Every first-party source file starts with a `CODEMAP FILE:` header: **Role**, **Called by**, **Calls**, **Invariants**, and how this repo sits next to Bastion and the practice site.

Generated JSON (`data/advisories.json`) and `bin/`/`obj/`/`dist/` are not commented. Rebuild the catalogue; do not hand-edit it.

## What the program is

Rampart is a **read-only** public-surface checker. After two permission boxes, it talks to **one public hostname** on DNS, TCP 443, and one HEAD on port 80. It never POSTs, never follows redirects, never contacts private addresses, never sends exploit traffic.

**Bastion** hardens the PC you administer. **Rampart** inspects a hostname you operate. The practice site (`bastion-web`) is the public storefront that links both downloads. Kits (`oli-web-kits`) are client brochures that should already pass Rampart's origin probes (`blocked-paths.ts` 404s `/.env`, `/.git/HEAD`, `/admin`, and friends).

Public version pin: **1.9.6**. User-Agent: `operation-locked-in-rampart/1.9.6`. A catalogue rebuild, a signed build or any other change to the shipped files is a new numbered release. Never replace a file on a published release; fix forward with a new version.

GitHub repository: **https://github.com/jjames06/Rampart** (renamed from `oli-site-check`; old URLs redirect). Handbook on GitHub Pages: **https://jjames06.github.io/Rampart/**. CI: `.github/workflows/ci.yml` builds `SiteCheck.sln` (Core, the WPF app, Desktop and Tests) and runs `dotnet test` on Windows, and runs `dotnet test` and a Release build of `SiteCheck.Desktop` on Linux. `.github/workflows/ui-tests.yml` runs the real-app UI tests (`tests/SiteCheck.UiTests`) against a published `Rampart.exe` on pull requests. `.github/workflows/nvda.yml` runs the NVDA screen-reader tests (`tests/nvda`) nightly and on ready pull requests that change the window code. `.github/workflows/codeql.yml` runs CodeQL (security-extended) on C# and the workflows. Storefront IA: `/rampart` overview, `/rampart/get` download landing, `/rampart/checks` catalogue, `/rampart/lawful` permission text, `/rampart/download` EXE 302.

## Solution layout

```
SiteCheck.Core     shared checker (this is the product)
SiteCheck.App      Windows WPF  → Rampart.exe          (recommended download)
SiteCheck.Desktop  Avalonia     → Linux/macOS testing zips
SiteCheck.Maui     MAUI         → iPhone/Android (ready to submit, not in stores yet)
```

All three shells call `Checker.RunAsync` then `FindingGuide` so a card cannot exist on Windows only. Desktop licence is GNU GPLv3. Store binaries add Apache-2.0 (`LICENSE.MOBILE`).

## Run graph (one check)

1. UI (`MainWindow` / `MainPage`) requires both consent checkboxes (strings from `LawfulUse`).
2. `Hostname.Parse` rejects IPs, localhost, home suffixes, control characters.
3. `PrivateIp` filters resolved A/AAAA. `Checker` pins sockets to a remaining public address.
4. TLS handshake (`ReadCertificateAsync`) records the leaf even if Windows does not fully trust it.
5. Parallel: HTTPS HEAD/GET `/`, homepage body (256 KB cap), SPF/DMARC/MX/NS/CAA, port 80 HEAD.
6. `Fingerprint` + `AdvisoryDb` (embedded `data/advisories.json`, built by `tools/build-advisories.mjs`).
7. Allowlisted GETs: sign-in, admin, private files, PeopleSoft portal paths, other CISA-KEV enterprise portal paths (SharePoint, NetScaler, FortiGate, and peers), www/apex HEAD.
8. Authorized scope adds RFC files and extra DNS.
9. `Advice.Build` + `FixGuides.Ensure` attach how-to **only** for work that applies to this stack.
10. UI groups by `FindingState`. Save may DPAPI-protect on Windows (`ReportProtect`).

`FindingState.Present` includes "correctly absent" (no `/admin` on a brochure). `Incomplete` is neither all-clear nor a confirmed gap. PeopleSoft names CVE-2026-35273 as a **patch prompt**, not RCE proof.

## How to read a file

Open any `.cs` / `.xaml` / tool. The top of the file answers: what is this, who calls it, what it may call, what you must not break. Type-level `/// <summary>` comments (where they exist) go deeper. Tests name the invariant they lock.

## File index

| File | Role |
|------|------|
| `src/SiteCheck.App/App.xaml` | WPF Application resources: Operation Locked In navy/teal/amber palette. StartupUri MainWindow.xaml. The one keyboard focus ring (`KeyboardFocusRing`, `...Pill`, `...Field`, `...Inset`: 2 px #F8FAFC, 2 px outside the control) used as FocusVisualStyle by every focusable style, and an Expander template whose header uses it. Every colour and glow is a keyed brush or effect read with DynamicResource, so `ContrastTheme.cs` can swap them live. |
| `src/SiteCheck.App/App.xaml.cs` | WPF Application subclass. DispatcherUnhandledException so a failed check does not vanish the window. Applies `ContrastTheme` at startup and again when `SystemParameters.HighContrast` or the system colours change. |
| `src/SiteCheck.App/ContrastTheme.cs` | Windows contrast themes: maps every App.xaml brush key to a system colour role (Window, WindowText, ButtonFace, ButtonText, Highlight, HighlightText, GrayText, HotTrack) and removes glows while a contrast theme is on; puts the exact App.xaml values back when it is off. |
| `src/SiteCheck.Desktop/ContrastPalette.cs` | High contrast for the Avalonia copy: when `PlatformColorValues.ContrastPreference` is High, swaps every App.axaml brush and the Fluent hover, tick box, scope choice, Details header and text box keys for system colour roles (read with GetSysColor on Windows; a fixed black, white, yellow and cyan palette elsewhere, because Avalonia exposes no system colours). |
| `src/SiteCheck.App/AssemblyInfo.cs` | WPF ThemeInfo: generic dictionary in this assembly, no theme-specific dictionaries. |
| `src/SiteCheck.App/MainWindow.xaml` | Windows desktop layout: consent boxes, hostname, scope, findings grouped by FindingState, How to fix this expander, save/copy. |
| `src/SiteCheck.App/MainWindow.xaml.cs` | Windows WPF shell for Rampart.exe. Consent → Checker.RunAsync → FindingGuide → ReportProtect on save. |
| `src/SiteCheck.App/DarkTitleBar.cs` | Asks Windows for a dark title bar (and the navy caption colour on Windows 11) so the frame matches the dark app. Cosmetic, best effort. In a Windows contrast theme it hands the title bar back to Windows. |
| `src/SiteCheck.App/ResponsiveCardPanel.cs` | Wrap panel for finding cards so the window reflows instead of a single tall stack. |
| `src/SiteCheck.App/ScrollBarNames.cs` | Names the arrow and page buttons in every WPF scroll bar ("Line up", "Page down", "Column left" and so on, as Windows names its own), so a screen reader does not meet them as just "button, unavailable". A class handler names each button as it loads, and each window is walked again once drawn. Names only. |
| `src/SiteCheck.App/SiteCheck.App.csproj` | WinExe net10.0-windows WPF. Version properties pinned 1.9.6. Embeds LICENSE and lawful-use.md. ApplicationManifest + icon. |
| `src/SiteCheck.App/app.manifest` | Win32 application manifest (dpiAwareness, requestedExecutionLevel asinvoker). Rampart does not require admin. |
| `src/SiteCheck.Core/Advice.cs` | Decide which findings get a NextStep. Incomplete HTTPS does not invent header chores. Wording follows advertised stack (Next.js, WordPress, Vercel, Cloudflare). |
| `src/SiteCheck.Core/AdvisoryDb.cs` | Load embedded data/advisories.json and match advertised product versions against ranges. |
| `src/SiteCheck.Core/Checker.cs` | Orchestrator for one permissioned run. Parse host, resolve public A/AAAA (LookupOutcome says offline, no record, lookup failed or only private), pin sockets with no proxy (UseProxy false; the proxy setting is read on a thread-pool thread while TLS opens, so WPAD or PAC waits never hold the UI and Stop still cancels; with a proxy set, the check stops with one plain message only when neither 443 nor 80 answers directly, and otherwise the report carries a proxy note), TLS leaf, parallel HEAD/GET and DNS, fingerprint, catalogue match, allowlisted extra GETs, then Advice + FixGuides. |
| `src/SiteCheck.Core/CveCatalog.cs` | Thin facade over AdvisoryDb so call sites read as 'catalogue' not 'json file'. |
| `src/SiteCheck.Core/DnsTxt.cs` | SPF, DMARC, MX, NS, CAA, DNSSEC DS/DNSKEY via DnsClient (UDP/TCP 53 to public resolvers). Every query goes through `Lookup` (the real client, or a test fake) after `IsSafeDnsName`. Each `Ask...Async` returns a `DnsAnswer`: the records, or why the lookup did not complete (no answer in time, SERVFAIL, REFUSED), so Checker reports Incomplete, never "not found", for a lookup that failed. NXDOMAIN and an empty answer are completed lookups. |
| `src/SiteCheck.Core/TestNetwork.cs` | Test seam only (since 1.9.5): an `AsyncLocal` set of fakes (HTTP handler per pinned address, address lookup, DNS client, proxy answer) that `Checker.Handler`, `Checker.ResolveAsync`, `Checker.ProxySetForAsync` and `DnsTxt` use when a test sets it. The shipped app never sets it; a part without a fake refuses instead of reaching the network. |
| `src/SiteCheck.Core/EdgeSurface.cs` | Classify Cloudflare (NS vs proxied/CF-Ray) vs Vercel vs origin vs other CDN. FixGuides uses this so how-to names the right dashboard. |
| `src/SiteCheck.Core/ExposedSurface.cs` | Allowlisted GET of paths that should 404: /.env, /.git/HEAD, phpinfo, wp-config, server-status, etc. A non-HTML 200 body, or HTML with the fixed markers of real phpinfo() or Apache mod_status output, is Needs attention; other HTML (soft 404s) is not. Kits bake these 404s in @oli/site-kit blocked-paths. |
| `src/SiteCheck.Core/FindingGuide.cs` | Single place for 'does this card show How to fix this', and for the accessible name and help text of each fix-line Copy button (CopyName, CopyHelp). All shells must call this so a copy change cannot land on Windows only. |
| `src/SiteCheck.Core/Fingerprint.cs` | Product/version from Server/X-Powered-By/generator meta/script comments. Feeds AdvisoryDb. Plugin slugs are not versions. |
| `src/SiteCheck.Core/FixGuides.cs` | Copyable how-to lines and when-to/when-not notes. Ensure() attaches a panel to every non-Present finding so Admin Not-found still explains itself. |
| `src/SiteCheck.Core/HeaderFacts.cs` | Parse HSTS, CSP, cookies, CORS, X-Frame-Options and friends from response headers into Findings. |
| `src/SiteCheck.Core/HostPair.cs` | HEAD www vs apex so a split (one live, one parking, mismatched cert) is visible. |
| `src/SiteCheck.Core/ConsentFlow.cs` | Per-check confirmation rule and its plain messages for every shell: a check runs only with both boxes ticked, the boxes clear after every check that started, a press with a box unticked names it and moves focus to it. EnterStartsCheck: Enter runs a check only from the hostname or permission boxes. FocusWhenCheckStarts and FocusAfterCheck: focus moves to Stop this check when a check starts and to the first box (or the hostname box after a refused hostname) when it ends. |
| `src/SiteCheck.Core/Hostname.cs` | Parse operator input into a DNS hostname. Strips scheme/path, lowercases, rejects IPs (any spelling, including names that end in a number such as 127.1 or 0x7f.1), localhost, home suffixes, ports, control characters. |
| `src/SiteCheck.Core/HtmlSurface.cs` | Homepage HTML (capped) for mixed content, missing SRI on third-party scripts, target=_blank without rel, form action, canonical host. |
| `src/SiteCheck.Core/LawfulUse.cs` | Consent checkbox strings and CheckScope names shown in every shell. Criminal Code s. 342.1 / 342.2 framing lives in docs/lawful-use.md; this file is UI copy only. |
| `src/SiteCheck.Core/AboutInfo.cs` | Text for the About Rampart window: version (from the shell assembly), publisher, licence, website, and how to check the download. |
| `src/SiteCheck.Core/LoginSurface.cs` | Allowlisted GET of common public sign-in and admin paths. Brochure sites whose admin paths answer 404 or 410 (or 401/403, "refused or not found") are Present, not Attention. No answer, 429 or 5xx is Incomplete via PathAnswer, never "not published". |
| `src/SiteCheck.Core/Models.cs` | Shared types for one run: FindingState, Finding, FixLine, NextStep, EdgeProfile, StackHint, CheckReport, authorization record. |
| `src/SiteCheck.Core/AdvertisedMatch.cs` | False-positive guards: 2xx/3xx is not enough; Next.js brochure shells and trailing-slash redirects are not portals. Marketing copy that names PeopleSoft is ignored. |
| `src/SiteCheck.Core/PeopleSoftSurface.cs` | GET-only detection of public PeopleSoft portal paths (/psp/, /psc/, /ps/, /PSIGW/, /PSEMHUB/) plus PSJSESSIONID. Attention only with portal chrome or that cookie, not the word PeopleSoft on a brochure. Names CVE-2026-35273 as a patch prompt, not RCE proof. |
| `src/SiteCheck.Core/PathAnswer.cs` | One rule for what an HTTP status on an allowlisted path proves: 404/410 not found, 401/403 refused, no answer/429/5xx/other could not confirm. Shared wording (status per path, try again later) for LoginSurface, ExposedSurface, PeopleSoftSurface and the public-file findings in Checker. |
| `src/SiteCheck.Core/EnterpriseSurface.cs` | Table of other internet-facing enterprise portals. Attention cards only when advertised (runtime chrome, cookies, headers). CISA KEV CVE as patch prompt. |
| `src/SiteCheck.Core/WellKnownIdpSurface.cs` | GET-only OpenID/OAuth metadata. Attention only when JSON issuer is advertised. |
| `src/SiteCheck.Core/PrivateIp.cs` | Decide which resolved addresses may be contacted: public IPv4, and IPv6 global unicast 2000::/3 minus the IANA special-purpose blocks inside it. Every IPv4-embedding IPv6 form and any zone id is blocked; unparseable text is blocked. `EnsureAllowed` re-checks just before each socket opens. |
| `src/SiteCheck.Core/ReportJson.cs` | Machine-readable sibling of ReportText for operators who archive JSON. |
| `src/SiteCheck.Core/ReportProtect.cs` | Optional Windows DPAPI wrap of a saved report (CurrentUser). No-op on Linux/macOS/mobile. |
| `src/SiteCheck.Core/ReportText.cs` | UTF-8 plaintext report for clipboard and Save. Includes findings, next steps, limits, authorization. |
| `src/SiteCheck.Core/SiteCheck.Core.csproj` | Shared class library. net10.0, DnsClient, ProtectedData, embedded advisories.json. |
| `src/SiteCheck.Core/TlsFacts.cs` | Human labels for SslProtocols and leaf-certificate observations (expiry window, SAN vs hostname). |
| `src/SiteCheck.Core/VersionCmp.cs` | Dotted version compare for advisory ranges (including x wildcards from Retire.js). |
| `src/SiteCheck.Desktop/App.axaml` | Avalonia application XAML. Linux/macOS testing zips. Same palette intent as WPF App.xaml. Sets the same focus ring app-wide as the FocusAdorner. |
| `src/SiteCheck.Desktop/App.axaml.cs` | Avalonia application host. Creates MainWindow. Applies `ContrastPalette` at startup and on `ColorValuesChanged`. |
| `src/SiteCheck.Desktop/MainWindow.axaml` | Avalonia layout mirroring WPF: consent, findings, how-to, save. |
| `src/SiteCheck.Desktop/MainWindow.axaml.cs` | Avalonia code-behind. Same Core call graph as WPF. |
| `src/SiteCheck.Desktop/Program.cs` | Avalonia process entry. [STAThread] required on Windows if this project is ever run there. |
| `src/SiteCheck.Desktop/ResponsiveCardPanel.cs` | Avalonia wrap panel sibling of the WPF ResponsiveCardPanel. |
| `src/SiteCheck.Desktop/SiteCheck.Desktop.csproj` | Avalonia desktop csproj. Publishes linux-x64, osx-x64, osx-arm64 zips via tools/publish.ps1. |
| `src/SiteCheck.Desktop/app.manifest` | Win32 application manifest (dpiAwareness, requestedExecutionLevel asinvoker). Rampart does not require admin. |
| `src/SiteCheck.Maui/App.xaml` | MAUI Application XAML. Navigation chrome only. |
| `src/SiteCheck.Maui/App.xaml.cs` | MAUI Application. Sets MainPage. |
| `src/SiteCheck.Maui/MainPage.xaml` | Phone layout: consent, hostname, findings, how-to, share. |
| `src/SiteCheck.Maui/MainPage.xaml.cs` | MAUI shell. Same Core as WPF. Share sheet instead of Win32 SaveFileDialog. |
| `src/SiteCheck.Maui/MauiProgram.cs` | MAUI host builder. Fonts and the single MainPage. |
| `src/SiteCheck.Maui/Platforms/Android/MainActivity.cs` | Android launcher activity. Required MAUI host; no extra logic. |
| `src/SiteCheck.Maui/Platforms/Android/MainApplication.cs` | Android Application subclass. Boots MauiProgram. |
| `src/SiteCheck.Maui/Platforms/iOS/AppDelegate.cs` | iOS app delegate. Boots MauiProgram. Store licence is LICENSE.MOBILE. |
| `src/SiteCheck.Maui/Platforms/iOS/Program.cs` | iOS process entry (UIApplication.Main). |
| `src/SiteCheck.Maui/SiteCheck.Maui.csproj` | MAUI csproj for iOS/Android. Additional Apache-2.0 for store distribution. |
| `tests/SiteCheck.Tests/AdviceTests.cs` | Locks Advice: no header chores on Incomplete HTTPS; stack-specific next steps; Present admin is not a chore. |
| `tests/SiteCheck.Tests/AboutInfoTests.cs` | Locks the About text: clean version, publisher, licence, website, no em dashes. |
| `tests/SiteCheck.Tests/AdvisoryTests.cs` | Locks catalogue matching: version in range hits, unknown product misses, plugin slug is not a version. |
| `tests/SiteCheck.Tests/AdvisoryOrderTests.cs` | Locks the fix for the advisory order dependency (1.9.5): every version pattern has a 2 s budget, a pattern that runs out of time is reported instead of dropped, every catalogue pattern compiles, the catalogue loads and the product list builds with their counts whatever ran before, matching stops at exactly the hit limit, a constraint-only range gives its match, every version pattern runs without backtracking, detection stops between products when cancelled, and products not read within the 10 second total are named. |
| `tests/SiteCheck.Tests/NetworkSafetyTests.cs` | Runs `Checker.RunAsync` against a fake site and fake DNS (TestNetwork): the 8 s client limit, the exact User-Agent, GET and HEAD only, each body read only up to its cap (counted bytes), the direct-connection handler settings, one place that makes HTTP clients, the DNS client settings, no DNS query for a name `IsSafeDnsName` refuses, how DNS answers are read, a DNS refusal seen through `DnsErrorSeen`, and a version pattern that runs out of time (`AdvisoryDb.TestPatterns`) giving an Incomplete "Advertised stack" that names the product while the rest of the stack stays. Also: a DNS timeout, SERVFAIL or REFUSED gives Incomplete SPF, DMARC, MX, Nameservers, CAA, DNSSEC, DKIM, MTA-STS DNS, BIMI and TLS-RPT results that say so and no step to publish a record, while an empty answer or NXDOMAIN stays Not found; the direct connection keeps automatic decompression and its certificate callback, and checks the pinned address before any socket opens. |
| `tests/SiteCheck.Tests/EdgeSurfaceTests.cs` | Locks Cloudflare NS vs CF-Ray vs Vercel vs origin classification. |
| `tests/SiteCheck.Tests/ExposedSurfaceTests.cs` | Locks private-file path allowlist and 200-vs-404 interpretation. |
| `tests/SiteCheck.Tests/HeaderFactsTests.cs` | Locks HSTS/CSP/cookie parsers including includeSubDomains observation. |
| `tests/SiteCheck.Tests/HostnameTests.cs` | Locks accept/reject table: public DNS names in, IPs/number-only names/localhost/home suffixes/ports out. |
| `tests/SiteCheck.Tests/HtmlSurfaceTests.cs` | Locks mixed-content / SRI / tabnabbing / form-action observations on capped HTML. |
| `tests/SiteCheck.Tests/LoginSurfaceTests.cs` | Locks sign-in/admin allowlist and Present-when-absent for brochure sites. |
| `tests/SiteCheck.Tests/PeopleSoftSurfaceTests.cs` | Locks PeopleSoft path list, brochure/Next-shell silence, and CVE-2026-35273 prompt-only wording (not RCE proof). |
| `tests/SiteCheck.Tests/EnterpriseSurfaceTests.cs` | Locks brochure silence, SharePoint/NetScaler/Magento prompts, and omitted exploit paths. |
| `tests/SiteCheck.Tests/PrivateIpTests.cs` | Locks RFC1918/CGNAT/ULA/etc. classification, the IPv6 ranges closed in 1.9.4, zone ids, fail-closed text, and agreement between the text and byte paths on 20,000 addresses. |
| `tests/SiteCheck.Tests/MutationGuardTests.cs` | Tests added from the mutation testing run. Each kills a planted bug that no other test caught: hostname length (253) and label rules, ten labels at most, control characters at either end, the DNS name guard (empty, over 253, bad BIMI selector), Apex and SPF names for www only, certificate name matching, all of 100.64.0.0/10 blocked, public near misses next to blocked IPv4 ranges allowed, IPv6 literals with a dotted tail, redirects off, the refused-connection note, the 256 KiB body cap (by reflection on the private reader) and the path allowlist. No network. |
| `tests/SiteCheck.Tests/stryker-config.json` | Stryker.NET settings: mutate `SiteCheck.Core`, run these unit tests without the slow Avalonia drawn tests, Standard mutation level, per-test coverage, HTML, JSON and Markdown reports, and the score floor (`thresholds.break`). Run `dotnet tool restore`, then `dotnet tool run dotnet-stryker` from this folder. |
| `tests/SiteCheck.Tests/PrivateIpParityTests.cs` | Runs the shared address parity table `tests/SiteCheck.Tests/data/address-parity.tsv`. The company website (bastion-web) tests the same rows against its `private-ip.ts`. |
| `tests/SiteCheck.Tests/ConsentFlowTests.cs` | Locks the per-check confirmation rule, its messages, the unchanged attestation wording, live-region markup, a Check button that is never disabled in markup, Enter only from the hostname or permission boxes, and inputs locked while a check runs in all three shells. |
| `tests/SiteCheck.Tests/ConsentWordingLockTests.cs` | Locks the permission box text in the WPF and Avalonia layout files to the exact 1.9.3 wording. |
| `tests/SiteCheck.Tests/ProxyTests.cs` | Locks direct connections: pinned handlers never use a proxy, proxy detection, the stop only when neither 443 nor 80 answers, the proxy note in the report, and the proxy lookup off the calling thread with cancel (checked by whether it ran inside the call, not by thread id, which the pool can reuse). With a proxy set, a 407 or Proxy-Authenticate answer on port 80 counts as no answer from the site; with no proxy set it is the site's own answer; the port 80 step (`Checker.Port80StepAsync`) asks port 80 once and stops or goes on to the report; a later HTTPS answer gives the proxy-ignored note. |
| `tests/SiteCheck.Tests/FocusAndDialogTests.cs` | Locks keyboard focus around a check in all three shells, the missing-box message shown and announced once, and text windows that close on Escape and return focus to their button. Announcement order after a check (WPF polite note after the focus move, Avalonia result written after it), the MAUI focus retry, and the note after a refused hostname. |
| `tests/SiteCheck.Tests/FocusRingTests.cs` | Locks the one keyboard focus ring (WCAG 2.2 SC 2.4.7, 1.4.11, 2.4.13) in the WPF styles, the text windows and the Avalonia app, and its contrast on every background. |
| `tests/SiteCheck.Tests/AccessibleNameTests.cs` | Locks an accessible name (WCAG 2.2 SC 4.1.2) on every input and button in the WPF and Avalonia window layouts, the "Hostname" name on both hostname boxes, and the named text box in the code-built Lawful use and Licence windows. |
| `tests/SiteCheck.App.Tests/ContrastThemeTests.cs` | Windows only. Loads the real App.xaml and MainWindow on an STA thread, simulates a contrast theme with `ContrastTheme.Apply` (the PC theme is never changed) and checks every brush on screen is a system colour, the focus ring and states use Microsoft's pairs, normal mode keeps the exact App.xaml colours, and the switch reaches elements already built. It also opens every Details, When to do this and How to fix this section and checks each text in it is WindowText on Window. |
| `tests/SiteCheck.App.Tests/DrawnButtonTextTests.cs` | Windows only. Checks what is drawn, not only the resource brushes: the effective colour of the TextBlock inside every button after layout (normal, pressed, disabled, and whatever a hover trigger sets), rendered button pixels at 4.5:1 or more, the ButtonText border of Check this hostname in a contrast theme, and the progress bar (Highlight on a Window track with a WindowText edge). |
| `tests/SiteCheck.App.Tests/CopyButtonNameTests.cs` | Windows only. Lays out the real MainWindow with two fix panels and reads each fix-line Copy button through its UI Automation peer: every name is unique and says which line it copies (FindingGuide.CopyName), help text gives the clipboard text, the visible label stays Copy. |
| `tests/SiteCheck.App.Tests/AccessibleStructureTests.cs` | Windows only. Lays out the real MainWindow and shows a fake report (`ShowReport`): the findings list is collapsed until a report arrives, then a List named Findings; the window, section and card titles are headings (levels 1, 2 and 3); every card expander and its header toggle are named after the card ("Details for HTTPS", ", card 2" when titles repeat); the scope choices are one Group named Scope with short names, the paragraph as help text, and one Tab stop. Also: entering the scope group from the keyboard goes to the chosen choice (a click is left alone), and every scroll bar arrow and page button has a name. |
| `tests/SiteCheck.Tests/AvaloniaContrastTests.cs` | Loads the compiled Avalonia App resources, simulates high contrast with `ContrastPalette.Apply`, checks every brush takes its role and normal mode keeps the exact App.axaml colours; no colour written into the Avalonia layouts; the fallback palette meets 7:1. Also: every template part App.axaml styles exists in the Fluent theme, the example text opacity resource is full strength only in high contrast, the progress bar uses Highlight on a Window track with a WindowText edge, Check this hostname gets a ButtonText border, the scope choices wrap, and the footer starts with About Rampart. |
| `tests/SiteCheck.Tests/AvaloniaDrawnTests.cs` | Runs the real Avalonia App on the headless platform (`Avalonia.Headless`, no window) and reads what controls end up with after their templates apply: the hostname box example text is drawn at the theme's 0.5 opacity in normal mode and at 1 in high contrast, live. Moves the headless pointer over Check this hostname and an outlined button and presses them: the fill and label are the Windows app's colours in normal mode (at least 4.5:1) and HighlightText on Highlight in high contrast. Owns the shared headless session (`AvaloniaHeadless.Run`, drawn with `Avalonia.Skia` and the Inter font) that `AvaloniaContrastTests` and `AvaloniaPixelContrastTests` also use. |
| `tests/SiteCheck.Tests/AvaloniaPixelContrastTests.cs` | The drawn-contrast gate (WCAG 2.2 AA, SC 1.4.3 and 1.4.11). Renders the real main window (first open, a check running, results with every panel open) and the About Rampart, Lawful use and Licence and warranty windows with Skia in the shipped dark look, the Fluent light variant (reported only while App.axaml pins Dark), the Aquatic, Desert, Dusk and Night sky contrast themes and the off-Windows palette. Text: resolved brush against the drawn background, 4.5:1 or 3:1 for large text. Pixels at 3:1: the focus ring on every focusable control, the progress bar fill against its track and the card, the hostname box border, tick box and scope choice outlines and marks. Failures name the control and both colours. Known failures are listed in the file with a reason and the number of parts they cover until a product release fixes them; a different number fails the test. `RAMPART_CONTRAST_FRAMES` saves each view as a PNG. |
| `tests/SiteCheck.Tests/RandomTestOrder.cs` | Random test order on every run for both test projects: the collections are shuffled, and the tests within each class are shuffled (classes that share a collection, such as the four in "avalonia", keep their fixed order). The seed is printed; `RAMPART_TEST_SEED` repeats an order. |
| `tests/SiteCheck.Tests/AvaloniaCopyNameTests.cs` | Builds the real Avalonia MainWindow headless and reads each fix-line Copy button through its automation peer: unique names that say which line it copies, help text with the clipboard text, visible label Copy. |
| `tests/SiteCheck.Tests/ProbeHonestyRound8Tests.cs` | Round 8 honesty: change-password and MTA-STS say refused or not found for 401 or 403; a redirected security.txt or robots.txt is Could not complete with its Location and the RFC 9116 or RFC 9309 rule; a refused one is Needs attention with its own how-to; a redirected MTA-STS policy is Not found citing RFC 8461; live sign-in and admin cards list every path; phpinfo and Apache or nginx status pages are caught and soft 404s are not; Copy names stay unique for repeated titles; the 1.9.5 changelog makes no unheard screen reader claim. |
| `tests/SiteCheck.App.Tests/NoHostWindowTests.cs` | Windows only. Builds and lays out the real MainWindow on the shared WPF test thread, then checks, read-only through user32, that no window of the test process is visible, so the tests never show a window on the PC that runs them. |
| `tests/SiteCheck.UiTests/` | Windows only, run by `.github/workflows/ui-tests.yml` on every pull request. Starts the published single-file `Rampart.exe` (set `RAMPART_EXE`) and drives it like a customer through UI Automation (FlaUI UIA3) with real key presses: window name, Tab and Shift+Tab order, a drawn focus ring on every stop, Enter and Space, the two permission boxes and the per-check clear, Enter in the hostname box, live-region names and LiveRegionChanged events, drawn contrast of every control in the normal theme and a Windows contrast theme, and an Axe.Windows scan in both themes against the exact list in `axe-known-problems.txt` (new or fixed problems both fail). No test reaches the Internet: offline tests type only names `Hostname.Parse` refuses, and the one test that lets a check start uses a name the CI hosts file maps to private addresses only. Hosts-file and theme changes happen only on the CI runner or a test VM. |
| `tests/nvda/` | Windows only, run by `.github/workflows/nvda.yml` nightly, by hand and on ready pull requests that change `src/SiteCheck.App`, `src/SiteCheck.Core`, `global.json`, `tools/publish.ps1` or these tests. Node 24 and Guidepup (`@guidepup/guidepup` 0.41.0, `@guidepup/setup` 0.30.0, NVDA 2026.3.2), pinned with a lockfile. Starts the real NVDA and the published `Rampart.exe`, presses keys through NVDA and checks the key words NVDA says: the two permission boxes (name, check box, not checked, then checked), Check this hostname (name, button), the results list (name, list), the permission note (assertive, read through UI Automation), the status line after a private-name check that the private-address rule stops (polite, one LiveRegionChanged counted through UI Automation, spoken once, no LiveRegionChanged from any other control, then the permission note assertive after a second press), and the Tab order. `lib/speech.js` hears NVDA through a second controller connection that sends no keys, and its waits fail with what NVDA said; `uia-reader` (a small FlaUI console tool built by the workflow, never shipped) reads focus, live settings and the results list, and counts LiveRegionChanged events, all read only, so Space is pressed only on the named control. `known-problems.txt` is exact both ways. `scripts/verify-nvda-bundle.ps1` stops the job unless the NVDA bundle holds exactly the expected programs and version, each validly signed by NV Access Limited. CI only, never on a person's PC. |
| `tests/SiteCheck.Tests/ProbeHonestyRound9Tests.cs` | Round 9: phpinfo caught from the first 2 KB markers (title, robots meta, .e style) for the April 1 page; lookalikes and a custom status page not flagged; robots.txt 4xx (not 429) and security.txt 401 or 403 are Not found with honest wording; the RFC 9309 redirect rule is quoted exactly; a 304 is not a redirect; an HTML or Contact-less security.txt is not valid; the Private files wording; no "always carry" changelog claim. |
| `tests/SiteCheck.Tests/Samples/path-bodies/` | Reviewer samples: real phpinfo() output (PHP 5.4 to 8.5 and the 8.3 April 1 page), Apache 2.2 and 2.4 mod_status, a custom status page, and four article or soft 404 lookalikes. Read by ProbeHonestyRound9Tests, cut to the 8 KB probe cap. |
| `tests/SiteCheck.Tests/BodyDecodeTests.cs` | Checker.DecodeBody drops one leading UTF-8 byte-order mark: a BOM security.txt with a Contact first line is Present, an HTML not-found page with a BOM at /.env is not a leak, a non-HTML leaked file with a BOM is still flagged. |
| `tests/SiteCheck.Tests/ProbeHonestyTests.cs` | Locks PathAnswer: per status (404, 410, 403, 401, 429, 500, 503, 400, no answer) the Sign-in, Admin, Private files and PeopleSoft cards and the security.txt, robots.txt, MTA-STS policy and change-password findings say not found, refused or not found, or Could not complete, and list each path's status. |
| `tests/SiteCheck.Tests/LookupOutcomeTests.cs` | Locks lookup failure classification (offline, including an adapter with only a self-assigned or link-local address; no record; failed) and its use for the mta-sts and www/apex lookups. |
| `tests/SiteCheck.Tests/ConnectRefusalTests.cs` | Locks that a last-moment private-address refusal shows PrivateIp.RefusedMessage, not a timeout. |
| `tests/SiteCheck.Tests/VersionPinTests.cs` | Locks the public version everywhere it lives: User-Agent, the three app projects, both manifests, Info.plist, README and the newest numbered CHANGELOG entry, and the release-build tag guard. |
| `tests/SiteCheck.Tests/ReportProtectTests.cs` | Locks DPAPI round-trip on Windows and no-op/skip elsewhere. |
| `tests/SiteCheck.Tests/ReportTextTests.cs` | Locks plaintext report sections: hostname, findings, limits, authorization. |
| `tests/SiteCheck.Tests/SiteCheck.Tests.csproj` | xUnit test project referencing Core. No network to live origins in CI. |
| `tests/SiteCheck.Tests/TlsFactsTests.cs` | Locks protocol labels and expiry-window copy. |
| `tools/build-advisories.mjs` | Release-time builder for data/advisories.json from Retire.js jsrepository.json and GitHub Advisory npm packages (next, react, vue, …). |
| `.github/workflows/ci.yml` | GitHub Actions: Release build of `SiteCheck.sln` plus `dotnet test` on Windows; `dotnet test` plus a Release build of `SiteCheck.Desktop` on Linux; the dash check (`tools/check_dashes.py` on the runner's Python 3) on Linux. Uses the SDK in `global.json`. Read-only token. |
| `.github/workflows/mutation.yml` | Mutation tests: Stryker.NET on `SiteCheck.Core` with `tests/SiteCheck.Tests` on Linux, by hand, weekly, and on ready pull requests that change Core, the unit tests or the mutation setup. Full run every time. Fails under the floor in `stryker-config.json`, on a Stryker error, or when the report is missing (`tools/mutation-score.py`). Uploads the HTML, JSON and Markdown reports. Read-only token. |
| `.github/workflows/codeql.yml` | CodeQL code scanning, security-extended suite: C# built by hand from `SiteCheck.sln` on Windows, and the GitHub Actions workflows. Push, pull request, weekly. Only this job may write security events. |
| `.github/workflows/release-build.yml` | Manual release build: `tools/publish.ps1`, a Windows launch smoke test of `Rampart.exe`, then an artifact upload. Never creates or edits a GitHub Release. |
| `docs/index.html` | GitHub Pages home for the handbook (https://jjames06.github.io/Rampart/). |
| `docs/index.md` | Markdown sibling of the Pages home. |
| `docs/.nojekyll` | Tells GitHub Pages to serve `docs/` as static files. |
| `tools/mutation-score.py` | Reads the Stryker.NET JSON report and the floor, prints the score overall and per file, and fails with a plain message on a crash, a missing or empty report, or a score under the floor. |
| `dotnet-tools.json` | Local .NET tool manifest. Pins `dotnet-stryker` (owner `stryker-mutator` on nuget.org) to one exact version, with roll forward off. |
| `tools/publish-wiki.ps1` | Push docs/wiki/* to the GitHub wiki remote once GitHub has created that remote. |
| `tools/publish.ps1` | Publish Rampart.exe + linux/osx zips into dist/, SHA256SUMS, copy docs. Does not bump 1.9.6. |
| `tools/sign-windows.ps1` | Optional Azure Artifact Signing of Rampart.exe. Needs az login + RAMPART_SIGNING_* env. See docs/signing.md. |

## Config and data that are not in the table

| Path | Why it has no CODEMAP header |
|------|------------------------------|
| `data/advisories.json` | Generated. Run `node tools/build-advisories.mjs`. |
| `tools/check_dashes.py` | Company dash checker, copied byte for byte (SHA-256 6c6cc40f8430ad8821982d228eb12d8c6787e329c05b06addb4aa45923465c1d), so it has no header of its own. Fails on an em or en dash in any tracked text file. Run `python -I tools/check_dashes.py` from the repository root. `.gitattributes` keeps it LF so the hash holds on every checkout. |
| `.dash-allowlist` | Files the dash check skips on purpose, each with its reason. Today only `data/advisories.json`, built before the builder replaced dashes; remove the entry at the next catalogue rebuild. An entry that matches no file fails the check. |
| `global.json` | Selects the .NET 10.0 SDK. Every project targets net10.0, and the Avalonia 12 source generators need its compiler. |
| `dist/` | Publish output. |
| `SiteCheck.sln` | Solution wrapper for Core, App, Desktop and Tests; projects above are the map. `SiteCheck.Maui` stays out because it needs the MAUI workloads. The WPF app targets net10.0-windows, so on Linux or macOS the solution needs `-p:EnableWindowsTargeting=true`. |

## Licence

Desktop: GNU GPLv3. Store binaries: additional Apache-2.0 (`LICENSE.MOBILE`). DnsClient and Retire.js data: Apache-2.0. GitHub Advisory ranges: CC BY 4.0. Do not query Cloudflare Radar (CC BY-NC vs GPLv3).

Honest product judgment: `docs/PRODUCT.md`.
