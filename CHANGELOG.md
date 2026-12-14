# Rampart changelog

## 1.9.4 (December 14, 2026)

A security release. Rampart now uses the same, stricter rules as the site check on our website for which addresses it will refuse to contact, and it includes the December 8, 2026 .NET security fixes. It also makes the confirmation between checks clearer and the Windows app easier to use from the keyboard. What Rampart checks on a website and the wording of the two permission boxes are the same as in 1.9.3. The only change a website sees is the version number in the User-Agent, which now reads 1.9.4.

- Stricter address rules. Rampart now contacts an IPv6 address only when it is in the public internet range (2000::/3) and is not one of the special-purpose blocks inside that range, such as Teredo (2001::/32), the documentation ranges (2001:db8::/32 and 3fff::/20) and 6to4 (2002::/16). Version 1.9.3 could still connect to some of these, including an address form that carries your computer's own address (127.0.0.1) inside it (::ffff:0:7f00:1) and one that carries a cloud metadata address (::ffff:0:a9fe:a9fe).
- Any IPv6 address that carries an IPv4 address inside it (mapped, compatible, NAT64 or 6to4) is now refused, whatever IPv4 address it carries. A real website publishes an ordinary IPv4 (A) record, and Rampart still uses that.
- The hostname box now refuses names that end in a number, such as 127.1 or 0x7f.1, because many programs read those as an IP address. Ordinary names with numbers in them, such as 123.example.com, still work.
- Clearer messages when a check stops before it connects. Rampart now says which of four things happened (this computer is not connected to a network, the hostname could not be looked up just now, it has no address in DNS, or it points only at private or reserved addresses), that nothing was sent, and what to check next. Before, all of these gave the same message. Windows sometimes reports a lookup made while offline as a name that does not exist, so the no-address message also asks you to check your internet connection.
- Clearer confirmation between checks. This is new in 1.9.4: the two permission boxes now clear after every check, and a note under them says why: you confirm again before each check. In 1.9.3 the boxes stayed ticked, so a second check could run without a fresh confirmation. If a box is not ticked when you press Check this hostname, Rampart names the box and moves to it, instead of greying the button out without saying why. Screen readers announce both messages. The wording of the two boxes is unchanged.
- In the Windows app, Enter starts a check only from the hostname box or a permission box. On Save report, Copy report, Open report, Stop this check and the links at the bottom of the window, Enter now presses that control instead of starting a check.
- You no longer lose your place when a check starts or ends. When a check starts, keyboard focus moves to Stop this check, so Enter, Space or Escape stops it. When it ends, focus moves to the first permission box, ready for the next check, and screen readers still read the result. If a box is not ticked, the "Nothing was checked" message now appears once instead of twice.
- In the Windows app, Escape now closes the About, Lawful use and Licence windows and a saved report you open, and keyboard focus goes back to the button that opened it.
- You can always see where you are on the keyboard. Every button, link, permission box, scope choice, the hostname box and the Details and How to fix this headers now show the same clear white outline when they have keyboard focus, drawn just outside the whole control. In 1.9.3 the links at the bottom of the window showed almost no focus mark (about 1.02:1 contrast) and a permission box showed only a thin change on the tick box itself. The outline appears only when you use the keyboard, not after a mouse click. The Linux and macOS testing copies use the same outline.
- After a hostname is refused, the note beside the permission boxes now says that nothing was checked and that both boxes stay ticked, instead of saying the boxes were cleared.
- Rampart always connects directly and never through a proxy server. Every connection is held to the public address Rampart checked, so a proxy cannot be used safely. In 1.9.3, if this computer had a proxy set, Rampart sent each web request to the website in the form meant for a proxy, which the website could not answer, so many results showed as could not complete. If a proxy is set and neither HTTPS on port 443 nor HTTP on port 80 answers a direct connection, Rampart now stops with one plain message that says so. If port 80 answers, you get the normal report, including the HTTPS result, with a note that says plainly that, because a proxy is set, the port 80 answer may have come from your network rather than from the site. When a proxy is set, a port 80 answer that normally comes from a proxy (status 407, or a request to sign in to a proxy) does not count as an answer from the site. With no proxy set, Rampart reports whatever the site answered on port 80, as usual. If HTTPS answers a moment later after all, the report says the proxy was not used. If a proxy is set but HTTPS answers directly, the report notes that the proxy was not used.
- .NET security fixes. Rampart is now built with the .NET 10.0.16 runtime from December 8, 2026. Rampart carries its own copy of .NET, so these fixes reach you only through a new Rampart download. They include fixes for network connections on Windows and for TLS on Linux.
- Behind the scenes:
  - Rampart checks the address once more just before it opens each connection. If that check refuses an address, the result now says so instead of showing a timeout.
  - The lookups for the MTA-STS policy host and the www or apex name now say when DNS did not answer, instead of reporting that the name has no address.
  - The phone app (not yet in the app stores) now locks the hostname, scope and permission boxes while a check runs, as the Windows and desktop apps do.
  - A test now locks the permission box wording in the Windows and desktop app layouts to the exact 1.9.3 text.
  - The release-build workflow now stops unless it was started from a release tag that matches the project version exactly and points at a commit on main.
  - The release-build workflow also refuses a tag with hidden characters, such as a soft hyphen or a zero-width space after v1.9.4: the tag must be exactly vX.Y.Z in plain letters and digits, compared character by character.
  - In the Windows app, the note after a check is read by screen readers after the permission box that takes focus, instead of interrupting it. The message after an unticked press still speaks at once.
  - In the Linux and macOS testing copies, the result of a check is now written to the status line after focus moves, so screen readers read it after the focused control, as in the Windows app.
  - The phone app now tries a refused focus move once more after layout, as the Windows and desktop apps do.
  - In the Linux and macOS testing copies, screen readers now name the hostname box "Hostname", and the Lawful use and Licence windows name their text by the window title, as in the Windows app. A test checks that every input and button in both apps has a name.
  - Rampart reads this computer's proxy setting in the background, while the secure connection opens, so the window stays responsive and Stop this check still works if Windows takes a while to find proxy settings.
  - Text that is not a plain address is now treated as unsafe. Before, text Rampart could not read as an address was let through by that check.
  - The address rules are tested against a shared table of 76 addresses that our website's site check is tested against too. A separate test generates 20,000 IPv6 and 20,000 IPv4 addresses and confirms that Rampart's two checks, the one that reads an address as text and the one that reads it as bytes, give the same answer for each.
  - Advisory names from the local CVE catalogue are shown without long dashes, in line with our writing style.
  - Code scanning with CodeQL (security-extended queries) on the C# code and the build workflows. It runs on every push to main, on pull requests and once a week.
  - The continuous-integration and release-build workflows use a read-only token that is not left in the checkout, a time limit on every job, and no overlapping runs. The release build still runs only by hand and never creates or edits a GitHub release.
  - `SiteCheck.sln` now includes the tests, so one `dotnet build SiteCheck.sln` builds Core, the Windows app, the Avalonia desktop app and the tests. CI builds the solution on Windows and also runs the tests on Linux.
  - Dependabot groups minor and patch updates for NuGet and GitHub Actions.
  - `System.Security.Cryptography.ProtectedData` moves from 11.0.0 to 11.0.1. No NuGet package in the solution has a known advisory (`dotnet list package --vulnerable --include-transitive` against nuget.org, December 14, 2026).
  - Every em dash and en dash has been removed from Rampart's own files.

## 1.9.3 (December 3, 2026)

Window polish and a move to .NET 10. No change to what Rampart checks, and no change to the permission wording. The only change to what a host sees is the version number in the User-Agent, which now reads 1.9.3.

- The Windows title bar is now dark and matches the app (and dark Windows apps such as Task Manager) instead of a white bar over dark content. Windows 11 also gets the app's navy caption colour. Older Windows builds keep the standard bar. This only changes how the window frame is drawn.
- Greyed-out buttons are readable. Check this hostname, Copy report and Save report used to fade to about 1.7:1 contrast when off. They now keep a solid fill and light text (7:1 or better), and a short line under the buttons says why they are off: enter a hostname, tick both permission boxes, or wait for a check to finish.
- The hostname box shows an example hostname while empty and has a clearer border.
- Fixed Check this hostname staying off after a finished check until a permission box was ticked again.
- Lower idle cost: the shadow behind the main card no longer redraws the card on every spinner or caret frame, and the finding cards no longer carry a drop-shadow effect each.
- Added contrast tests for the palette and the disabled states.
- Build: Rampart now targets .NET 10 (the current long-term-support release) instead of .NET 8, which Microsoft stops supporting in November 2026. The Windows program is still self-contained, so people who run it do not install anything, and it now bundles the .NET 10 runtime. Avalonia moves from 12.2.0 to 12.2.1. No change to what Rampart requests from a host, and the program is now version 1.9.3. This is a patch release with no new checks.
- Tests, the continuous-integration workflows and the build notes now use .NET 10. The two package pins that worked around old test-library packages are no longer needed.

## 1.9.2 (November 26, 2026)

Security and catalogue release. No change to what Rampart requests from a host.

- Rebuilt the local CVE catalogue (`data/advisories.json`) on November 26, 2026: 72 products and 1111 advisories, up from 71 and 975 (built September 28, 2026). New ranges cover Next.js, Nuxt, axios, DOMPurify, Handlebars, Lodash, moment, TinyMCE, highcharts, markdown-it, CKEditor 5 and dojox.
- Added WordPress core CVE-2026-119977 (upgrade-window code execution, CISA Known Exploited since November 3, 2026). Fixed in 7.1.4; older branches match below their newest release.
- Enterprise portal cards now name the CISA Known Exploited rows added since the last catalogue build: VMware vCenter CVE-2026-123890 and SAP NetWeaver CVE-2025-42884 (both added November 20, 2026), Ivanti Connect Secure CVE-2026-104935, CVE-2026-111357 and CVE-2026-118527, GitLab CVE-2026-97229, Adobe Commerce CVE-2026-48356, PAN-OS CVE-2026-0322, NetScaler CVE-2026-88779, Fortinet CVE-2025-61624, and Atlassian CVE-2026-21589 (Confluence and Jira cards).
- Build: `global.json` now pins the .NET SDK 10.0.404 feature band floor, so the self-contained Windows build always bundles the .NET 8.0.34 runtime (the November 10, 2026 security release). v1.9.1 already shipped 8.0.34; this makes it a floor rather than a runner default.
- No NuGet package in the solution has a known advisory (`dotnet list package --vulnerable --include-transitive`, November 26, 2026).
- Status display fix (rebuilt November 26, 2026, same version): the status line under the buttons (progress messages and the result summary) is now teal and semibold so it stands out, and a spinner, a "Check in progress" label and a thicker progress bar show while a check runs. They hide when the check finishes, fails or is stopped. The spinner stays still when Windows animations are turned off.

## 1.9.1 (November 12, 2026)

Dependency security patches, Avalonia 12.1.x, .NET 10 SDK for builds, and the manual Windows release build workflow.
