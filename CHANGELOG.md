# Rampart changelog

## Unreleased (repository only, no change to Rampart.exe)

Build and repository housekeeping. Rampart.exe, the Avalonia testing copies and the phone copies are unchanged, and the version stays 1.9.3.

- Added CodeQL code scanning (`.github/workflows/codeql.yml`) with the security-extended queries, for the C# code and for the GitHub Actions workflows. It runs on every push to main, on pull requests and once a week.
- Hardened the CI and release-build workflows: a read-only token that is not left in the checkout, a time limit on every job, and no overlapping runs. The release build still runs only by hand and still never creates or edits a GitHub release.
- `SiteCheck.sln` now includes `tests/SiteCheck.Tests`, so one `dotnet build SiteCheck.sln` builds Core, the Windows app, the Avalonia desktop app and the tests. CI now builds the solution (including the WPF app) on Windows and also runs the tests on Linux. The phone project stays out of the solution because it needs the .NET MAUI workloads.
- Dependabot groups minor and patch updates for NuGet and GitHub Actions.
- The issue and pull request templates, the workflow headers and the signing notes now name 1.9.3 as the current version.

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
