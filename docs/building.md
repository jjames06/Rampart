# Building Rampart

Install the 64-bit .NET 10.0 SDK. It includes the runtime that runs the tests and `SiteCheck.Desktop`. `global.json` selects SDK 10.0.405 (which bundles the .NET 10.0.16 runtime, the December 8, 2026 security release) or any later 10.0 feature release. Avalonia 12 generates the desktop window with a source generator built against Roslyn 4.14.0.0. The .NET 10.0 SDK ships Roslyn 5.0 or newer, so the generator runs. The projects target net10.0.

A `Microsoft.Net.Compilers.Toolset` package can swap in a newer compiler for one project. `global.json` covers the desktop program, the tests, and CI, and the `dotnet` host stops with an SDK message when the installed compiler is older than the generators require. The .NET 9 SDK is out of support. The pin stays on the .NET 10.0 line, which is the supported SDK that meets the compiler requirement.

The **recommended public ship** is the Windows WPF EXE. The same SDK publishes testing copies of the Avalonia UI for Linux and macOS. Those zips go on the GitHub release with `TESTING.txt` and the GPLv3 files. iOS and Android need the .NET MAUI workload and a Mac for iOS. The iPhone and Android copies are ready. They still need to be submitted to the App Store and Google Play.

Rebuild the local CVE catalogue (needs network once per release):

```
node tools\build-advisories.mjs
```

Then from the repository root:

```
dotnet test tests\SiteCheck.Tests\SiteCheck.Tests.csproj -c Release
dotnet publish src\SiteCheck.App\SiteCheck.App.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:PublishTrimmed=false -p:EnableCompressionInSingleFile=true -o dist
```

`tools\publish.ps1` runs both commands, names the result `Rampart.exe`, and copies `LICENSE`, `NOTICE`, `THIRD-PARTY.md`, and `docs/how-to-use.md` into `dist` so an object-code copy is accompanied by the licence text GPLv3 requires.

The executable is self-contained. The person who runs it does not install the .NET runtime. The program requests no administrative elevation (`asInvoker`). Per-monitor DPI awareness is set in the application manifest.

Do not enable `PublishTrimmed`. Trimming has broken WPF resource lookup on this project before. Compression of the single file stays on so the download stays a reasonable size. SmartScreen is about Authenticode, not that flag.

After the EXE is named `Rampart.exe`, `tools\sign-windows.ps1` Authenticode-signs it when `RAMPART_SIGN_PFX` or a Code Signing certificate is present. Keep the product version at 1.9.6 when you only add a signature. Full notes: [signing.md](signing.md).

## User interfaces

`SiteCheck.Core` owns findings and How to fix this. `FindingGuide` decides which cards show the panel. Apply UI card changes to all three shells:

- `src/SiteCheck.App` (Windows WPF, `Rampart.exe`)
- `src/SiteCheck.Desktop` (Avalonia Linux and macOS testing zips)
- `src/SiteCheck.Maui` (iPhone and Android)

Saved reports go through `ReportText.Format`, so they pick up the same How to fix this lines.

## Linux and macOS

```
dotnet publish src\SiteCheck.Desktop\SiteCheck.Desktop.csproj -c Release -r linux-x64 --self-contained true -o dist\linux-x64
dotnet publish src\SiteCheck.Desktop\SiteCheck.Desktop.csproj -c Release -r osx-x64 --self-contained true -o dist\osx-x64
dotnet publish src\SiteCheck.Desktop\SiteCheck.Desktop.csproj -c Release -r osx-arm64 --self-contained true -o dist\osx-arm64
```

`tools\publish.ps1` also writes those folders. Zip each folder with `LICENSE`, `NOTICE`, `THIRD-PARTY.md`, `LICENSE.MOBILE`, `how-to-use.md`, `lawful-use.md`, `TESTING.txt` and the `licenses` folder (the Avalonia, SkiaSharp, HarfBuzzSharp and Inter font licence texts that THIRD-PARTY.md names), then attach `Rampart-linux-x64.zip`, `Rampart-osx-arm64.zip`, and `Rampart-osx-x64.zip` to the v1.9.6 release. Notarize macOS copies with a Developer ID before you treat them as a finished Mac distribution. Store steps: [stores/SUBMIT.md](stores/SUBMIT.md).

## Tests

Unit tests cover hostname parsing (including international names and userinfo stripping), private and special-purpose address refusal (the shared address parity table, including every IPv4-in-IPv6 form), cookie flag reading that does not split on Expires commas, HSTS `max-age=0` and short max-age, DMARC `p=none`, SPF `+all`, TLS cipher helpers, homepage tabnabbing and http forms, advice that does not invent header fixes when HTTPS never finished, fingerprints (including Next.js from `/_next/static`), and the CVE catalogue.

```
dotnet test tests\SiteCheck.Tests\SiteCheck.Tests.csproj -c Release
```

The drawn-contrast tests (`AvaloniaPixelContrastTests`) render the Avalonia windows with Skia on the headless platform in the dark look, the four Windows contrast themes and the off-Windows high contrast palette, and fail when text is under 4.5:1 (3:1 for large text) or a focus ring, the progress bar fill, the hostname box border or a tick box or scope choice outline is under 3:1. A failure names the control and both colours, for example `text "Type a public hostname. You may paste a full htt...": text #4A5568 on #162033 is 2.17:1, needs 4.5:1 (normal text, 13 px Normal)`. Set `RAMPART_CONTRAST_FRAMES` to a folder to save each measured view as a PNG. They do not replace a person checking the real Windows contrast themes, a screen reader, or the WPF `Rampart.exe` (its own contrast tests are in `tests/SiteCheck.App.Tests`).

The real-app UI tests (`tests/SiteCheck.UiTests`) start the published `Rampart.exe` and use it by keyboard through Windows UI Automation, then scan it with Axe.Windows. They send real key presses, so run them on a test VM or let CI run them (`.github/workflows/ui-tests.yml`), not on a PC someone is using. Publish the exe with the same flags as `tools/publish.ps1`, set `RAMPART_EXE` to it, then:

```
dotnet test tests\SiteCheck.UiTests\SiteCheck.UiTests.csproj -c Release
```

Three tests skip outside CI: the one that needs a hosts-file entry mapping `RAMPART_UI_PRIVATE_HOST` to private addresses, and the two that turn a Windows contrast theme on (`RAMPART_UI_ALLOW_THEME_CHANGE=1`). On CI they always run. Failure screenshots and Axe.Windows scan files go to `RAMPART_UI_ARTIFACTS` (CI uploads them).

The test collections, and the tests within each class, run in a random order on every run, so a test that depends on another one fails. Classes that share a collection keep their fixed order. The first line of the run prints the seed; set `RAMPART_TEST_SEED` to that number to repeat the same order.

### Dash check

We do not use em or en dashes. CI runs `tools/check_dashes.py` on every pull request to main and every push to main, and it fails on any tracked text file that has one, naming the file and line. Run it yourself from the repository root:

```
python -I tools/check_dashes.py
```

`.dash-allowlist` lists the files it skips, each with a reason. Today that is only `data/advisories.json`. The catalogue was built on November 26, 2026, before `tools/build-advisories.mjs` began replacing dashes in third-party advisory summaries, so four summaries still have one. The app replaces them when it shows a summary (`AdvisoryDb.PlainText`). Remove the entry when the catalogue is next rebuilt; we do not rebuild it outside a release, because it ships with the app.

### Screen reader tests (NVDA)

The NVDA tests (`tests/nvda`) start the real NVDA screen reader and the published `Rampart.exe`, press keys through NVDA the way a screen-reader user would, and check what NVDA actually says. They cover:

- each permission box: its name, "check box" and "not checked" on Tab, then "checked" after Space;
- Check this hostname: its name and "button";
- the results list: its name and "list";
- a press with a box missing: the permission note is spoken, and UI Automation reports it as assertive;
- after a check of a private test name, which Rampart's private-address rule stops before any connection: the status line is spoken once, the app raises its LiveRegionChanged event exactly once (counted through UI Automation, because NVDA can merge two announcements that come back to back), UI Automation reports it as polite, no other control raises LiveRegionChanged (a planted extra announcement was shown to fail this check in 1.9.6), and a second press with both boxes cleared makes the permission note assertive;
- the Tab order: box 1, box 2, Check this hostname, then Open report.

NVDA's speech is heard through a second controller connection to NVDA Remote Access on the runner (127.0.0.1) that sends no keys; if it drops, the tests fail with "lost the NVDA speech connection" instead of reporting silence. Keys go through Guidepup, and Space is pressed only after UI Automation confirms, read only, that focus is on the intended control. They match key words, not whole sentences. A wait for speech gives NVDA 15 seconds and, if it runs out, fails with everything NVDA said, for example `NVDA did not say 'Check this hostname' and 'button' within 15 seconds. It said: ...`. Known problems are listed exactly in `tests/nvda/known-problems.txt`; a new problem fails the run, and so does a listed one that is fixed.

**How to run them.** Only on CI, never on a PC someone uses: the NVDA bundle opens NVDA Remote Access on port 6837 with a publicly known key. `.github/workflows/nvda.yml` runs them every night, from the Actions tab ("Run workflow"), and on ready (not draft) pull requests that change `src/SiteCheck.App`, `src/SiteCheck.Core` (the spoken messages), `global.json`, `tools/publish.ps1`, `tests/nvda` or the workflow. GitHub's Windows runners are thrown away after each job, so no firewall rule for port 6837 is needed there; any longer-lived test machine must block inbound TCP 6837 first. Before NVDA starts, the workflow checks that the bundle holds exactly the 10 expected programs and that `nvda.exe` reports the expected version, then checks the Authenticode signature of every program and stops unless each is Valid and signed by NV Access Limited. When a run fails, everything NVDA said, with times, is uploaded as the `nvda-spoken-phrases` artifact.

Packages are pinned exactly in `tests/nvda/package.json` and its lockfile (`@guidepup/guidepup` 0.41.0, `@guidepup/setup` 0.30.0, which installs NVDA 2026.3.2). Update them only in a pull request, together with `RAMPART_NVDA_BUNDLE` in the workflow.

**Limits.** These tests prove only what NVDA 2026.3.2 said, with its default settings, on GitHub's Windows Server runner. They do not cover JAWS, Narrator, VoiceOver or braille, how the speech sounds, or how easy a person finds the app. A person still checks it with a screen reader before a release. NVDA never hears the result cards, because the offline tests never produce findings; the card expanders' names ("Details for HTTPS") and the heading levels are checked through UI Automation in `tests/SiteCheck.App.Tests/AccessibleStructureTests.cs` instead.

### Mutation tests

Mutation testing checks the tests themselves. Stryker.NET makes many small changes to `SiteCheck.Core` (each one a planted bug, called a mutant: `>` becomes `>=`, `&&` becomes `||`, a line is removed), runs the unit tests against each one, and reports which ones no test notices. A mutant that survives is a bug the tests would miss.

`.github/workflows/mutation.yml` runs it on Linux by hand (Actions, **Mutation tests**, **Run workflow**), every Monday, and on pull requests that are ready for review and change `src/SiteCheck.Core`, `tests/SiteCheck.Tests` or the mutation setup. Each run tests every file, because a changed-files-only score cannot be compared with the whole-project floor. Since 1.9.6 the run is split into parts that run side by side, because one full run had grown to 39 to 50 minutes and ran out of its 55 minute limit three times on December 19. `tools/mutation-shards.json` lists the parts: each named part owns the files it lists, and the rest part owns every other file in `src/SiteCheck.Core`. Each part runs Stryker.NET with `--mutate` patterns for its own files and `--break-at 0`, then the score job merges the part reports with `tools/mutation-shards.py` (each file taken only from the part that owns it) and checks the merged score against the floor with `tools/mutation-score.py`. The run fails, with a plain message, when the merged score falls under the floor (`thresholds.break` in `tests/SiteCheck.Tests/stryker-config.json`), when Stryker.NET errors in any part, when a part writes no report or hits Safe Mode, or when a file is missing from the part that owns it. Each part's HTML, JSON and Markdown reports are uploaded as a `mutation-part-NAME` artifact, the merged JSON as `mutation-report`, and the score per file is on the run's summary page. To rebalance the parts, move file names in `tools/mutation-shards.json`; the plan job refuses a file listed twice or a file Core no longer has.

To run it on your own PC (unit tests only, no network; about 6 minutes on 8 cores before 1.9.5, and expect about twice that now, because the fake-network tests reach about 600 more mutants. On GitHub's Linux runner a full run went from 14 to between 30 and 38 minutes):

```
dotnet tool restore
cd tests\SiteCheck.Tests
dotnet tool run dotnet-stryker --output ..\..\stryker-output
python ..\..\tools\mutation-score.py ..\..\stryker-output\reports\mutation-report.json stryker-config.json --local
```

`--local` tells the score check that you are reading Stryker's own output; in CI the check also needs Stryker's exit code and fails without it. `dotnet-tools.json` pins the Stryker.NET version. CI picks a new random `RAMPART_TEST_SEED` on every run and writes it to the job summary, so a test that only passes after another one fails instead of hiding, and any run can be repeated with that seed. The drawn-contrast Avalonia tests are left out of the mutation run (`test-case-filter`), because they test the Desktop app's look, not Core, and take most of the test time.

Current score (15 December 2026, Stryker.NET 5.2.0, Standard level, random test order): **32.37%** on the Linux runner (32.08% to 32.37% across three random orders), up from 28.46% before the 1.9.5 network safety and advisory order tests (`NetworkSafetyTests.cs`, `AdvisoryOrderTests.cs`) and 27.47% before `MutationGuardTests.cs`. The floor is **32%**. For the safety rules: `Hostname.cs` 87.18% (was 70.94%), `PrivateIp.cs` 92.31% (was 79.49%). `Checker.cs` is 15.27%: most of it only runs while connected to a real website. Much of the rest of the gap is wording in `FixGuides.cs`, `Advice.cs` and `EnterpriseSurface.cs`, where a changed sentence is not caught by any test.

How to read the report: open `mutation-report.html` and pick a file. **Killed** (or **Timeout**) means a test caught the planted bug. **Survived** means tests ran over that line and none noticed the change. **No coverage** means no test reaches the line at all. The score is caught mutants divided by caught plus survived plus no coverage; compile errors and ignored mutants do not count. Not every survivor is a real gap: some changes make no difference to behaviour (for example removing `RegexOptions.Compiled`), and code that only runs while talking to a real website (sockets, the HTTP client timeout, DNS queries) cannot be reached by tests that never leave the computer. Before raising the floor, measure a new score; never set it above a measured run.

## Release checklist

The release build (`.github/workflows/release-build.yml`) runs only by hand and never creates or edits a GitHub release.

1. Merge the release pull request into `main`, then create the tag `vX.Y.Z` (lower-case `v`, matching `<Version>` in `src/SiteCheck.App/SiteCheck.App.csproj`) on that merged `main` commit.
2. Start **Release build** from the tag `vX.Y.Z`, not from a branch. Before you use the artifact, open the run and confirm its ref shows the tag `vX.Y.Z`. The guard step stops a run from a branch, from a tag that is not plain `vX.Y.Z` (ASCII digits, no hidden characters such as a soft hyphen or zero-width space), from a tag that does not match the version exactly (compared character by character), or from a tag whose commit is not on `main`. Type the tag; do not paste it from a document.
3. Start runs only from the new tag. Older refs (`release/1.9.2`, the tag `v1.9.3` and older branches) still carry this workflow without the guard, so a run started from one of them would build without these checks.
4. Check the artifact files and `SHA256SUMS.txt`, attach them to the new release by hand, and publish the customer changelog and the website What's new at the same time. Never replace a file on a published release.

## Signing

The grey **Windows protected your PC** box is Microsoft Defender SmartScreen (unrecognized publisher), not a Defender malware finding. A Defender scan of `Rampart.exe` reports no threats. Every published Rampart EXE so far (up to 1.9.4) is `NotSigned`.

Sign with an OV/EV Authenticode certificate or Microsoft Trusted Signing, then publish the signed `Rampart.exe` as the next version (never replace a file on a published release). Until that certificate is on this PC, `tools\sign-windows.ps1` warns and the handbook still says **More info**, then **Run anyway**. See [signing.md](signing.md).
