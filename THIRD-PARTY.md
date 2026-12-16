# Third-party software

Rampart includes **DnsClient** (the version referenced in `src/SiteCheck.Core/SiteCheck.Core.csproj`), used only to request DNS TXT records through the system resolver.

DnsClient is copyright MichaCo and contributors, licensed under the Apache License, Version 2.0. You may obtain a copy of that licence at https://www.apache.org/licenses/LICENSE-2.0

This program also ships **advisory data** derived from:

- **Retire.js** `jsrepository.json` (Apache License 2.0), used to match JavaScript library versions that appear on the homepage. Rampart does not ship the Retire.js scanner program. The matching code is original C#. See https://github.com/RetireJS/retire.js
- **GitHub Advisory Database** ranges for npm packages next, react, react-dom, vue, nuxt, jquery, and bootstrap, and for WordPress core when a version is advertised (Creative Commons Attribution 4.0). See https://github.com/advisories

Apache-2.0 code and data may be combined with this GPLv3 program. The combination as a whole is distributed under GPLv3. DnsClient and Retire.js data remain under Apache-2.0. GitHub Advisory Database content remains under CC BY 4.0. See `NOTICE` for attribution.

Cloudflare Radar URL Scanner, Cloudflare Observatory, and Flan Scan are **not** included. Radar is a hosted service whose API data is CC BY-NC 4.0. Flan Scan is an Nmap wrapper and would change this program into a port scanner. Details are in `docs/cve-catalogue.md`.

## The .NET runtime and Microsoft packages in every download

`Rampart.exe` and the Linux and macOS testing copies are self-contained: each carries the .NET runtime it runs on, so nothing has to be installed first. Read from each package's own metadata (`.nuspec`) and licence files at the versions this repository builds with (December 2026):

| Shipped in | Part | Version | Licence | Copyright | Licence text |
| --- | --- | --- | --- | --- | --- |
| `Rampart.exe` and all three zips | The .NET runtime (Microsoft.NETCore.App, for win-x64, linux-x64, osx-x64 and osx-arm64) | 10.0 (the patch release the .NET SDK bundles when the release is built; 10.0.16 as of this writing) | MIT | .NET Foundation and Contributors | `licenses/DOTNET-MIT.txt`, and the projects the runtime includes, each with its own notice, in `licenses/DOTNET-RUNTIME-THIRD-PARTY-NOTICES.txt` |
| `Rampart.exe` only | The Windows Desktop runtime (Microsoft.WindowsDesktop.App: WPF) | 10.0 (as above) | MIT | .NET Foundation and Contributors | `licenses/DOTNET-MIT.txt` (its package carries only this licence, no separate notices file) |
| `Rampart.exe` and all three zips | System.Security.Cryptography.ProtectedData (protects a saved report for one Windows user; on Linux and macOS it is present but not used) | 11.0.1 | MIT | Microsoft Corporation | `licenses/DOTNET-MIT.txt`, and its package's notices in `licenses/PROTECTEDDATA-THIRD-PARTY-NOTICES.txt` |
| `Rampart.exe` and all three zips | DnsClient (above) | 1.8.0 | Apache License 2.0 | MichaCo and contributors | `APACHE-2.0.txt` |

The two notices files are Microsoft's, unchanged except that the one dash character each contains (in the Bit Twiddling Hacks notice) is written as a hyphen. `tools/publish.ps1` puts the `licenses` folder in each zip and places `DOTNET-MIT.txt` and both notices files beside `Rampart.exe` in the release.

## The Linux and macOS testing copies

The Linux and macOS zips (`Rampart-linux-x64.zip`, `Rampart-osx-x64.zip`, `Rampart-osx-arm64.zip`) are built from `src/SiteCheck.Desktop` and ship these packages as well. The Windows `Rampart.exe` does not include them. The licences below are read from each package's own metadata (`.nuspec`) and licence files, at the versions in `src/SiteCheck.Desktop/SiteCheck.Desktop.csproj` and its restore graph (December 2026):

| Shipped in the zips | Version | Licence | Copyright | Licence text |
| --- | --- | --- | --- | --- |
| Avalonia, Avalonia.Desktop, Avalonia.Themes.Fluent, Avalonia.Skia, Avalonia.HarfBuzz, Avalonia.X11, Avalonia.FreeDesktop, Avalonia.FreeDesktop.AtSpi, Avalonia.Native (macOS, including its native `libAvaloniaNative.dylib`), Avalonia.Remote.Protocol, Avalonia.Fonts.Inter (the code) | 12.2.1 | MIT | The AvaloniaUI Project (AvaloniaUI OÜ) | `licenses/AVALONIA-MIT.txt` |
| Inter font files inside Avalonia.Fonts.Inter (Inter 3.019: Thin, Light, Regular, Medium, SemiBold, Bold) | 3.019 | SIL Open Font License 1.1 (the fonts themselves, as their own name tables say) | The Inter Project Authors | `licenses/INTER-OFL-1.1.txt` |
| SkiaSharp and its native library (`libSkiaSharp.so`, `libSkiaSharp.dylib`) | 3.119.4 | MIT | Xamarin, Inc. and Microsoft Corporation | `licenses/SKIASHARP-HARFBUZZSHARP-MIT.txt` |
| HarfBuzzSharp and its native library (`libHarfBuzzSharp.so`, `libHarfBuzzSharp.dylib`) | 8.3.1.3 | MIT | Xamarin, Inc. and Microsoft Corporation | `licenses/SKIASHARP-HARFBUZZSHARP-MIT.txt` |
| MicroCom.Runtime | 0.11.7 | MIT | Nikita Tsukanov | `licenses/MICROCOM-TMDS-DBUS-MIT.txt` |
| Tmds.DBus.Protocol (Linux accessibility and desktop integration) | 0.95.2 | MIT | Alp Toker, Tom Deseyn and contributors | `licenses/MICROCOM-TMDS-DBUS-MIT.txt` |

The SkiaSharp and HarfBuzzSharp native libraries are built from other open-source projects. Microsoft lists them, with each project's own notice and licence, in the `THIRD-PARTY-NOTICES.txt` that ships in the native packages. We include that file unchanged as `licenses/SKIASHARP-THIRD-PARTY-NOTICES.txt` (the Linux and macOS packages carry the same file). The main ones are Skia (BSD 3-Clause), HarfBuzz ("Old MIT"), FreeType (FreeType License, or GPLv2 at the user's choice), libpng (libpng License), zlib (zlib License), expat (MIT), libjpeg-turbo (IJG, BSD 3-Clause and zlib licences), libwebp (BSD 3-Clause), ICU (ICU License) and parts under the Apache License 2.0 (etc1, piex, sfntly). The file covers every SkiaSharp build, so it also lists projects that only some builds use, such as ANGLE (Windows only), the DNG SDK, SDL and libmicrohttpd. We have not checked, library by library, which of them are compiled into the Linux and macOS binaries.

The MIT, BSD, zlib, libpng, ICU, OFL and Apache 2.0 terms above allow these parts to be distributed with this GPLv3 program. Each part keeps its own licence. The testing zips carry the licence texts named in this table next to the app (`tools/publish.ps1` copies the `licenses` folder into each zip).

Test projects may use xUnit, the Visual Studio test SDK, Avalonia.Headless and Avalonia.Skia (MIT) under their own licences. Those packages are not shipped inside `Rampart.exe`.
