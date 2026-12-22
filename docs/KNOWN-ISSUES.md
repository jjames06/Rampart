# Known issues

## Windows SmartScreen

`Rampart.exe` is not Authenticode-signed. Microsoft Defender reports no threats. SmartScreen still shows **Windows protected your PC** on first run. For a copy from this repository or from https://www.operationlockedin.com/rampart, choose **More info**, then **Run anyway**. Signing notes: [signing.md](signing.md).

## GitHub wiki remote

`tools/publish-wiki.ps1` needs a first wiki page created in the GitHub UI. After that, the script syncs `docs/wiki/`.

## Linux and macOS

The zips on the v1.9.6 release are testing copies. Linux needs `chmod +x Rampart`. macOS Gatekeeper may ask to open from Finder. [TESTING.txt](TESTING.txt).

The Linux testing copy does not follow a high contrast setting. Avalonia 12.2.2, the user interface library the testing copies are built on, never reports high contrast on Linux (its Linux settings reader, `Avalonia.FreeDesktop/DBusPlatformSettings.cs`, reads only the colour scheme and accent colour), so the Linux copy always uses its normal colours. On macOS Avalonia does report it; we have not yet tried that on a Mac.

## iPhone and Android

Source is in `src/SiteCheck.Maui`. Store listings are not public yet. [stores/SUBMIT.md](stores/SUBMIT.md).

## What this program will not become

Rampart will not grow into a port scanner, a crawler, or an exploit kit. It will not query NVD at run time. It will not POST to ToolPane, `wls-wsat`, or FortiGate `fgt_lang` to "prove" a CVE. Those limits are the product. Longer judgment: [PRODUCT.md](PRODUCT.md).
