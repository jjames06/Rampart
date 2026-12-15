# CODEMAP FILE: tests/nvda/scripts/verify-nvda-bundle.ps1
# Product: Rampart (oli-site-check), read-only public-surface hostname checker
# Role: Security gate before NVDA ever starts on CI. Finds the NVDA bundle that "npx @guidepup/setup install" downloaded, checks the Authenticode signature of every .exe in it, and stops the job unless each one is Valid and signed by NV Access Limited.
# Called by: .github/workflows/nvda.yml, step "Check every NVDA program's signature".
# Calls: Get-AuthenticodeSignature.
# Invariants: Fails closed: no bundle, no .exe, an unsigned, invalid or differently signed .exe, or a version other than the expected one all stop the job. Prints only the NVDA version, the counts and the names of failing files; never a key or certificate content.
# Map: docs/CODEMAP.md
param(
    [Parameter(Mandatory = $true)][string]$CachePath,
    [Parameter(Mandatory = $true)][string]$ExpectedVersion,
    [string]$Publisher = 'NV Access Limited'
)
$ErrorActionPreference = 'Stop'

$root = Join-Path $CachePath "nvda\all\$ExpectedVersion\extracted"
$nvda = Join-Path $root 'nvda.exe'
if (-not (Test-Path -LiteralPath $nvda)) {
    $found = @(Get-ChildItem -Path (Join-Path $CachePath 'nvda\all') -Directory -ErrorAction SilentlyContinue | ForEach-Object Name)
    throw "The NVDA bundle $ExpectedVersion is not where Guidepup installs it ($root). Versions found: $(if ($found) { $found -join ', ' } else { 'none' }). If @guidepup/guidepup was updated, update RAMPART_NVDA_BUNDLE in nvda.yml in the same pull request."
}

$exes = @(Get-ChildItem -LiteralPath $root -Recurse -File -Filter *.exe)
if ($exes.Count -eq 0) { throw "The NVDA bundle at $root holds no .exe files, so it cannot be checked. NVDA was not started." }

$bad = @()
foreach ($f in $exes) {
    $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName
    $who = if ($sig.SignerCertificate) { $sig.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) } else { '(not signed)' }
    if ($sig.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or $who -ne $Publisher) {
        $bad += "$($f.FullName.Substring($root.Length + 1)): status $($sig.Status), signed by $who"
    }
}

$fileVersion = (Get-Item -LiteralPath $nvda).VersionInfo.ProductVersion
"NVDA bundle $ExpectedVersion, nvda.exe product version $fileVersion. Programs checked: $($exes.Count). Valid and signed by ${Publisher}: $($exes.Count - $bad.Count). Failed: $($bad.Count)."
if ($bad.Count -gt 0) {
    throw "NVDA was not started: $($bad.Count) program(s) in the bundle are not validly signed by ${Publisher}:`n  $($bad -join "`n  ")`nDo not run this bundle. Check the Guidepup NVDA release before updating the pin."
}
if ($env:GITHUB_ENV) { "RAMPART_NVDA_EXE=$nvda" | Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8 }
