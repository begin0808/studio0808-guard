# SPDX-License-Identifier: MPL-2.0
# Generates official Microsoft winget-pkgs 1.28.0 manifests for a published Studio0808 Guard release.
# ASCII-safe for both Windows PowerShell 5.1 and PowerShell 7+: clones zh-TW locale text as UTF-8
# from the latest existing manifest folder so non-ASCII strings never get corrupted by CP950.
# Usage:
#   powershell -ExecutionPolicy Bypass -File scripts/generate_winget_manifests.ps1 -Version 1.9.0

param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$Version,

    [string]$ReleaseDate = (Get-Date -Format 'yyyy-MM-dd')
)

$ErrorActionPreference = 'Stop'

$sumsUrl = "https://github.com/begin0808/studio0808-guard/releases/download/v$Version/SHA256SUMS.txt"
$installerUrl = "https://github.com/begin0808/studio0808-guard/releases/download/v$Version/Studio0808.Guard_${Version}_x64-setup.exe"

Write-Host "Fetching SHA256SUMS.txt from $sumsUrl ..."
$sumsText = Invoke-RestMethod -Uri $sumsUrl

$sha256 = $null
foreach ($line in ($sumsText -split "`r?`n")) {
    $trimmed = $line.Trim()
    if ($trimmed -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
        $name = $Matches[2].Trim()
        if ($name -like "*_${Version}_x64-setup.exe") {
            $sha256 = $Matches[1].ToUpperInvariant()
            break
        }
    }
}

if (-not $sha256) {
    throw "Could not find x64-setup.exe SHA-256 for v$Version in $sumsUrl"
}

$baseDir = Join-Path $PSScriptRoot "..\packaging\winget\manifests\s\Studio0808\Guard"
$outDir = Join-Path $baseDir $Version
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

# Read existing zh-TW template as UTF-8 before creating/updating target directory
$zhTemplatePath = Get-ChildItem -Path $baseDir -Filter "Studio0808.Guard.locale.zh-TW.yaml" -Recurse -ErrorAction SilentlyContinue |
    Sort-Object FullName -Descending |
    Select-Object -First 1 -ExpandProperty FullName
$zhTemplate = if ($zhTemplatePath) { [System.IO.File]::ReadAllText($zhTemplatePath, $utf8NoBom) } else { $null }

New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$versionYaml = @"
# Created using Studio0808 Guard winget manifest generator
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.version.1.28.0.schema.json

PackageIdentifier: Studio0808.Guard
PackageVersion: $Version
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.28.0
"@

$installerYaml = @"
# Created using Studio0808 Guard winget manifest generator
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.installer.1.28.0.schema.json

PackageIdentifier: Studio0808.Guard
PackageVersion: $Version
InstallerLocale: en-US
Platform:
- Windows.Desktop
MinimumOSVersion: 10.0.19041.0
InstallerType: nullsoft
Scope: machine
InstallModes:
- interactive
- silent
UpgradeBehavior: install
ReleaseDate: $ReleaseDate
Installers:
- Architecture: x64
  InstallerUrl: $installerUrl
  InstallerSha256: $sha256
ManifestType: installer
ManifestVersion: 1.28.0
"@

$enYaml = @"
# Created using Studio0808 Guard winget manifest generator
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.defaultLocale.1.28.0.schema.json

PackageIdentifier: Studio0808.Guard
PackageVersion: $Version
PackageLocale: en-US
Publisher: Studio0808
PublisherUrl: https://begin0808.github.io/studio0808-guard/
PublisherSupportUrl: https://github.com/begin0808/studio0808-guard/issues
PackageName: Studio0808 Guard
PackageUrl: https://begin0808.github.io/studio0808-guard/
License: MPL-2.0
LicenseUrl: https://github.com/begin0808/studio0808-guard/blob/main/LICENSE
Copyright: Copyright (c) Studio0808 Contributors
ShortDescription: Lightweight, driverless, privacy-first open-source Windows antivirus written in Rust.
Description: >-
  Studio0808 Guard is an open-source, pure user-mode Rust antivirus for Windows 10/11
  that coexists safely alongside Windows Defender with zero kernel drivers. Features
  include Bloom-filter + SQLite hash scanning, YARA-X rules, live process memory
  fileless scanning, active outbound C2 network monitoring, Windows security posture
  scoring, anti-bomb ZIP/7z/GZIP/TAR/ISO unpacking, .lnk and NTFS ADS inspection,
  ransomware canary traps, encrypted ChaCha20-Poly1305 quarantine, and Ed25519-signed
  signature updates.
Moniker: s8guard
Tags:
- antivirus
- security
- malware-scanner
- yara
- ransomware-protection
- rust
- open-source
ReleaseNotesUrl: https://begin0808.github.io/studio0808-guard/changelog.html
ManifestType: defaultLocale
ManifestVersion: 1.28.0
"@

[System.IO.File]::WriteAllText((Join-Path $outDir "Studio0808.Guard.yaml"), $versionYaml, $utf8NoBom)
[System.IO.File]::WriteAllText((Join-Path $outDir "Studio0808.Guard.installer.yaml"), $installerYaml, $utf8NoBom)
[System.IO.File]::WriteAllText((Join-Path $outDir "Studio0808.Guard.locale.en-US.yaml"), $enYaml, $utf8NoBom)

if ($zhTemplate) {
    $zhUpdated = $zhTemplate -replace '(?m)^PackageVersion:\s*.+$', "PackageVersion: $Version"
    $zhUpdated = $zhUpdated -replace 'winget-manifest\.locale\.\d+\.\d+\.\d+\.schema\.json', 'winget-manifest.locale.1.28.0.schema.json'
    $zhUpdated = $zhUpdated -replace '(?m)^ManifestVersion:\s*.+$', 'ManifestVersion: 1.28.0'
    [System.IO.File]::WriteAllText((Join-Path $outDir "Studio0808.Guard.locale.zh-TW.yaml"), $zhUpdated, $utf8NoBom)
}

Write-Host "Generated winget 1.28.0 manifests for v$Version (SHA256=$sha256) in:"
Write-Host "  $outDir"
