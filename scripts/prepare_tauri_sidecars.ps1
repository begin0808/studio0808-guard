# SPDX-License-Identifier: MPL-2.0
<#
.SYNOPSIS
    Stages s8guard-daemon / s8guard-cli as Tauri `externalBin` sidecars for the
    NSIS installer (FC-12).

.DESCRIPTION
    Tauri resolves `externalBin` entries as `<path>-<target-triple>[.exe]` and the
    bundler installs them next to `s8guard-ui.exe` with the triple stripped, i.e.
    `$INSTDIR\s8guard-daemon.exe` — exactly where `daemon_launcher.rs` looks first.

    The `externalBin` list lives ONLY in `ui/src-tauri/tauri.bundle.conf.json`
    (loaded with `tauri build --config`), never in the base `tauri.conf.json`:
    `tauri-build` verifies sidecars exist at compile time, so keeping them out of
    the base config lets `cargo check --manifest-path ui/src-tauri/Cargo.toml`
    succeed on a clean clone before any daemon has been built.

.EXAMPLE
    ./scripts/prepare_tauri_sidecars.ps1 -Build
    cd ui; npx tauri build --config src-tauri/tauri.bundle.conf.json
#>
[CmdletBinding()]
param(
    [ValidateSet('release', 'debug')]
    [string]$BuildProfile = 'release',
    [string]$TargetTriple = '',
    [switch]$Build
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$Binaries = @('s8guard-daemon', 's8guard-cli')

$hostTriple = ''
foreach ($line in (& rustc -vV)) {
    if ($line -match '^host:\s*(\S+)') { $hostTriple = $Matches[1] }
}
if (-not $hostTriple) { throw "Unable to determine the rustc host triple (is rustc on PATH?)." }
$crossCompiling = $TargetTriple -and ($TargetTriple -ne $hostTriple)
if (-not $TargetTriple) { $TargetTriple = $hostTriple }

if ($Build) {
    $cargoArgs = @('build', '--locked', '--manifest-path', (Join-Path $RepoRoot 'Cargo.toml'))
    if ($BuildProfile -eq 'release') { $cargoArgs += '--release' }
    if ($crossCompiling) { $cargoArgs += @('--target', $TargetTriple) }
    foreach ($bin in $Binaries) { $cargoArgs += @('-p', $bin) }
    & cargo @cargoArgs
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
}

$targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $RepoRoot 'target' }
$outputDir = if ($crossCompiling) { Join-Path (Join-Path $targetDir $TargetTriple) $BuildProfile } else { Join-Path $targetDir $BuildProfile }
$ext = if ($TargetTriple -like '*windows*') { '.exe' } else { '' }

$sidecarDir = Join-Path $RepoRoot 'ui/src-tauri/binaries'
if (Test-Path -LiteralPath $sidecarDir) {
    $dirItem = Get-Item -LiteralPath $sidecarDir -Force
    if ($dirItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "Refusing to stage sidecars: '$sidecarDir' is a reparse point / symlink."
    }
} else {
    New-Item -ItemType Directory -Path $sidecarDir -Force | Out-Null
}

foreach ($bin in $Binaries) {
    $source = Join-Path $outputDir "$bin$ext"
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
        throw "Missing $source — build it first (re-run with -Build)."
    }
    $sourceItem = Get-Item -LiteralPath $source -Force
    if ($sourceItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "Refusing to stage '$source': it is a reparse point / symlink."
    }
    $dest = Join-Path $sidecarDir "$bin-$TargetTriple$ext"
    Copy-Item -LiteralPath $source -Destination $dest -Force
    $hash = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host "staged $dest  sha256=$hash"
}
