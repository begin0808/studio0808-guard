# SPDX-License-Identifier: MPL-2.0
<#
.SYNOPSIS
    FC-12 local acceptance test for the complete signature-factory chain (offline).

.DESCRIPTION
    simulated feeds (0-byte digest + allowlisted + benign-corpus traps injected)
      -> sig aggregate (filtering)            -> assert the 0-byte digest is gone
      -> sig keygen + sig pack (Ed25519)      -> assert sig pack rejects a poisoned list
      -> update --from-dir                    -> assert the signed bundle imports
      -> scan notepad.exe / 0-byte / own exe  -> assert 0 false positives
      -> scan synthetic positive sample       -> assert HashExact detection

    Uses only the deterministic fixtures in scripts/fixtures/threat-feeds and an
    ephemeral key pair; performs no network access. Exit code 0 means PASS.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts/verify_signature_pipeline.ps1
#>
[CmdletBinding()]
param(
    [string]$OutDir = "target/sigfactory-verify",
    [string]$CliPath = "",
    [switch]$SkipBuild
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$EmptyFileSha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
# Synthetic samples whose digests are listed in the fixture feeds (harmless ASCII).
$PositiveSample = 'S8GUARD-FC12-SIGNATURE-FACTORY-SYNTHETIC-POSITIVE-SAMPLE'
$BenignSample = 'S8GUARD-FC12-BENIGN-CORPUS-SAMPLE'

if (-not [System.IO.Path]::IsPathRooted($OutDir)) { $OutDir = Join-Path $RepoRoot $OutDir }
$samples = Join-Path $OutDir 'samples'
if (Test-Path -LiteralPath $samples) { Remove-Item -LiteralPath $samples -Recurse -Force }
New-Item -ItemType Directory -Path $samples -Force | Out-Null

$ascii = New-Object System.Text.ASCIIEncoding
$benignFile = Join-Path $samples 'benign_corpus_sample.bin'
[System.IO.File]::WriteAllBytes($benignFile, $ascii.GetBytes($BenignSample))
$positiveFile = Join-Path $samples 'synthetic_positive.bin'
[System.IO.File]::WriteAllBytes($positiveFile, $ascii.GetBytes($PositiveSample))

$checks = New-Object System.Collections.Generic.List[string]
function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "ASSERTION FAILED: $Message" }
    $checks.Add($Message) | Out-Null
    Write-Host "  [PASS] $Message" -ForegroundColor Green
}

# --- Run the real factory against the offline fixtures ---------------------------
$factoryArgs = @{
    OutDir         = $OutDir
    OfflineFixture = 'scripts/fixtures/threat-feeds'
    DbVersion      = '202612050600'
    BenignFiles    = @($benignFile)
}
if ($CliPath) { $factoryArgs['CliPath'] = $CliPath }
if ($SkipBuild) { $factoryArgs['SkipBuild'] = $true }
& (Join-Path $PSScriptRoot 'build_signatures.ps1') @factoryArgs

$cli = if ($CliPath) {
    if ([System.IO.Path]::IsPathRooted($CliPath)) { $CliPath } else { Join-Path $RepoRoot $CliPath }
} else {
    $targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $RepoRoot 'target' }
    Join-Path (Join-Path $targetDir 'release') 's8guard-cli.exe'
}
$dataDir = Join-Path $OutDir 'verify-data'

function Invoke-CliJson([string[]]$Arguments) {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $out = & $cli @Arguments; $code = $LASTEXITCODE } finally { $ErrorActionPreference = $previous }
    if ($code -ne 0) { throw "s8guard-cli $($Arguments -join ' ') failed ($code)" }
    return ((@($out) -join "`n") | ConvertFrom-Json)
}

Write-Host ""
Write-Host "==> FC-12 acceptance assertions" -ForegroundColor Cyan

$report = Get-Content -LiteralPath (Join-Path $OutDir 'aggregate-report.json') -Raw | ConvertFrom-Json
Assert-True ($report.dropped_protected_empty_file -eq 1) "aggregator dropped the injected 0-byte empty-file SHA-256"
Assert-True ($report.dropped_allowlist -eq 1) "aggregator dropped the allowlisted single-LF digest"
Assert-True ($report.dropped_benign_corpus -eq 1) "aggregator dropped the simulated false positive (benign corpus digest)"
Assert-True ($report.written -eq 6) "aggregator emitted exactly the 6 legitimate fixture hashes"

$hashes = Get-Content -LiteralPath (Join-Path $OutDir 'bundle/aggregated_hashes.txt') -Raw
Assert-True (-not $hashes.ToLowerInvariant().Contains($EmptyFileSha256)) "signed hash list contains no 0-byte digest"

$summary = Get-Content -LiteralPath (Join-Path $OutDir 'factory-summary.json') -Raw | ConvertFrom-Json
Assert-True ([bool]$summary.fp_gate_passed) "factory false-positive gate passed (notepad.exe, system DLLs, 0-byte, own exe, data dir)"

$notepad = Join-Path $env:SystemRoot 'System32\notepad.exe'
if (Test-Path -LiteralPath $notepad) {
    $scan = Invoke-CliJson @('--data-dir', $dataDir, 'scan', $notepad, '--offline', '--json')
    $v = $scan.report.verdict
    $isClean = ($v -is [string]) -or -not (@($v.PSObject.Properties.Name) -match 'Malicious|Suspicious')
    Assert-True $isClean "s8guard-cli scan $notepad -> 0 false positives"
}

$hit = Invoke-CliJson @('--data-dir', $dataDir, 'scan', $positiveFile, '--offline', '--json')
Assert-True ($hit.report.verdict.Malicious.source -eq 'HashExact') "synthetic positive sample detected via signed hash database (HashExact)"

# sig pack must refuse a hand-edited list that re-introduces the 0-byte digest.
$poisoned = Join-Path $samples 'poisoned_hashes.txt'
Set-Content -LiteralPath $poisoned -Value "$EmptyFileSha256|Poisoned.EmptyFile|critical" -Encoding ASCII
$poisonOut = Join-Path $samples 'poisoned-bundle'
$previous = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    & $cli sig pack --hashes $poisoned --db-version 1 --signing-key (Join-Path $OutDir 'work/keys/s8guard-signing.sec') --out-dir $poisonOut 2>$null | Out-Null
    $poisonCode = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $previous
    # Reset the expected non-zero exit code from the negative test so pwsh 7
    # callers (e.g. GitHub Actions `windows-latest`) do not inherit exit code 1.
    $global:LASTEXITCODE = 0
}
Assert-True ($poisonCode -ne 0 -and -not (Test-Path -LiteralPath (Join-Path $poisonOut 'manifest.json'))) "sig pack refuses to sign a list containing the 0-byte digest"

Write-Host ""
Write-Host "FC-12 SIGNATURE PIPELINE VERIFIED: $($checks.Count) checks passed." -ForegroundColor Green
exit 0
