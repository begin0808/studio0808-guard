# SPDX-License-Identifier: MPL-2.0
<#
.SYNOPSIS
    OPTIONAL Authenticode signing of release binaries (FC-12 release workflow).

.DESCRIPTION
    Signs the given files with signtool.exe from the Windows SDK using a PFX code-
    signing certificate supplied through environment variables (GitHub Secrets):

      S8GUARD_CODESIGN_PFX_BASE64   Base64 of the .pfx (OV/EV code-signing cert)
      S8GUARD_CODESIGN_PFX_PASSWORD PFX password
      S8GUARD_CODESIGN_TIMESTAMP    RFC 3161 timestamp URL (default: DigiCert)

    The release workflow only calls this when the repository variable
    `S8GUARD_CODESIGN_ENABLED` is `true`; unsigned community builds remain the
    default. Cloud HSM services (Azure Trusted Signing, SignPath.io) can replace
    this script one-for-one: keep the same call sites (sidecars before bundling,
    installer after bundling) and swap the signtool invocation.

    The decoded PFX only ever exists in $env:RUNNER_TEMP and is deleted in a
    `finally` block, even when signing fails.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string[]]$Files
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $env:S8GUARD_CODESIGN_PFX_BASE64 -or -not $env:S8GUARD_CODESIGN_PFX_PASSWORD) {
    throw "Code signing requested but S8GUARD_CODESIGN_PFX_BASE64 / S8GUARD_CODESIGN_PFX_PASSWORD are not set."
}
$timestamp = if ($env:S8GUARD_CODESIGN_TIMESTAMP) { $env:S8GUARD_CODESIGN_TIMESTAMP } else { 'http://timestamp.digicert.com' }

$kitsRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
$signtool = Get-ChildItem -Path $kitsRoot -Filter signtool.exe -Recurse -ErrorAction SilentlyContinue |
    Where-Object { $_.DirectoryName -match '\\x64$' } |
    Sort-Object FullName -Descending |
    Select-Object -First 1
if (-not $signtool) { throw "signtool.exe (x64) not found under $kitsRoot" }

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [System.IO.Path]::GetTempPath() }
$pfx = Join-Path $tempRoot ("codesign-{0}.pfx" -f [guid]::NewGuid().ToString('N'))
try {
    [System.IO.File]::WriteAllBytes($pfx, [Convert]::FromBase64String($env:S8GUARD_CODESIGN_PFX_BASE64))
    foreach ($file in $Files) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Cannot sign missing file: $file" }
        & $signtool.FullName sign /fd SHA256 /td SHA256 /tr $timestamp /f $pfx /p $env:S8GUARD_CODESIGN_PFX_PASSWORD $file
        if ($LASTEXITCODE -ne 0) { throw "signtool sign failed for $file (exit $LASTEXITCODE)" }
        & $signtool.FullName verify /pa /v $file | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "signtool verify failed for $file (exit $LASTEXITCODE)" }
        Write-Host "signed + verified: $file"
    }
} finally {
    if (Test-Path -LiteralPath $pfx) { Remove-Item -LiteralPath $pfx -Force }
}
