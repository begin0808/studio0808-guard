# SPDX-License-Identifier: MPL-2.0
<#
.SYNOPSIS
    Studio0808 Guard FC-12 signature factory: threat feeds -> aggregation and
    false-positive filtering -> Ed25519-signed bundle -> local import -> 0-FP gate.

.DESCRIPTION
    1. Fetch the abuse.ch MalwareBazaar and ThreatFox "recent" SHA-256 exports
       (or copy them from -OfflineFixture for deterministic, network-free runs).
    2. `s8guard-cli sig aggregate`: merge feeds + rules/curated_hashes.txt
       (+ optional -PreviousHashes carry-forward), drop the hard-coded 0-byte
       empty-file SHA-256, rules/allowlist_hashes.txt and the benign corpus.
    3. `s8guard-cli sig pack`: sign hashes + rules/core/*.yar + the allowlist
       (shipped as the Kill-Switch whitelist) with the Ed25519 key.
    4. `s8guard-cli update --from-dir`: import the signed bundle into a fresh data
       directory with the pinned public key (proves clients will accept it).
    5. False-positive gate: scan benign system files (notepad.exe, ...), a 0-byte
       file, our own binaries and the persisted signature directory. Any
       Malicious / Suspicious verdict aborts the build: nothing may be published.

    Works on Windows PowerShell 5.1 and PowerShell 7+.

.PARAMETER OfflineFixture
    Directory containing malwarebazaar_recent.csv, threatfox_recent.csv and
    optionally curated_hashes.txt. No network access is performed when set.

.PARAMETER SigningKey
    Path to an Ed25519 `.sec` signing key. When omitted an ephemeral key pair is
    generated (dry run: the output is valid but not trusted by official clients).

.PARAMETER PublicKey
    64-char hex key or `.pub` path used to verify the signed bundle. Defaults to
    the ephemeral key (dry run) or the client's built-in official key.

.EXAMPLE
    ./scripts/build_signatures.ps1 -OfflineFixture scripts/fixtures/threat-feeds -OutDir target/sigfactory
#>
[CmdletBinding()]
param(
    [string]$OutDir = "target/sigfactory",
    [string]$OfflineFixture = "",
    [string]$SigningKey = "",
    [string]$PublicKey = "",
    [string]$DbVersion = "",
    [string]$CliPath = "",
    [string]$PreviousHashes = "",
    [string]$BundleUrlBase = "https://begin0808.github.io/studio0808-guard/guard",
    [int]$MinThreatFoxConfidence = 75,
    [int]$MinEntries = 1,
    [int]$MaxEntries = 2000000,
    [int]$MaxMalwareBazaarFullEntries = 250000,
    [string[]]$BenignFiles = @(),
    [switch]$SkipMalwareBazaarFull,
    [switch]$SkipBuild
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$MalwareBazaarExportFile = 'recent.csv'
$MalwareBazaarFullExportFile = 'full.csv.zip'
$ThreatFoxExportFile = 'full.csv.zip'
$MaxFeedBytes = 256MB
$MaxFullArchiveBytes = 512MB
# Independent copy of the protected 0-byte digest for the post-aggregation assertion.
$EmptyFileSha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

function Resolve-RepoPath([string]$Path) {
    if ([System.IO.Path]::IsPathRooted($Path)) { return $Path }
    return (Join-Path $RepoRoot $Path)
}

function Write-Step([string]$Message) {
    Write-Host ""
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Reset-Dir([string]$Path) {
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            throw "Refusing to clean '$Path': it is a reparse point / symlink."
        }
        Remove-Item -LiteralPath $Path -Recurse -Force
    }
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
}

$script:Cli = ""

function Invoke-Cli {
    param([string[]]$Arguments, [switch]$AllowFailure)
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $stdout = & $script:Cli @Arguments
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousPreference
    }
    if ($code -ne 0 -and -not $AllowFailure) {
        throw "s8guard-cli $($Arguments -join ' ') failed with exit code $code"
    }
    return [pscustomobject]@{ ExitCode = $code; Stdout = (@($stdout) -join "`n") }
}

function Get-Verdict($ScanJson) {
    $verdict = $ScanJson.report.verdict
    if ($verdict -is [string]) { return $verdict }
    return (@($verdict.PSObject.Properties.Name) -join ',')
}

function Save-Feed([string]$Url, [string]$Destination, [string]$Label, [string]$SecretToRedact = '') {
    $headers = @{}
    if ($SecretToRedact) { $headers['Auth-Key'] = $SecretToRedact }
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            $iwrParams = @{
                Uri                = $Url
                OutFile            = $Destination
                Headers            = $headers
                UseBasicParsing    = $true
                TimeoutSec         = 180
                UserAgent          = 's8guard-signature-factory'
                MaximumRedirection = 3
            }
            if ($PSVersionTable.PSVersion.Major -ge 7) {
                $iwrParams['HttpVersion'] = [Version]'1.1'
            }
            Invoke-WebRequest @iwrParams
            break
        } catch {
            $msg = "$_"
            if ($SecretToRedact) { $msg = $msg.Replace($SecretToRedact, '<REDACTED>') }
            # Fallback to curl.exe (HTTP/1.1) when .NET HttpClient hits transient premature EOF / TLS reset.
            if ($attempt -eq 3 -and (Get-Command curl.exe -ErrorAction SilentlyContinue)) {
                $curlHeader = if ($SecretToRedact) { @('-H', "Auth-Key: $SecretToRedact") } else { @() }
                & curl.exe --silent --show-error --fail --location --http1.1 --max-redirs 3 --max-time 180 --retry 2 --retry-delay 5 -A 's8guard-signature-factory' @curlHeader -o $Destination $Url
                if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $Destination -PathType Leaf) -and (Get-Item -LiteralPath $Destination).Length -gt 0) {
                    break
                }
            }
            if ($attempt -eq 3) { throw "Failed to download $Label after 3 attempts: $msg" }
            Start-Sleep -Seconds (10 * $attempt)
        }
    }
    $size = (Get-Item -LiteralPath $Destination).Length
    if ($size -le 0) { throw "Downloaded feed $Label is empty (fail-closed)." }
    if ($size -gt $MaxFeedBytes) { throw "Downloaded feed $Label is $size bytes (> $MaxFeedBytes)." }

    # abuse.ch serves some exports zipped (e.g. ThreatFox full.csv.zip): unpack only top-level .csv/.txt members.
    $stream = [System.IO.File]::OpenRead($Destination)
    try {
        $magic = New-Object byte[] 2
        [void]$stream.Read($magic, 0, 2)
    } finally {
        $stream.Dispose()
    }
    if ($magic[0] -eq 0x50 -and $magic[1] -eq 0x4B) {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($Destination)
        try {
            $entry = $zip.Entries | Where-Object {
                $_.FullName -notmatch '[\\/]' -and $_.Name -match '\.(csv|txt)$'
            } | Select-Object -First 1
            if (-not $entry) { throw "Zipped feed $Label contains no top-level .csv/.txt member." }
            if ($entry.Length -gt $MaxFeedBytes) { throw "Zipped feed member is $($entry.Length) bytes (> $MaxFeedBytes)." }
            $unzipped = "$Destination.unzipped"
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $unzipped, $true)
        } finally {
            $zip.Dispose()
        }
        Move-Item -LiteralPath $unzipped -Destination $Destination -Force
    }
}

function Ensure-MalwareBazaarFilterType {
    if ('S8MalwareBazaarFilter' -as [type]) { return }
    Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

public sealed class S8MalwareBazaarFilterResult {
    public long TotalDataRows { get; set; }
    public long MatchedWindowsRows { get; set; }
    public int WrittenRows { get; set; }
    public string OrderDetected { get; set; }
}

public static class S8MalwareBazaarFilter {
    private const string EmptySha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    private static readonly HashSet<string> WindowsTypes = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
        "exe", "dll", "msi", "ps1", "vbs", "vbe", "bat", "cmd", "lnk", "hta", "scr",
        "js", "jse", "wsf", "doc", "docm", "xls", "xlsm", "rtf", "iso", "cab", "chm",
        "cpl", "ocx", "sys", "pif", "com", "jar"
    };

    private static List<string> SplitCsv(string line, int maxCols) {
        var fields = new List<string>(maxCols + 1);
        var sb = new StringBuilder(64);
        bool inQuotes = false;
        int len = line.Length;
        for (int i = 0; i < len; i++) {
            char ch = line[i];
            if (inQuotes) {
                if (ch == '"') {
                    if (i + 1 < len && line[i + 1] == '"') {
                        sb.Append('"');
                        i++;
                    } else {
                        inQuotes = false;
                    }
                } else {
                    sb.Append(ch);
                }
            } else {
                if (ch == '"' && sb.Length == 0) {
                    inQuotes = true;
                } else if (ch == ',') {
                    fields.Add(sb.ToString().Trim());
                    sb.Length = 0;
                    if (fields.Count > maxCols) return fields;
                } else if (ch == '"' && sb.ToString().Trim().Length == 0) {
                    sb.Length = 0;
                    inQuotes = true;
                } else {
                    sb.Append(ch);
                }
            }
        }
        fields.Add(sb.ToString().Trim());
        return fields;
    }

    private static bool IsHex64(string s) {
        if (s == null || s.Length != 64) return false;
        for (int i = 0; i < 64; i++) {
            char c = s[i];
            bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!ok) return false;
        }
        return true;
    }

    private static string EscapeCsv(string s) {
        if (string.IsNullOrEmpty(s)) return "n/a";
        return s.Replace("\"", "").Replace("\r", " ").Replace("\n", " ").Trim();
    }

    public static S8MalwareBazaarFilterResult FilterStream(Stream input, string outputPath, int maxEntries) {
        if (maxEntries < 1) maxEntries = 1;
        int colFirstSeen = 0;
        int colSha256 = 1;
        int colFileType = 6;
        int colSig = 8;
        int maxCol = 8;

        long totalDataRows = 0;
        long matchedRows = 0;
        string firstTs = null;
        string order = "unknown";
        bool descending = true;

        var ring = new string[maxEntries];
        int ringPos = 0;
        int ringCount = 0;

        using (var reader = new StreamReader(input, Encoding.UTF8, true, 65536, true)) {
            string line;
            while ((line = reader.ReadLine()) != null) {
                if (line.Length == 0) continue;
                int start = 0;
                while (start < line.Length && char.IsWhiteSpace(line[start])) start++;
                if (start >= line.Length) continue;

                if (line[start] == '#') {
                    string comment = line.Substring(start + 1);
                    if (comment.IndexOf("sha256_hash", StringComparison.OrdinalIgnoreCase) >= 0) {
                        var hdr = SplitCsv(comment, 20);
                        for (int idx = 0; idx < hdr.Count; idx++) {
                            string h = hdr[idx];
                            if (h.Equals("first_seen_utc", StringComparison.OrdinalIgnoreCase)) colFirstSeen = idx;
                            else if (h.Equals("sha256_hash", StringComparison.OrdinalIgnoreCase)) colSha256 = idx;
                            else if (h.Equals("file_type_guess", StringComparison.OrdinalIgnoreCase)) colFileType = idx;
                            else if (h.Equals("signature", StringComparison.OrdinalIgnoreCase)) colSig = idx;
                        }
                        maxCol = Math.Max(Math.Max(colFirstSeen, colSha256), Math.Max(colFileType, colSig));
                    }
                    continue;
                }

                totalDataRows++;
                var fields = SplitCsv(line, maxCol);
                if (fields.Count <= maxCol) continue;

                string fileType = fields[colFileType];
                if (!WindowsTypes.Contains(fileType)) continue;

                string sha256 = fields[colSha256];
                if (!IsHex64(sha256)) continue;
                if (sha256.Equals(EmptySha256, StringComparison.OrdinalIgnoreCase)) continue;

                string ts = fields[colFirstSeen];
                if (firstTs == null && ts.Length >= 10) {
                    firstTs = ts;
                } else if (order == "unknown" && matchedRows >= 500 && ts.Length >= 10 && firstTs != null) {
                    int cmp = string.CompareOrdinal(ts, firstTs);
                    if (cmp < 0) {
                        descending = true;
                        order = "descending";
                    } else if (cmp > 0) {
                        descending = false;
                        order = "ascending";
                        ringPos = ringCount % maxEntries;
                    }
                }

                string sig = EscapeCsv(fields[colSig]);
                string record = "\"" + sha256.ToLowerInvariant() + "\",\"" + sig + "\"";
                matchedRows++;

                if (descending) {
                    ring[ringCount++] = record;
                    if (ringCount >= maxEntries) {
                        if (order == "unknown") order = "descending-assumed";
                        break;
                    }
                } else {
                    ring[ringPos] = record;
                    ringPos = (ringPos + 1) % maxEntries;
                    if (ringCount < maxEntries) ringCount++;
                }
            }
        }

        using (var writer = new StreamWriter(outputPath, false, new UTF8Encoding(false), 65536)) {
            writer.WriteLine("# Studio0808 Guard filtered MalwareBazaar Windows archive");
            writer.WriteLine("# \"sha256_hash\",\"signature\"");
            if (descending || ringCount < maxEntries) {
                for (int i = 0; i < ringCount; i++) {
                    writer.WriteLine(ring[i]);
                }
            } else {
                // Emit newest-first from the circular buffer.
                for (int i = 0; i < ringCount; i++) {
                    int idx = (ringPos - 1 - i + maxEntries) % maxEntries;
                    writer.WriteLine(ring[idx]);
                }
            }
        }

        return new S8MalwareBazaarFilterResult {
            TotalDataRows = totalDataRows,
            MatchedWindowsRows = matchedRows,
            WrittenRows = ringCount,
            OrderDetected = order
        };
    }
}
'@
}

function Save-MalwareBazaarFullFeed([string]$Url, [string]$Destination, [string]$SecretToRedact, [int]$MaxKeepEntries) {
    $zipTemp = "$Destination.zip"
    $headers = @{}
    if ($SecretToRedact) { $headers['Auth-Key'] = $SecretToRedact }
    try {
        for ($attempt = 1; $attempt -le 3; $attempt++) {
            try {
                $iwrParams = @{
                    Uri                = $Url
                    OutFile            = $zipTemp
                    Headers            = $headers
                    UseBasicParsing    = $true
                    TimeoutSec         = 300
                    UserAgent          = 's8guard-signature-factory'
                    MaximumRedirection = 3
                }
                if ($PSVersionTable.PSVersion.Major -ge 7) {
                    $iwrParams['HttpVersion'] = [Version]'1.1'
                }
                Invoke-WebRequest @iwrParams
                break
            } catch {
                $msg = "$_"
                if ($SecretToRedact) { $msg = $msg.Replace($SecretToRedact, '<REDACTED>') }
                if ($attempt -eq 3 -and (Get-Command curl.exe -ErrorAction SilentlyContinue)) {
                    $curlHeader = if ($SecretToRedact) { @('-H', "Auth-Key: $SecretToRedact") } else { @() }
                    & curl.exe --silent --show-error --fail --location --http1.1 --max-redirs 3 --max-time 300 --retry 2 --retry-delay 5 -A 's8guard-signature-factory' @curlHeader -o $zipTemp $Url
                    if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $zipTemp -PathType Leaf) -and (Get-Item -LiteralPath $zipTemp).Length -gt 0) {
                        break
                    }
                }
                if ($attempt -eq 3) { throw "Failed to download MalwareBazaar full archive after 3 attempts: $msg" }
                Start-Sleep -Seconds (10 * $attempt)
            }
        }

        $zipSize = (Get-Item -LiteralPath $zipTemp).Length
        if ($zipSize -le 0) { throw "MalwareBazaar full archive is empty." }
        if ($zipSize -gt $MaxFullArchiveBytes) { throw "MalwareBazaar full archive is $zipSize bytes (> $MaxFullArchiveBytes)." }

        $magicStream = [System.IO.File]::OpenRead($zipTemp)
        try {
            $magic = New-Object byte[] 2
            [void]$magicStream.Read($magic, 0, 2)
        } finally {
            $magicStream.Dispose()
        }
        if ($magic[0] -ne 0x50 -or $magic[1] -ne 0x4B) {
            throw "MalwareBazaar full archive is not a valid ZIP file."
        }

        Ensure-MalwareBazaarFilterType
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($zipTemp)
        try {
            $entry = $zip.Entries | Where-Object {
                $_.FullName -notmatch '[\\/]' -and $_.Name -match '\.(csv|txt)$'
            } | Select-Object -First 1
            if (-not $entry) { throw "MalwareBazaar full archive contains no top-level .csv/.txt member." }
            $entryStream = $entry.Open()
            try {
                $stats = [S8MalwareBazaarFilter]::FilterStream($entryStream, $Destination, $MaxKeepEntries)
            } finally {
                $entryStream.Dispose()
            }
        } finally {
            $zip.Dispose()
        }

        $outSize = (Get-Item -LiteralPath $Destination).Length
        if ($outSize -gt $MaxFeedBytes) {
            throw "Filtered MalwareBazaar full feed is $outSize bytes (> $MaxFeedBytes)."
        }
        Write-Host ("MalwareBazaar full.csv.zip streamed: zip={0:N1} MiB scanned={1} win_matched={2} kept={3} order={4}" -f `
            ($zipSize / 1MB), $stats.TotalDataRows, $stats.MatchedWindowsRows, $stats.WrittenRows, $stats.OrderDetected)
    } finally {
        if (Test-Path -LiteralPath $zipTemp) {
            Remove-Item -LiteralPath $zipTemp -Force -ErrorAction SilentlyContinue
        }
    }
}

# ---------------------------------------------------------------------------
$OutDir = Resolve-RepoPath $OutDir
$WorkDir = Join-Path $OutDir 'work'
$FeedDir = Join-Path $WorkDir 'feeds'
$KeyDir = Join-Path $WorkDir 'keys'
$BundleDir = Join-Path $OutDir 'bundle'
$VerifyDataDir = Join-Path $OutDir 'verify-data'
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
Reset-Dir $WorkDir
Reset-Dir $BundleDir
Reset-Dir $VerifyDataDir
New-Item -ItemType Directory -Path $FeedDir -Force | Out-Null

if (-not $DbVersion) {
    # 12-digit Taiwan Time (UTC+8) yyyyMMddHHmm: intuitive local timestamp,
    # strictly increasing across scheduled and manual runs, and strictly greater
    # than earlier UTC-based versions (preserves Anti-Rollback monotonicity).
    $DbVersion = [DateTimeOffset]::UtcNow.ToOffset([TimeSpan]::FromHours(8)).ToString('yyyyMMddHHmm')
}

# --- 0. Locate / build the CLI ------------------------------------------------
Write-Step "Preparing s8guard-cli"
if ($CliPath) {
    $script:Cli = Resolve-RepoPath $CliPath
} else {
    $targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $RepoRoot 'target' }
    $exeName = if ($env:OS -eq 'Windows_NT') { 's8guard-cli.exe' } else { 's8guard-cli' }
    $script:Cli = Join-Path (Join-Path $targetDir 'release') $exeName
    if (-not $SkipBuild) {
        & cargo build --release --locked -p s8guard-cli --manifest-path (Join-Path $RepoRoot 'Cargo.toml')
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
    }
}
if (-not (Test-Path -LiteralPath $script:Cli -PathType Leaf)) { throw "s8guard-cli not found at $script:Cli" }
Write-Host "CLI: $script:Cli"

# --- 1. Feeds -----------------------------------------------------------------
$mbFeed = Join-Path $FeedDir 'malwarebazaar_recent.csv'
$mbFullFeed = Join-Path $FeedDir 'malwarebazaar_full_win.csv'
$hasMbFullFeed = $false
$tfFeed = Join-Path $FeedDir 'threatfox_recent.csv'
$hashLists = @(Join-Path $RepoRoot 'rules/curated_hashes.txt')
if ($OfflineFixture) {
    $fixtureDir = Resolve-RepoPath $OfflineFixture
    Write-Step "Using OFFLINE fixture feeds from $fixtureDir (no network access)"
    Copy-Item -LiteralPath (Join-Path $fixtureDir 'malwarebazaar_recent.csv') -Destination $mbFeed
    Copy-Item -LiteralPath (Join-Path $fixtureDir 'threatfox_recent.csv') -Destination $tfFeed
    $fixtureCurated = Join-Path $fixtureDir 'curated_hashes.txt'
    if (Test-Path -LiteralPath $fixtureCurated) { $hashLists += $fixtureCurated }
} else {
    Write-Step "Downloading abuse.ch v2 authenticated threat feeds (MalwareBazaar recent + full Windows archive + ThreatFox)"
    $authKey = if ($env:ABUSECH_AUTH_KEY) { $env:ABUSECH_AUTH_KEY.Trim() } else { '' }
    if (-not $authKey) {
        throw "ABUSECH_AUTH_KEY is required for abuse.ch v2 file exports (since Oct 2026). Register a free key at https://auth.abuse.ch/ and set the ABUSECH_AUTH_KEY secret."
    }
    if ($authKey -notmatch '^[A-Za-z0-9._\-]{16,128}$') {
        throw "ABUSECH_AUTH_KEY has an unexpected format (expected 16..128 URL-safe characters)."
    }
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $mbUrl = "https://mb-api.abuse.ch/v2/files/exports/$authKey/$MalwareBazaarExportFile"
    $mbFullUrl = "https://mb-api.abuse.ch/v2/files/exports/$authKey/$MalwareBazaarFullExportFile"
    $tfUrl = "https://threatfox-api.abuse.ch/v2/files/exports/$authKey/$ThreatFoxExportFile"
    $hasPrev = $PreviousHashes -and (Test-Path -LiteralPath $PreviousHashes -PathType Leaf)
    $liveFeedsSucceeded = 0

    try {
        Save-Feed $mbUrl $mbFeed "MalwareBazaar ($MalwareBazaarExportFile)" $authKey
        $liveFeedsSucceeded++
    } catch {
        if ($hasPrev) {
            Write-Warning "MalwareBazaar recent download failed transiently ($_); carrying forward hashes from PreviousHashes."
            Set-Content -LiteralPath $mbFeed -Value "# MalwareBazaar recent skipped after transient error; previous hashes carried forward" -Encoding UTF8
        } else {
            throw
        }
    }

    if (-not $SkipMalwareBazaarFull -and $MaxMalwareBazaarFullEntries -gt 0) {
        try {
            Save-MalwareBazaarFullFeed $mbFullUrl $mbFullFeed $authKey $MaxMalwareBazaarFullEntries
            $hasMbFullFeed = $true
            $liveFeedsSucceeded++
        } catch {
            Write-Warning "MalwareBazaar full archive failed transiently ($_); continuing with recent + ThreatFox + PreviousHashes."
        }
    }

    try {
        Save-Feed $tfUrl $tfFeed "ThreatFox ($ThreatFoxExportFile)" $authKey
        $liveFeedsSucceeded++
    } catch {
        if ($hasPrev) {
            Write-Warning "ThreatFox download failed transiently ($_); carrying forward hashes from PreviousHashes."
            Set-Content -LiteralPath $tfFeed -Value "# ThreatFox skipped after transient error; previous hashes carried forward" -Encoding UTF8
        } else {
            throw
        }
    }

    if ($liveFeedsSucceeded -eq 0 -and -not $hasPrev) {
        throw "All threat feeds failed and no PreviousHashes carry-forward is available (fail-closed)."
    }
}

# --- 2. Aggregate + false-positive filtering ----------------------------------
Write-Step "Aggregating feeds (0-byte digest, allowlist and benign-corpus filtering)"
$windir = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
$defaultBenign = @(
    (Join-Path $windir 'System32\notepad.exe'),
    (Join-Path $windir 'System32\cmd.exe'),
    (Join-Path $windir 'System32\WindowsPowerShell\v1.0\powershell.exe'),
    (Join-Path $windir 'System32\kernel32.dll'),
    (Join-Path $windir 'System32\ntdll.dll'),
    (Join-Path $windir 'System32\user32.dll'),
    (Join-Path $windir 'System32\advapi32.dll'),
    (Join-Path $windir 'System32\shell32.dll'),
    (Join-Path $windir 'System32\svchost.exe'),
    (Join-Path $windir 'System32\calc.exe'),
    (Join-Path $windir 'System32\mspaint.exe'),
    (Join-Path $windir 'System32\regedit.exe'),
    (Join-Path $windir 'System32\taskmgr.exe'),
    (Join-Path $windir 'System32\msiexec.exe'),
    (Join-Path $windir 'System32\conhost.exe'),
    (Join-Path $windir 'System32\rundll32.exe'),
    (Join-Path $windir 'System32\drivers\etc\hosts'),
    (Join-Path $windir 'explorer.exe'),
    $script:Cli
)
$benignCorpus = @($defaultBenign + $BenignFiles | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -Unique)

$hashesFile = Join-Path $WorkDir 'aggregated_hashes.txt'
$aggArgs = @('sig', 'aggregate',
    '--malwarebazaar', $mbFeed)
if ($hasMbFullFeed -and (Test-Path -LiteralPath $mbFullFeed -PathType Leaf)) {
    $aggArgs += @('--malwarebazaar', $mbFullFeed)
}
$aggArgs += @(
    '--threatfox', $tfFeed,
    '--allowlist', (Join-Path $RepoRoot 'rules/allowlist_hashes.txt'),
    '--min-threatfox-confidence', "$MinThreatFoxConfidence",
    '--min-entries', "$MinEntries",
    '--max-entries', "$MaxEntries",
    '--out', $hashesFile, '--json')
foreach ($list in $hashLists) { $aggArgs += @('--hash-list', $list) }
if ($PreviousHashes) {
    $prev = Resolve-RepoPath $PreviousHashes
    if (Test-Path -LiteralPath $prev -PathType Leaf) {
        $aggArgs += @('--previous', $prev)
        Write-Host "Carrying forward previous release list: $prev"
    } else {
        Write-Warning "Previous hashes file '$prev' not found; continuing without carry-forward."
    }
}
foreach ($file in $benignCorpus) { $aggArgs += @('--benign-file', $file) }

$aggregate = (Invoke-Cli $aggArgs).Stdout | ConvertFrom-Json
$aggregate | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $OutDir 'aggregate-report.json') -Encoding UTF8
Write-Host ("candidates={0} written={1} dropped_empty={2} dropped_allowlist={3} dropped_benign={4}" -f `
    $aggregate.candidates, $aggregate.written, $aggregate.dropped_protected_empty_file, `
    $aggregate.dropped_allowlist, $aggregate.dropped_benign_corpus)

# Independent belt-and-braces assertion on the exact bytes about to be signed.
if ((Get-Content -LiteralPath $hashesFile -Raw).ToLowerInvariant().Contains($EmptyFileSha256)) {
    throw "FATAL: the 0-byte empty-file SHA-256 reached the aggregated list. Aborting before signing."
}

# --- 3. Sign ------------------------------------------------------------------
Write-Step "Packing and signing signature bundle v$DbVersion"
$dryRun = $false
if ($SigningKey) {
    $SigningKey = Resolve-RepoPath $SigningKey
} else {
    $dryRun = $true
    Write-Warning "No -SigningKey supplied: generating an EPHEMERAL key pair (dry run, not trusted by official clients)."
    $keygen = (Invoke-Cli @('sig', 'keygen', '--out-dir', $KeyDir, '--json')).Stdout | ConvertFrom-Json
    $SigningKey = $keygen.secret_key_path
    if (-not $PublicKey) { $PublicKey = $keygen.public_key_path }
}

$pack = (Invoke-Cli @('sig', 'pack',
        '--hashes', $hashesFile,
        '--yara-dir', (Join-Path $RepoRoot 'rules/core'),
        '--whitelist', (Join-Path $RepoRoot 'rules/allowlist_hashes.txt'),
        '--db-version', $DbVersion,
        '--signing-key', $SigningKey,
        '--out-dir', $BundleDir,
        '--bundle-url-base', $BundleUrlBase,
        '--release-notes', "Automated signature build $DbVersion ($($aggregate.written) hashes)",
        '--json')).Stdout | ConvertFrom-Json
Copy-Item -LiteralPath $hashesFile -Destination (Join-Path $BundleDir 'aggregated_hashes.txt')
Write-Host ("bundle={0} sha256={1} hashes={2} yara_files={3} killswitch={4}" -f `
    $pack.bundle_path, $pack.bundle_sha256, $pack.hash_count, $pack.yara_file_count, $pack.whitelist_count)

# --- 4. Verify like a client ----------------------------------------------------
Write-Step "Verifying the signed bundle with update --from-dir"
$updateArgs = @('--data-dir', $VerifyDataDir, 'update', '--from-dir', $BundleDir, '--offline', '--json')
if ($PublicKey) {
    $updateArgs += @('--public-key', $PublicKey)
} else {
    Write-Host "No -PublicKey supplied: verifying against the client's built-in official key."
}
$update = (Invoke-Cli $updateArgs).Stdout | ConvertFrom-Json
if ([uint64]$update.new_db_version -ne [uint64]$DbVersion) {
    throw "Imported db_version $($update.new_db_version) does not match $DbVersion."
}
Write-Host ("Verified import: db_version={0} hashes_loaded={1} yara_rules_loaded={2} killswitch={3}" -f `
    $update.new_db_version, $update.hashes_loaded, $update.yara_rules_loaded, $update.killswitch_loaded)

# --- 5. False-positive gate -----------------------------------------------------
Write-Step "False-positive gate: scanning benign system files with the new signatures"
$gateDir = Join-Path $WorkDir 'fp-gate'
New-Item -ItemType Directory -Path $gateDir -Force | Out-Null
$zeroByte = Join-Path $gateDir 'zero_byte.txt'
[System.IO.File]::WriteAllBytes($zeroByte, [byte[]]@())

$gateTargets = @($benignCorpus + @($zeroByte))
$failures = @()
$gateResults = @()
foreach ($target in $gateTargets) {
    $scan = (Invoke-Cli @('--data-dir', $VerifyDataDir, 'scan', $target, '--offline', '--json')).Stdout | ConvertFrom-Json
    $verdict = Get-Verdict $scan
    $gateResults += [pscustomobject]@{ path = $target; verdict = $verdict }
    Write-Host ("  {0,-60} {1}" -f $target, $verdict)
    if ($verdict -match 'Malicious|Suspicious') { $failures += "$target => $verdict" }
}
# The persisted signature directory (rules.yar + SQLite) must never detect itself.
$dirScan = (Invoke-Cli @('--data-dir', $VerifyDataDir, 'scan', $VerifyDataDir, '--offline', '--json')).Stdout | ConvertFrom-Json
Write-Host ("  {0,-60} threats={1} suspicious={2}" -f $VerifyDataDir, $dirScan.summary.threats_found, $dirScan.summary.suspicious_found)
if ($dirScan.summary.threats_found -ne 0 -or $dirScan.summary.suspicious_found -ne 0) {
    $failures += "$VerifyDataDir => self-detection of persisted signatures"
}

if ($failures.Count -gt 0) {
    $failures | ForEach-Object { Write-Host "FALSE POSITIVE: $_" -ForegroundColor Red }
    throw "False-positive gate FAILED ($($failures.Count) detection(s) on benign files). Nothing may be published."
}

$summary = [ordered]@{
    db_version          = $DbVersion
    dry_run             = $dryRun
    offline_fixture     = [bool]$OfflineFixture
    hashes_written      = $aggregate.written
    yara_file_count     = $pack.yara_file_count
    yara_rules_loaded   = $update.yara_rules_loaded
    dropped_empty_file  = $aggregate.dropped_protected_empty_file
    dropped_allowlist   = $aggregate.dropped_allowlist
    dropped_benign      = $aggregate.dropped_benign_corpus
    bundle_sha256       = $pack.bundle_sha256
    bundle_dir          = $BundleDir
    fp_gate_targets     = $gateResults
    fp_gate_passed      = $true
}
$summary | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $OutDir 'factory-summary.json') -Encoding UTF8

Write-Step "Signature factory PASSED: v$DbVersion, $($aggregate.written) hashes, $($update.yara_rules_loaded) YARA-X rules, 0 false positives"
Write-Host "Publishable files: $BundleDir"
