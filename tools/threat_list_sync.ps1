# threat_list_sync.ps1 -- INIT 10/14 threat-list incremental sync with
# upstream-freshness reporting.
#
# The original inline heredoc in doze_sec.bat did a line-additive merge and
# printed "already up to date" when every remote line was present locally.
# That signal only meant "matches what is currently committed to the repo" --
# it did NOT tell the user whether the upstream CTI itself was stale, nor
# whether the upstream file had been rewritten/reordered in ways the line-
# additive merge couldn't catch.
#
# This helper preserves the safe-by-default additive merge (so manual
# -updateTTP additions and per-row provenance comments are never blown
# away) AND surfaces two new signals:
#
#   1. Upstream freshness -- queries the GitHub commits API for the date
#      of the last commit that touched each file
#      (`/repos/<owner>/<repo>/commits?path=...&per_page=1`). We chose the
#      commits API over `Last-Modified` on raw.githubusercontent.com
#      because Fastly strips Last-Modified at the CDN edge, so the raw URL
#      only ever returns Date/ETag/Cache-Control and no commit time. We
#      parse the API response and report '(upstream YYYY-MM-DD, Nd ago)'
#      per file. If any TTP/IOC file's upstream is older than -StaleDays
#      (default 60), emit a [WARNING].
#
#   2. Upstream-vs-local divergence -- after the additive merge, compute
#      SHA256 of normalized content (trim, drop blanks, drop # comments)
#      for both sides. If they differ, append '(divergent: K local-only
#      lines vs upstream)' so the user can spot rewrites/deletions that
#      the line-additive merge cannot fix automatically.
#
# Usage:
#   pwsh -NoProfile -ExecutionPolicy Bypass -File threat_list_sync.ps1 `
#       -BaseUrl "https://raw.githubusercontent.com/<owner>/<repo>/<ref>/ThreatLists" `
#       -LocalDir "C:\path\to\ThreatLists" `
#       [-StaleDays 60]
#
# The owner/repo/ref are parsed out of -BaseUrl so the helper only needs
# the one URL the bat already has.

[CmdletBinding()]
param(
    [Parameter(Mandatory=$false)] [string]$BaseUrl = '',
    [Parameter(Mandatory=$false)] [string]$LocalDir = '',
    [Parameter(Mandatory=$false)] [int]$StaleDays = 60,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Continue'

# PURE. Whether a DOWNLOADED line may be merged into a local list.
#
# What comes down is input from the network, merged on an ordinary run with no
# person looking at it, and every line is later read by an elevated audit and
# printed into its report. So a line is merged only when it is plain printable
# ASCII of a sane length: no control character (an escape sequence can redraw
# a console, a carriage return can overwrite the line it is printed on), no
# character outside ASCII (a look-alike letter makes an indicator that matches
# nothing, or a name that reads as another), nothing long enough to be a
# payload. The lists this repo ships all pass (lint.yml checks that), so a
# refused line is never routine: it is named in the output (2026-12-24).
function Test-ListLine {
    param([string]$Line)
    $l = [string]$Line
    return ($l.Length -le 400 -and $l -cmatch '\A[\x20-\x7E]*\z')
}

# PURE. The update address must be HTTPS: over plain HTTP anyone on the path
# between this PC and the server can rewrite the lists.
function Test-SyncUrl {
    param([string]$Url)
    return ([string]$Url -cmatch '\Ahttps://[A-Za-z0-9.\-]+(:[0-9]{1,5})?/')
}

# PURE. Whether a GitHub token may be sent with requests under this address.
# Every request this tool makes is under -BaseUrl, or (only when -BaseUrl is a
# raw.githubusercontent.com address) to api.github.com.
function Test-TokenHost {
    param([string]$Url)
    return ([string]$Url -cmatch '\Ahttps://raw\.githubusercontent\.com/')
}

if ($SelfTest) {
    $fails = 0
    function T { param([string]$N, [bool]$Ok, [string]$Got)
        if ($Ok) { Write-Output "[OK]   $N" } else { Write-Output "[FAIL] $N$(if ($Got) { ": $Got" })"; $script:fails++ }
    }
    T 'an ordinary indicator line is merged' ((Test-ListLine '%TEMP%\evil-1_2.dll') -and (Test-ListLine 'HKLM\SOFTWARE\Evil|Val|1') -and (Test-ListLine 'T1055|Defense Evasion|Process Injection|APT0|Sec 4') -and (Test-ListLine '# a comment') -and (Test-ListLine '')) ''
    T 'a line with an escape character is refused' (-not (Test-ListLine ('evil' + [char]27 + '[2J'))) ''
    T 'a line with a carriage return, a tab or a NUL inside is refused' (-not (Test-ListLine ('a' + [char]13 + 'b')) -and -not (Test-ListLine ('a' + [char]9 + 'b')) -and -not (Test-ListLine ('a' + [char]0 + 'b'))) ''
    T 'a line with a character outside ASCII is refused (a look-alike letter, a zero-width space, a right-to-left mark)' (-not (Test-ListLine ('evi' + [char]0x0406 + '.exe')) -and -not (Test-ListLine ('a' + [char]0x200B + 'b')) -and -not (Test-ListLine ('a' + [char]0x202E + 'b')) -and -not (Test-ListLine ('a' + [char]0xFEFF))) ''
    T 'a line of 400 characters is merged, one of 401 is refused' ((Test-ListLine ('a' * 400)) -and -not (Test-ListLine ('a' * 401))) ''
    T 'a line ending in a line feed is refused (\z, not $)' (-not (Test-ListLine ('abc' + [char]10))) ''
    T 'only an HTTPS address is used' ((Test-SyncUrl 'https://raw.githubusercontent.com/o/r/main/ThreatLists') -and -not (Test-SyncUrl 'http://raw.githubusercontent.com/o/r/main/ThreatLists') -and -not (Test-SyncUrl 'HTTPS://x/y') -and -not (Test-SyncUrl 'file://c:/x') -and -not (Test-SyncUrl '\\host\share\x') -and -not (Test-SyncUrl 'https:///x') -and -not (Test-SyncUrl '')) ''
    T 'a GitHub token is sent to GitHub only' ((Test-TokenHost 'https://raw.githubusercontent.com/o/r/main/ThreatLists') -and -not (Test-TokenHost 'https://raw.githubusercontent.com.evil.example/o/r/main') -and -not (Test-TokenHost 'https://evil.example/raw.githubusercontent.com/') -and -not (Test-TokenHost 'http://raw.githubusercontent.com/o/r') -and -not (Test-TokenHost 'https://example.com/lists')) ''
    if ($fails) { Write-Output "[FAIL] $fails threat_list_sync self-test expectation(s) unmet"; exit 1 }
    Write-Output '[OK] threat_list_sync self-test: a downloaded line is merged only when it is plain printable ASCII of a sane length, and only an HTTPS address is used.'
    exit 0
}

if ($BaseUrl -eq '' -or $LocalDir -eq '') {
    Write-Error "threat_list_sync.ps1: -BaseUrl and -LocalDir are required."
    exit 2
}

if (-not (Test-SyncUrl $BaseUrl)) {
    Write-Output '  [INFO] Threat list update NOT performed: the update address is not an https:// address, and the lists are never fetched any other way.'
    exit 2
}

if (-not (Test-Path -LiteralPath $LocalDir)) {
    try { New-Item -ItemType Directory -Path $LocalDir -Force | Out-Null } catch {}
}

# Load GitHub PAT for private-repo access. Priority: env var -> token file.
$token = $env:DOZESEC_TOKEN
if (-not $token) {
    $tf = Join-Path $env:USERPROFILE '.dozesec_token'
    if (Test-Path -LiteralPath $tf) {
        $token = (Get-Content -LiteralPath $tf -Raw -EA SilentlyContinue).Trim()
    }
}
$headers = @{ 'User-Agent' = 'doze_sec' }
# The token is a GitHub credential, so it is sent to GitHub and nowhere else:
# with any other -BaseUrl the requests go out without it.
if ($token -and (Test-TokenHost $BaseUrl)) { $headers['Authorization'] = "Bearer $token" }

$files = @(
    'ioc_processes.txt','ioc_named_pipes.txt','ioc_services.txt',
    'ioc_registry.txt','ioc_file_paths.txt','ioc_scheduled_tasks.txt',
    'ioc_domains.txt','ioc_hashes.txt','ioc_lolbins.txt','ttp_manifest.txt'
)

# Parse the GitHub commits-API endpoint out of -BaseUrl. Expects a URL of
# the form https://raw.githubusercontent.com/<owner>/<repo>/<ref>/<path>.
# If anything looks off, $apiBase stays null and the freshness check is
# silently skipped (the additive merge still runs).
$apiBase = $null
$apiPathPrefix = $null
$m = [regex]::Match($BaseUrl, '^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/[^/]+/(.+)$')
if ($m.Success) {
    $owner = $m.Groups[1].Value
    $repo  = $m.Groups[2].Value
    $apiPathPrefix = $m.Groups[3].Value.TrimEnd('/')
    $apiBase = "https://api.github.com/repos/$owner/$repo/commits"
}

# One-shot lookup of "when was this path last committed?" via the GitHub
# commits API. Returns $null if the API call fails for any reason -- the
# caller should treat $null as "no signal available, fall back to silent".
function Get-UpstreamCommitDate {
    param([string]$RelPath)
    if (-not $apiBase) { return $null }
    $u = $apiBase + '?path=' + [System.Uri]::EscapeDataString("$apiPathPrefix/$RelPath") + '&per_page=1'
    try {
        $resp = Invoke-WebRequest $u -UseBasicParsing -TimeoutSec 10 -Headers $headers -EA Stop
        $arr = ConvertFrom-Json $resp.Content
        if ($arr -and $arr.Count -gt 0) {
            return [DateTime]::Parse($arr[0].commit.committer.date)
        }
    } catch {}
    return $null
}

# SHA256 of content after normalization: trim each line, drop blanks, drop
# `#` comment lines, rejoin. Identical normalized content => identical hash.
function Get-NormalizedHash {
    param([string]$Content)
    if ($null -eq $Content -or $Content -eq '') { return '' }
    $norm = (($Content -split "`r?`n") |
        ForEach-Object { $_.Trim() } |
        Where-Object { $_ -and $_ -notmatch '^\s*#' }) -join "`n"
    if ($norm -eq '') { return '' }
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($norm)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','')
    } finally {
        $sha.Dispose()
    }
}

# Same normalization but returns the array of distinct lines, so we can
# count local-only entries when the hashes differ.
function Get-NormalizedLines {
    param([string]$Content)
    if ($null -eq $Content -or $Content -eq '') { return @() }
    return @(($Content -split "`r?`n") |
        ForEach-Object { $_.Trim() } |
        Where-Object { $_ -and $_ -notmatch '^\s*#' })
}

$updated = 0
$skipped = 0
$staleHits = @()

# Refresh / insert a "# Last verified by doze_sec: <date>" header line at the
# top of the file. If the line already exists (any prior run), it's replaced
# in place; otherwise prepended. Also forces LastWriteTime to now so the
# directory listing reflects the last successful verification, not just the
# last content change. Without this, files that have nothing new to merge
# silently retain their original mtime for months -- making them look stale
# even though the audit checks them on every run. (closes #102)
function Update-VerifiedHeader {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $existing = @(Get-Content -LiteralPath $Path -EA SilentlyContinue)
    # The header also carries the first 16 hex of Get-NormalizedHash over the
    # entries, so tools\lint_threat_list_dates.ps1 can tell a content change
    # from a re-verification without git history (a shipped list changed
    # content three times while its date never moved).
    $digest = Get-NormalizedHash -Content (($existing -join "`n"))
    $headerLine = '# Last verified by doze_sec: ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + $(if ($digest) { ' sha256:' + $digest.Substring(0, 16) } else { '' })
    $rewritten = New-Object System.Collections.Generic.List[string]
    $rewritten.Add($headerLine)
    $replaced = $false
    foreach ($l in $existing) {
        if (-not $replaced -and $l -match '^\s*#\s*Last verified by doze_sec\b') {
            $replaced = $true   # drop the old header; the new one is already at position 0
            continue
        }
        $rewritten.Add($l)
    }
    Set-Content -LiteralPath $Path -Value $rewritten -Encoding ASCII
    try { (Get-Item -LiteralPath $Path).LastWriteTime = Get-Date } catch {}
}

$refusedTotal = 0
foreach ($f in $files) {
    $url  = "$BaseUrl/$f"
    $dest = Join-Path $LocalDir $f
    try {
        $remote = Invoke-WebRequest $url -UseBasicParsing -TimeoutSec 10 -Headers $headers -EA Stop

        # Upstream freshness via the GitHub commits API. $null means we
        # couldn't determine the date (API unavailable, URL not parseable
        # as raw.githubusercontent.com, etc.) -- in that case we just
        # silently omit the freshness suffix from this file's status line.
        $lm = Get-UpstreamCommitDate $f
        $ageStr = ''
        $ageDays = $null
        if ($lm) {
            $ageDays = [int]((Get-Date).ToUniversalTime() - $lm.ToUniversalTime()).TotalDays
            $ageStr = ' (upstream ' + $lm.ToString('yyyy-MM-dd') + ', ' + $ageDays + 'd ago)'
        }

        $remoteContent = $remote.Content
        # Lines that are not plain text are dropped BEFORE anything is merged,
        # compared or written (see Test-ListLine), and said below.
        $allRemote = @($remoteContent -split "`r?`n")
        $okRemote = @($allRemote | Where-Object { Test-ListLine $_ })
        $refusedLines = $allRemote.Count - $okRemote.Count
        if ($refusedLines -gt 0) { $remoteContent = ($okRemote -join "`r`n") }
        $remoteLines   = Get-NormalizedLines $remoteContent
        $remoteHash    = Get-NormalizedHash $remoteContent

        if (Test-Path $dest) {
            $existingContent = Get-Content $dest -Raw
            $existing = Get-NormalizedLines $existingContent
            $added = 0
            foreach ($line in $remoteLines) {
                if ($existing -notcontains $line) {
                    Add-Content $dest ("# Added by self-update on " + (Get-Date -Format 'yyyy-MM-dd'))
                    Add-Content $dest $line
                    $added++
                }
            }

            # Compare normalized content of post-merge local vs remote.
            $postMergeContent = Get-Content $dest -Raw
            $localHash        = Get-NormalizedHash $postMergeContent
            $localOnly        = @(Get-NormalizedLines $postMergeContent | Where-Object { $remoteLines -notcontains $_ })

            $divergentStr = ''
            if ($remoteHash -ne $localHash -and $localOnly.Count -gt 0) {
                $divergentStr = ' (divergent: ' + $localOnly.Count + ' local-only line(s) vs upstream)'
            }

            if ($added -gt 0) {
                Write-Output ('  [OK] ' + $f + ': ' + $added + ' new entries merged' + $ageStr + $divergentStr)
                $updated++
            } else {
                Write-Output ('  [OK] ' + $f + ': already up to date' + $ageStr + $divergentStr)
                $skipped++
            }
        } else {
            [System.IO.File]::WriteAllText($dest, $remoteContent, (New-Object System.Text.UTF8Encoding $false))
            Write-Output ('  [OK] ' + $f + ': downloaded (new file)' + $ageStr)
            $updated++
        }

        if ($refusedLines -gt 0) {
            Write-Output ('  [INFO] ' + $f + ': ' + $refusedLines + ' downloaded line(s) NOT merged -- not plain printable text (a control character, a character outside ASCII, or over 400 characters). The lists this tool ships hold none, so read the upstream file by hand before trusting it.')
            $refusedTotal += $refusedLines
        }

        # Refresh the "# Last verified" header and touch mtime, regardless of
        # whether content changed -- this is the signal that the audit DID
        # check this file in the current run. (closes #102)
        Update-VerifiedHeader $dest

        # Track files whose upstream is older than the staleness threshold.
        if ($null -ne $ageDays -and $ageDays -gt $StaleDays) {
            $staleHits += [PSCustomObject]@{ File = $f; Days = $ageDays; UpstreamDate = $lm }
        }
    } catch {
        Write-Output ('  [INFO] ' + $f + ': not available at remote URL')
        $skipped++
        # Don't touch mtime / header when the remote fetch failed -- we don't
        # want to claim "verified" if we couldn't compare against upstream.
    }
}

Write-Output ("  Summary: " + $updated + " files updated, " + $skipped + " unchanged/unavailable" + $(if ($refusedTotal -gt 0) { ", " + $refusedTotal + " downloaded line(s) not merged" } else { "" }))

if ($staleHits.Count -gt 0) {
    Write-Output ''
    Write-Output ("[WARNING] " + $staleHits.Count + " threat-list file(s) have upstream older than " + $StaleDays + " days:")
    foreach ($h in $staleHits) {
        Write-Output ('    - ' + $h.File + ': last upstream commit ' + $h.UpstreamDate.ToString('yyyy-MM-dd') + ' (' + $h.Days + 'd ago)')
    }
    Write-Output "[WARNING] CTI signal may be stale. Re-run with -updateTTP and push the regenerated files."
}
