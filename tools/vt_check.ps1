# vt_check.ps1 -- VirusTotal SHA256 reputation lookup for doze_sec Section 18j
#
# Invoked by doze_sec.bat / doze_sec_noAdmin.bat when -vt is passed.
# Reads the VT API key from $env:USERPROFILE\.vt_token (single line).
# Hashes a small priority candidate set on disk and queries
# https://www.virustotal.com/api/v3/files/{sha256} for each.
# Writes findings to stdout (the .bat captures into the report).
# Writes "$env:TEMP\dz_iochit_18j.txt" if any file is flagged so the .bat
# can increment IOC_HITS.
#
# IMPORTANT: this script computes SHA256 hashes of files ALREADY on disk
# and submits only the hash to the VT API. It does NOT upload file
# contents and does NOT download any payloads.
#
# Free-tier VT API limits: 4 lookups/min, 500/day, 15.5K/month. Sleep 16s
# between calls to stay under the per-minute cap.
#
# WHAT WAS NOT LOOKED UP IS SAID (2026-11-24). It printed "[OK] VirusTotal:
# no malicious matches in N candidate files." when every lookup had failed
# (no network, TLS, a 5xx), and "[INFO] ... skipped" or "[INFO] ... aborted"
# when the key was missing, rejected or rate-limited -- all after the person
# had asked for this check with -vt. Get-VtSummary holds the rule (-SelfTest
# pins it): every candidate answered (a verdict, or VT has never seen it) is
# the [OK]; anything not answered is "[WARNING] VirusTotal check NOT
# performed" with dz_iochit_18j_gap.txt; a hit and a gap are both raised.
#
# Usage: pwsh -NoProfile -ExecutionPolicy Bypass -File vt_check.ps1 [-MaxFiles N]

param(
    [int]$MaxFiles = 20,
    [int]$RecentDriverDays = 30,
    [int]$RecentUserDays = 7,
    [int]$SleepSeconds = 16,
    [int]$TimeoutSeconds = 30,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Continue'

# PURE. $Total candidates; $Mal flagged; $Clean answered clean; $Unknown not
# in VT's corpus (an answer, said); $Failed not answered; $Why the reason
# ('' when nothing failed). Returns @{ Lines; Hit; Gap }.
# Where a path from data points: 'local' (a plain drive-letter path on a
# drive that is on this PC -- the only kind that may be opened), 'remote'
# (a network or device path -- anything that begins \\ and is not a plain
# \\?\C:\ form -- or a drive letter Windows reports as a network drive),
# 'absent' (a drive letter that is not there for THIS token -- a USB stick
# gone, or a user's mapped drive an elevated audit does not see: nothing
# can be opened), or 'odd' (relative, a stream, a wildcard,
# a drive of unknown type). The path came from data
# somebody else can write (a registry value, a task, a process's own report
# of itself, an event). Opening \\host\share\x -- or a path on a mapped
# drive -- makes this audit connect to that computer and offer it the
# signed-in account's credentials, from an elevated process, and breaks
# -readonly's "no network connections". The drive's type is read from the
# table Windows keeps of its drives: no file is opened and nothing is sent.
# Not closed: a link on a local drive that leads to a server. A self-test
# names the drive type in $script:DriveKindProbe (letter -> type word);
# live, Windows is asked.
function Get-PathLocality {
    param([string]$Path)
    $p = [string]$Path
    if ($p -cmatch '\A\\\\\?\\[A-Za-z]:\\') {
        if ($p.Contains('/') -or $p -cmatch '\\\.\.(\\|\z)') { return 'odd' }
        $p = $p.Substring(4)
    }
    $p = $p.Replace('/', '\')
    if ($p -cmatch '\A\\\\' -or $p -cmatch '\A\\\?\?\\UNC\\') { return 'remote' }
    if ($p.Length -lt 3 -or $p.Length -gt 32000) { return 'odd' }
    if ($p -cnotmatch '\A[A-Za-z]:\\') { return 'odd' }
    if ($p.Substring(2) -cmatch '[*?"<>|:\x00-\x1F]') { return 'odd' }
    $k = ''
    try {
        if ($script:DriveKindProbe) { $k = [string](& $script:DriveKindProbe $p.Substring(0, 1)) }
        else { $k = [string]([IO.DriveInfo]$p.Substring(0, 1)).DriveType }
    } catch { $k = '' }
    if ($k -ceq 'Fixed' -or $k -ceq 'Removable' -or $k -ceq 'Ram' -or $k -ceq 'CDRom') { return 'local' }
    if ($k -ceq 'Network') { return 'remote' }
    if ($k -ceq 'NoRootDirectory') { return 'absent' }
    return 'odd'
}

# May this path be opened? Only a 'local' one (Get-PathLocality). A caller
# that opens a \\?\C:\... form opens the same file, on the same drive
# (written with backslashes and no .. in it, which Windows takes as a
# literal name; \\.\C:\ and //?/C:/ are not accepted, because there a ..
# is resolved and can lead off the drive).
function Test-LocalFilePath {
    param([string]$Path)
    return ((Get-PathLocality $Path) -ceq 'local')
}

# Why a folder named by the environment or by a per-user setting is not
# opened by this check: '' when it may be (a plain path on a drive of this
# PC), otherwise the words for the NOT-performed line. A drive letter this
# run cannot see has its own words: it is not a network location. Such a
# value is the account's own setting, and on a work PC a folder kept on a
# server is ordinary: this is a gap in the check, never a finding.
function Get-RootRefusal {
    param([string]$Path)
    # No value at all is the caller's to say; it names no place to open.
    if (-not $Path) { return '' }
    $loc = Get-PathLocality $Path
    if ($loc -ceq 'local') { return '' }
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in ([string]$Path).ToCharArray()) {
        $n = [int]$ch
        if ($n -ge 32 -and $n -le 126) { [void]$sb.Append($ch) } else { [void]$sb.Append('?') }
    }
    $shown = $sb.ToString()
    if ($shown.Length -gt 160) { $shown = $shown.Substring(0, 160) + '...' }
    if ($loc -ceq 'remote') { return ('is set to a network or device location or a mapped drive (' + $shown + '), so it was not opened: opening it would make this audit connect there and offer it this account''s sign-in. On a work PC a folder kept on a server is ordinary; on a home PC nothing sets this by itself') }
    if ($loc -ceq 'absent') { return ('is on a drive letter this run cannot see (' + $shown + '), so it was not opened: a drive that is not plugged in, or one connected only for the signed-in account') }
    return ('is not set to a full folder path on a drive of this PC (' + $shown + '), so it was not opened')
}

function Get-VtSummary {
    param([int]$Total, [int]$Mal, [int]$Clean, [int]$Unknown, [int]$Failed, [string]$Why = '')
    $out = @()
    if ($Mal -gt 0) { $out += "[CRITICAL] VirusTotal: $Mal file(s) flagged as malicious. Quarantine and investigate." }
    if ($Failed -gt 0) {
        $out += ('[WARNING] VirusTotal check NOT performed in full -- ' + $Failed + ' of ' + $Total + ' candidate file(s) were not looked up' + $(if ($Why) { ' (' + $Why + ')' } else { '' }) + ', so a known-bad file among them would go unseen (T1105).')
    }
    if ($Mal -eq 0) {
        if ($Failed -eq 0) { $out += "[OK] VirusTotal: no malicious matches in $Total candidate file(s)$(if ($Unknown) { " ($Unknown not in VirusTotal's corpus)" })." }
        elseif ($Clean + $Unknown -gt 0) { $out += ('[OK] VirusTotal: no malicious matches among the ' + ($Clean + $Unknown) + ' file(s) it answered for.') }
    }
    return @{ Lines = $out; Hit = ($Mal -gt 0); Gap = ($Failed -gt 0) }
}

if ($SelfTest) {
    $fails = 0
    function T { param([string]$N, [bool]$Ok, [string]$Got)
        if ($Ok) { Write-Output "[OK]   $N" } else { Write-Output "[FAIL] $N$(if ($Got) { ": $Got" })"; $script:fails++ }
    }
    $v = Get-VtSummary -Total 5 -Mal 0 -Clean 4 -Unknown 1 -Failed 0
    T 'every candidate answered: the [OK], saying how many VT had never seen' ((-not ($v.Hit -or $v.Gap)) -and ($v.Lines -join ' ') -match '^\[OK\] VirusTotal: no malicious matches in 5 candidate file\(s\) \(1 not in') ($v.Lines -join ' | ')
    $v = Get-VtSummary -Total 5 -Mal 0 -Clean 0 -Unknown 0 -Failed 5 -Why 'no network'
    T 'every lookup failed: a raised gap, never "[OK] no malicious matches in 5" (the defect)' ($v.Gap -and ($v.Lines -join ' ') -notmatch '\[OK\]' -and ($v.Lines -join ' ') -match 'NOT performed in full -- 5 of 5 .*no network') ($v.Lines -join ' | ')
    $v = Get-VtSummary -Total 5 -Mal 1 -Clean 2 -Unknown 0 -Failed 2 -Why '429 rate limit'
    T 'a hit and a gap are both raised' ($v.Hit -and $v.Gap) ($v.Lines -join ' | ')
    $v = Get-VtSummary -Total 5 -Mal 0 -Clean 3 -Unknown 0 -Failed 2
    T 'a partial run says what it covered' ($v.Gap -and ($v.Lines -join ' ') -match 'among the 3 file\(s\) it answered for') ($v.Lines -join ' | ')
    if ($fails) { Write-Output "[FAIL] $fails vt_check self-test expectation(s) unmet"; exit 1 }
    Write-Output '[OK] vt_check self-test: every candidate answered is [OK]; anything not looked up is a raised gap, never an all-clear.'
    exit 0
}
Remove-Item -LiteralPath (Join-Path $env:TEMP 'dz_iochit_18j_gap.txt') -Force -EA SilentlyContinue

# Joined as text: Join-Path asks for the drive, and writes an error for a
# drive letter that is not there before the question below is asked.
$tokenFile = ([string]$env:USERPROFILE).TrimEnd('\') + '\.vt_token'
# -vt asked for this check: no key is a check not performed, raised.
$token = $null
$tokWhy = Get-RootRefusal ([string]$env:USERPROFILE)
if ($tokWhy) {
    '[WARNING] VirusTotal check NOT performed -- this account''s profile folder (USERPROFILE), where the key file .vt_token is kept, ' + $tokWhy + '.'
    New-Item "$env:TEMP\dz_iochit_18j_gap.txt" -Force | Out-Null
    return
}
try { $token = (Get-Content -LiteralPath $tokenFile -Raw -ErrorAction Stop) } catch {}
if ($token) { $token = $token.Trim() }
if (-not $token) {
    '[WARNING] VirusTotal check NOT performed -- %USERPROFILE%\.vt_token is missing, empty or unreadable. Create it with your VT API key (one line, no quotes) to enable this check.'
    New-Item "$env:TEMP\dz_iochit_18j_gap.txt" -Force | Out-Null
    return
}

# Build candidate file list. A folder (or a subfolder of one) that could not
# be listed is said: it was -EA SilentlyContinue, so a denied Downloads read
# as "no candidate files" and printed [OK]. Collected with -ErrorVariable and
# raised as a gap -- except Windows\Temp on a standard-user token, which that
# token can never list: a counted deferral (dz_iochit_18j_deferred.txt).
Remove-Item -LiteralPath (Join-Path $env:TEMP 'dz_iochit_18j_deferred.txt') -Force -EA SilentlyContinue
$isAdmin = $false
try { $isAdmin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.SecurityIdentifier]'S-1-5-32-544') } catch {}
$listGaps = @()
$candidates = New-Object System.Collections.Generic.List[object]
$driverDir = Join-Path $env:SystemRoot 'System32\drivers'
$le = $null
$drvWhy = Get-RootRefusal $driverDir
if ($drvWhy) { $listGaps += ('the drivers folder ' + $drvWhy) }
else {
    Get-ChildItem -LiteralPath $driverDir -Filter *.sys -ErrorAction SilentlyContinue -ErrorVariable le |
        Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-$RecentDriverDays) } |
        ForEach-Object { $candidates.Add($_) }
    foreach ($e in @($le)) { if ($e) { $listGaps += ($driverDir + ': ' + $e.Exception.Message) } }
}
$userDirs = @(
    $env:TEMP,
    (([string]$env:USERPROFILE).TrimEnd('\') + '\Downloads'),
    $(if ($env:LOCALAPPDATA) { (([string]$env:LOCALAPPDATA).TrimEnd('\') + '\Temp') } else { $null }),
    (Join-Path $env:SystemRoot 'Temp')
)
$sysTemp = Join-Path $env:SystemRoot 'Temp'
foreach ($d in @($userDirs | Where-Object { $_ } | Sort-Object -Unique)) {
    $le = $null
    # Each is named by the environment: one that is not on this PC is not walked.
    $dWhy = Get-RootRefusal ([string]$d)
    if ($dWhy) { $listGaps += ('a folder named by this account''s settings ' + $dWhy); continue }
    Get-ChildItem -LiteralPath $d -Recurse -Include '*.exe','*.dll','*.ps1','*.vbs' -ErrorAction SilentlyContinue -ErrorVariable le |
        Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-$RecentUserDays) -and $_.Length -lt 650MB } |
        ForEach-Object { $candidates.Add($_) }
    foreach ($e in @($le)) {
        if (-not $e) { continue }
        # A folder that is not there (no Downloads) is the ordinary answer.
        if ($e.Exception -is [System.Management.Automation.ItemNotFoundException] -and $e.TargetObject -eq $d) { continue }
        if (-not $isAdmin -and $d -eq $sysTemp -and $e.Exception -is [System.UnauthorizedAccessException]) {
            '[DEFERRED - ADMIN REQUIRED] ' + $sysTemp + ' cannot be listed from a standard-user token; its files were not looked up -- re-run as administrator.'
            New-Item "$env:TEMP\dz_iochit_18j_deferred.txt" -Force | Out-Null
            continue
        }
        $listGaps += ([string]$e.TargetObject + ': ' + $e.Exception.Message)
    }
}
if ($listGaps.Count -gt 0) {
    '[WARNING] VirusTotal check NOT performed in full -- ' + $listGaps.Count + ' folder(s) could not be listed, so their files were never candidates: ' + (($listGaps | Select-Object -First 3) -join '; ') + $(if ($listGaps.Count -gt 3) { '; ...' } else { '' })
    New-Item "$env:TEMP\dz_iochit_18j_gap.txt" -Force | Out-Null
}

$candidates = @($candidates | Sort-Object FullName -Unique | Select-Object -First $MaxFiles)
if ($candidates.Count -eq 0) {
    if ($listGaps.Count -eq 0) { '[OK] VT check: no candidate files in priority directories.' }
    return
}

$total = $candidates.Count
$est = [math]::Round(($total * $SleepSeconds) / 60.0, 1)
"[INFO] VT check: $total candidate file(s). Estimated runtime: ~$est min (free-tier rate limit, $SleepSeconds s/file)."

$malCount = 0
$cleanCount = 0
$unknownCount = 0
$failedCount = 0
$failWhy = @()
$idx = 0
$abortReason = $null
foreach ($f in $candidates) {
    $idx++
    $hash = $null
    try {
        $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -EA Stop).Hash.ToLower()
    } catch {
        "  [INFO] $($f.FullName) -- hash failed, not looked up: $($_.Exception.Message)"
        $failedCount++; if ($failWhy -notcontains 'a file could not be hashed') { $failWhy += 'a file could not be hashed' }
        continue
    }

    try {
        $resp = Invoke-WebRequest -Uri "https://www.virustotal.com/api/v3/files/$hash" `
            -Headers @{ 'x-apikey' = $token } `
            -UseBasicParsing `
            -TimeoutSec $TimeoutSeconds `
            -EA Stop
        $stats = ($resp.Content | ConvertFrom-Json).data.attributes.last_analysis_stats
        $mal = [int]$stats.malicious
        $tot = ($stats.PSObject.Properties | ForEach-Object { [int]$_.Value } | Measure-Object -Sum).Sum
        if ($mal -gt 0) {
            "  [CRITICAL] $($f.FullName) -- VT $mal/$tot engines flagged (sha256 $hash)"
            $malCount++
        } else {
            "  [OK] $($f.FullName) -- VT 0/$tot clean"
            $cleanCount++
        }
    } catch {
        $statusCode = $null
        try { $statusCode = [int]$_.Exception.Response.StatusCode } catch {}
        if ($statusCode -eq 404) {
            "  [INFO] $($f.FullName) -- not in VT corpus (sha256 $hash)"
            $unknownCount++
        } elseif ($statusCode -eq 401) {
            "  [INFO] VT API key rejected (HTTP 401) -- check ~/.vt_token contents"
            $abortReason = '401 unauthorized'
            break
        } elseif ($statusCode -eq 429) {
            "  [INFO] VT rate limit exceeded (HTTP 429) -- stopping after $($idx - 1) lookup(s)"
            $abortReason = '429 rate limit'
            break
        } else {
            "  [INFO] VT lookup failed for $($f.FullName) (HTTP $statusCode): $($_.Exception.Message)"
            $failedCount++; if ($failWhy -notcontains 'a lookup failed') { $failWhy += 'a lookup failed' }
        }
    }

    if ($idx -lt $total) { Start-Sleep -Seconds $SleepSeconds }
}

# A run that stopped early (401, 429) did not look up the rest.
if ($abortReason) {
    $failedCount = $total - $cleanCount - $unknownCount - $malCount
    $failWhy += $abortReason
}
$sum = Get-VtSummary -Total $total -Mal $malCount -Clean $cleanCount -Unknown $unknownCount -Failed $failedCount -Why ($failWhy -join '; ')
$sum.Lines
if ($sum.Hit) { New-Item "$env:TEMP\dz_iochit_18j.txt" -Force | Out-Null }
if ($sum.Gap) { New-Item "$env:TEMP\dz_iochit_18j_gap.txt" -Force | Out-Null }
