# ttp_merge.ps1 -- Process a sanitized CTI TTP feed into detection blocks,
# IOC-file merges, and ttp_manifest.txt rows. Invoked by doze_sec.bat from
# the -updateTTP / -importTTP handler.
#
# The previous inline-bat implementation handled three things in two nested
# CMD `for /f` loops with `if !errorlevel!` checks inside multiple levels of
# parenthesized blocks. That worked for the original three Detection_Method
# branches but reliably broke when extended -- CMDs block-boundary scanner
# counts every paren in a for-body (including those in echo args), errorlevel
# propagation through delayed-expansion-vs-immediate-expansion is fragile,
# and findstr inside the loop emits stray "system cannot find" errors as
# soon as a fourth merge branch is added. PR #80 fixed the most user-visible
# crash via paren-escaping, but the loop is still the wrong tool for the job.
# This helper replaces it with one PowerShell pass.
#
# What it does:
#   1. Read TTP_OUTPUT (pipe-delimited, 6 fields per row, already sanitized
#      by the CMD-side PS one-liner against shell metacharacters and the
#      Detection_Method allowlist).
#   2. For each row, emit a detection command into BlocksFile (append) using
#      the same template the inline bat used. Detection_Method routing:
#        registry key   -> reg query
#        event ID       -> wevtutil qe Security
#        process name   -> Get-CimInstance Win32_Process via PSRUN
#        file path      -> if exist
#        named pipe     -> Get-ChildItem \\.\pipe\ via PSRUN
#        wmi query      -> Get-CimInstance -Query via PSRUN
#   3. Merge new IOC values into the appropriate ThreatLists/ioc_*.txt file
#      (skip if the literal value already appears). Mapping (closes #78):
#        process name   -> ioc_processes.txt
#        named pipe     -> ioc_named_pipes.txt
#        file path      -> ioc_file_paths.txt
#        registry key   -> ioc_registry.txt    (NEW)
#        event ID, wmi query -> no IOC file (inline-only)
#   4. Append a row to ttp_manifest.txt for each unique MITRE_ID not already
#      present (closes #79). The CTI schema has no Tactic column, so we
#      write "CTI-AUTO" in the tactic slot; the MITRE_ID itself is enough
#      for analysts to look up the real tactic.
#
# Usage:
#   pwsh -NoProfile -ExecutionPolicy Bypass -File ttp_merge.ps1 `
#       -TtpOutput   "<path to sanitized feed>" `
#       -BlocksFile  "<path to ttp_generated_checks.bat>" `
#       -ThreatListsDir "<path to ThreatLists/>"

[CmdletBinding()]
param(
    [string]$TtpOutput = '',
    [string]$BlocksFile = '',
    # Primary write target. doze_sec passes the audit's RUNTIME ThreatLists
    # (C:\SecurityAudit\ThreatLists) here so merges take effect on the next
    # IOC sweep. It deliberately does NOT pass the repo's shipped ThreatLists/
    # -- that baseline is hand-curated and must not be dirtied by runtime
    # appends (curation lives upstream in the threat-intel skill).
    [string]$ThreatListsDir = '',
    # Optional second mirror target (legacy; unused by doze_sec.bat). When set,
    # IOC merges and manifest appends are written here too. Kept for callers
    # that still want to mirror into a second directory.
    [Parameter(Mandatory=$false)] [string]$AdditionalThreatListsDir = '',
    # -VerifyBlocks <ttp_generated_checks.bat> -MarkerFile <file>: reads the
    # generated checks and writes 'ok' to the marker only when every line is
    # one THIS version writes. Section 18 runs the file only then. Nothing
    # else is read or written in this mode.
    [string]$VerifyBlocks = '',
    [string]$MarkerFile = '',
    [switch]$SelfTest
)

$ErrorActionPreference = 'Continue'

$rows = @()
if (-not $SelfTest -and -not $VerifyBlocks) {
    if (-not $TtpOutput -or -not (Test-Path -LiteralPath $TtpOutput)) {
        Write-Error "ttp_merge.ps1: TTP feed not found: $TtpOutput"
        exit 2
    }
    $rows = @(Get-Content -LiteralPath $TtpOutput -EA SilentlyContinue |
        Where-Object { $_ -and $_.Trim() -ne '' })
    if ($rows.Count -eq 0) {
        Write-Output "  [INFO] No TTP rows to merge."
        exit 0
    }
}

$today = Get-Date -Format 'ddd MM/dd/yyyy'

# Build the list of directories to mirror IOC and manifest writes into.
# Primary (always): $ThreatListsDir (typically the repo's ThreatLists/, so
# changes are committable). Optional: $AdditionalThreatListsDir (typically
# the audit's runtime ThreatLists/, so new IOCs take effect on the next
# audit immediately).
$writeDirs = New-Object System.Collections.Generic.List[string]
if ($ThreatListsDir) { $writeDirs.Add($ThreatListsDir) }
if ($AdditionalThreatListsDir -and $AdditionalThreatListsDir -ne $ThreatListsDir) {
    if (Test-Path -LiteralPath $AdditionalThreatListsDir) {
        $writeDirs.Add($AdditionalThreatListsDir)
    } else {
        Write-Output ("  [INFO] AdditionalThreatListsDir not found, skipping mirror: " + $AdditionalThreatListsDir)
    }
}

# --- Detection-block emitter --------------------------------------------------
# Each branch builds the literal bat lines that get appended to BlocksFile.
# Output strings use the same shapes the inline-bat handlers used in
# doze_sec.bat lines 454-488, so existing TTP_BLOCKS files stay compatible.

# Detection-block templates. Note on `^|` and bare `|`:
#   - `event ID` runs `wevtutil ... | findstr ...` directly; the `|` IS a
#     real pipe operator -- bare.
#   - `process name`, `named pipe`, `wmi query` build a PowerShell command
#     via `echo X > "%PSRUN%"`. The `|` characters in X are PART OF the
#     PowerShell pipeline string and must reach the file as literal `|`.
#     When CMD later executes the generated bat line `echo X | Y > Z`,
#     a bare `|` is interpreted as a CMD pipe and CMD tries to run `Y`
#     as a command -- so we emit `^|` (CMD escape-pipe = literal `|` in
#     the echo argument) so the literal pipe ends up inside %PSRUN%.

# THE BLOCKS NOW CALL tools\ttp_detect.ps1 (2026-11-24). Each one used to be a
# cmd or PowerShell one-liner that printed "[OK] <name> check clear." when its
# query FAILED (-EA SilentlyContinue, if exist on a folder that refused us),
# printed no verdict at all for registry keys, event IDs and processes, and
# raised nothing even on a hit: the generated file cannot reach the parent
# bat's :dz_finding. ttp_detect asks with -ErrorAction Stop, says hit / clear /
# not performed / deferred, and appends a ledger row to dz_ttpauto_rows.txt,
# which the bat raises after `call "%TTP_BLOCKS%"` returns.
#
# Only the VALUE is sanitized upstream (the bat's sanitizer); the ID, name,
# actor and severity are pasted into a bat line here, so they are reduced to
# a safe alphabet first: a quote, %, ! or & in a CTI name would otherwise
# break or inject into the generated file.

function ConvertTo-BlockField {
    param([string]$s, [int]$Max = 120)
    $t = ([string]$s) -creplace '[^A-Za-z0-9 ._:/+\-]', '_'
    # No leading hyphen: powershell -File reads -Name "-x" as a parameter
    # called x, and the check then dies with no row.
    $t = $t.Trim().TrimStart('-', ' ')
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) }
    return $t
}

# PURE. Whether a feed VALUE may be pasted between double quotes on a bat line.
#
# The bat's own sanitizer runs before this file, and it is a list of bad
# characters. This file is what WRITES the line, so it decides for itself, and
# the other way round: printable ASCII only, and none of the characters cmd or
# PowerShell acts on. The list is the bat's (as character codes, so no quoting
# is needed here) plus one it does not hold: 33, the exclamation mark. The bat
# runs with delayed expansion on, where !NAME! is expanded even between
# quotes; cmd has no reliable way to write a literal one there, so the row is
# refused. A percent sign is not refused -- %TEMP%\x is an ordinary indicator
# -- and Get-DetectionBlock writes it doubled (see there).
$script:BlockValueBad = [char[]]@(34, 39, 96, 36, 59, 124, 38, 60, 62, 40, 41, 123, 125, 94, 33)
function Test-BlockValue {
    param([string]$Value)
    $v = [string]$Value
    if ($v.Length -eq 0 -or $v.Length -gt 260) { return $false }
    if ($v -cnotmatch '\A[\x20-\x7E]+\z') { return $false }
    if ($v.IndexOfAny($script:BlockValueBad) -ge 0) { return $false }
    # A value that starts with a hyphen is read by powershell -File as a
    # PARAMETER of the check, not as its value. One that is only backslashes
    # and spaces is empty once the trailing backslash is dropped.
    if ($v.TrimStart(' ').StartsWith('-', [StringComparison]::Ordinal)) { return $false }
    if ($v.Trim(' ', '\').Length -eq 0) { return $false }
    return $true
}

# PURE. Whether a feed's "file path" value names a place on a drive of this
# PC: a drive letter, or a variable Windows fills in. Any other form (a
# network path, a device path, a relative one) is never opened by the audit,
# so merged into the list it would be a gap on every run.
function Test-FilePathValue {
    param([string]$Value)
    return ([string]$Value -cmatch '\A([A-Za-z]:\\|%[A-Za-z0-9_()]{1,40}%\\)')
}

function Get-DetectionBlock {
    param([string]$Id, [string]$Name, [string]$Method, [string]$Value,
          [string]$Severity, [string]$Actor)
    $m = $Method.Trim().ToLower()
    if (@('registry key', 'event id', 'process name', 'file path', 'named pipe', 'wmi query') -notcontains $m) { return @() }
    if (-not (Test-BlockValue $Value)) { return @() }
    if ($m -eq 'file path' -and -not (Test-FilePathValue $Value)) { return @() }
    $id = ConvertTo-BlockField $Id 40
    $nm = ConvertTo-BlockField $Name
    $ac = ConvertTo-BlockField $Actor
    $sev = if ($Severity -match '^(?i)\s*critical\s*$') { 'CRITICAL' } else { 'WARNING' }
    # A value ending in '\' would end the line as \" -- which PowerShell reads
    # as a literal quote, swallowing every argument after it (Severity, Name,
    # RowsFile) so a hit or gap would reach no ledger row. A trailing
    # backslash means nothing for a key or a path, so it is dropped.
    $Value = ([string]$Value).TrimEnd('\')
    # A batch file reads %% as one literal percent sign, so cmd expands no
    # variable the FEED named. It must not: %CMDCMDLINE:~n,1% yields whatever
    # character sits at n in the command line that started cmd -- a quote, an
    # ampersand, a pipe -- which ends the quoted value and starts a command, in
    # an elevated batch file. tools\ttp_detect.ps1 expands %TEMP% and its like
    # itself, as plain text, after the line has been parsed (2026-12-24).
    $Value = $Value.Replace('%', '%%')
    return @(
        "echo --- [CTI-AUTO][$id] $nm - $ac --->> `"%REPORT%`"",
        "`"%PWSH%`" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"%SCRIPT_DIR%tools\ttp_detect.ps1`" -Method `"$m`" -Value `"$Value`" -Severity $sev -Id `"$id`" -Name `"$nm`" -RowsFile `"%TEMP%\dz_ttpauto_rows.txt`">> `"%REPORT%`" 2>&1"
    )
}

# PURE. '' when every line of a generated checks file is one this version
# writes; else the reason, naming the first line that is not.
#
# Section 18 CALLS that file, elevated, on every audit, and -updateTTP only
# ever appends to it. So a line written by an earlier version stays: the
# one-liners that printed "check clear." over a failed query, and (until
# 2026-12-24) a value with a single percent sign, which cmd expands. The file
# that RUNS a generated line checks it, default-deny: the shapes below are
# the whole list, and a file holding anything else is not run.
$script:BlockFieldRx = '(?:[A-Za-z0-9._:/+][A-Za-z0-9 ._:/+\-]*)?'
$script:BlockCallRx = '\A"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\\ttp_detect\.ps1" -Method "(registry key|event id|process name|file path|named pipe|wmi query)" -Value "([^"]*)" -Severity (CRITICAL|WARNING) -Id "' + $script:BlockFieldRx + '" -Name "' + $script:BlockFieldRx + '" -RowsFile "%TEMP%\\dz_ttpauto_rows\.txt">> "%REPORT%" 2>&1\z'
$script:BlockHeadRx = '\Aecho --- \[CTI-AUTO\]\[' + $script:BlockFieldRx + '\] ' + $script:BlockFieldRx + ' - ' + $script:BlockFieldRx + ' --->> "%REPORT%"\z'
function Get-BlocksFileDefect {
    param([string[]]$Lines)
    $n = 0
    foreach ($raw in @($Lines)) {
        $n++
        $l = ([string]$raw).TrimEnd(' ', "`t", "`r")
        if ($l.Length -eq 0) { continue }
        # The generator's longest line is about 700 characters. cmd cuts a
        # batch line at 8191 and reads what is left as the next line.
        if ($l.Length -gt 2000) { return ("line $n is " + $l.Length + ' characters long, longer than any line this version writes') }
        if ($l -ceq '@echo off') { continue }
        if ($l -ceq 'echo.>> "%REPORT%"') { continue }
        if ($l -ceq 'echo --- [CTI-AUTO] Auto-Generated TTP Checks from SENTINEL-X --->> "%REPORT%"') { continue }
        # A comment the bat wrote: text, the date and the time. Their shape
        # follows the regional format (a day name outside ASCII, which cmd
        # may write as '?', brackets, an apostrophe), so this refuses only
        # what cmd acts on even in a comment: a percent sign, an exclamation
        # mark, a caret, the redirection and command characters, a quote.
        if ($l -cmatch '\A:: [^%!^&|<>"\x00-\x08\x0A-\x1F]*\z') { continue }
        if ($l -cmatch $script:BlockHeadRx) { continue }
        $m = [regex]::Match($l, $script:BlockCallRx)
        if ($m.Success) {
            $v = [string]$m.Groups[2].Value
            if ($v.Replace('%%', '').IndexOf('%') -ge 0) { return ("line $n holds a value with a single percent sign, which cmd expands (written before 2026-12-24)") }
            $plain = $v.Replace('%%', '%')
            if ($v.EndsWith('\', [StringComparison]::Ordinal)) { return ("line $n holds a value that ends in a backslash, which swallows the arguments after it") }
            if (-not (Test-BlockValue $plain)) { return ("line $n holds a value this version would not write") }
            if ([string]$m.Groups[1].Value -ceq 'file path' -and -not (Test-FilePathValue $plain)) { return ("line $n names a file path that is not on a drive of this PC") }
            continue
        }
        if ($l -cmatch 'check clear\.') { return ("line $n is a check written by an older doze_sec, which prints `"check clear.`" when its query fails and raises nothing on a hit") }
        return ("line $n is not a line this version writes")
    }
    return ''
}

# PURE. The file as cmd will read it: byte by byte. ReadAllLines honours a
# byte-order mark, so a UTF-16 file showed this check one harmless comment
# where cmd reads a command on the line after it. One byte is one character
# here (a day name in the PC's own code page stays in a comment), and a NUL
# or a byte-order mark is refused before any line is looked at.
function Get-BlocksBytesDefect {
    param([byte[]]$Bytes)
    $b = @($Bytes)
    if ($b.Count -ge 2 -and (($b[0] -eq 0xFF -and $b[1] -eq 0xFE) -or ($b[0] -eq 0xFE -and $b[1] -eq 0xFF))) { return 'the file starts with a UTF-16 byte-order mark, which cmd does not read the way this check would' }
    if ($b.Count -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) { return 'the file starts with a UTF-8 byte-order mark, which no version of doze_sec writes' }
    $sb = New-Object System.Text.StringBuilder
    foreach ($x in $b) {
        if ($x -eq 0) { return 'the file holds a NUL byte, which no version of doze_sec writes' }
        [void]$sb.Append([char][int]$x)
    }
    return (Get-BlocksFileDefect @($sb.ToString() -split "`n"))
}

function Write-MarkerFile {
    # The marker IS the route to the findings ledger: a failed write turns a
    # real finding into a CLEAN section. Create the directory rather than
    # assume it, and no -EA SilentlyContinue -- a swallowed failure here is how
    # a field test lost its finding. Local to each tool, like Write-Marker.
    param([string]$Path, [string]$Value = 'hit')
    if (-not $Path) { return }
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force -EA SilentlyContinue | Out-Null
    }
    Set-Content -LiteralPath $Path -Value $Value -Encoding ASCII
}

if ($VerifyBlocks) {
    $why = 'the file could not be read'
    try {
        $why = Get-BlocksBytesDefect ([IO.File]::ReadAllBytes($VerifyBlocks))
    } catch { $why = 'the file could not be read: ' + (([string]$_.Exception.Message) -replace '[^\x20-\x7E]', '?') }
    if ($why -eq '') {
        Write-MarkerFile -Path $MarkerFile -Value 'ok'
        exit 0
    }
    Write-MarkerFile -Path $MarkerFile -Value 'stale'
    Write-Output ('[WARNING] Auto-generated CTI checks NOT performed -- ThreatLists\ttp_generated_checks.bat was not run: ' + $why + '. -updateTTP only adds to that file: run doze_sec.bat -resetTTP, then -updateTTP, to replace it.')
    exit 1
}

if ($SelfTest) {
    $fails = 0
    function T { param([string]$N, [bool]$Ok, [string]$Got)
        if ($Ok) { Write-Output "[OK]   $N" } else { Write-Output "[FAIL] $N$(if ($Got) { ": $Got" })"; $script:fails++ }
    }
    foreach ($meth in 'registry key', 'event id', 'process name', 'file path', 'named pipe', 'wmi query') {
        $b = Get-DetectionBlock -Id 'T1055' -Name 'Loader' -Method $meth -Value 'C:\x' -Severity 'CRITICAL' -Actor 'APT0'
        $t = $b -join "`n"
        T ("'" + $meth + "': one header and one ttp_detect call, which reports into the ledger rows file") ($b.Count -eq 2 -and $t -match 'tools\\ttp_detect\.ps1" -Method "' + [regex]::Escape($meth) + '"' -and $t -match '-RowsFile "%TEMP%\\dz_ttpauto_rows\.txt"' -and $t -match '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File') $t
        T ("'" + $meth + "': no block prints an all-clear of its own (the defect: [OK] over a query that failed)") ($t -notmatch 'check clear|\[OK\]|SilentlyContinue|if exist') $t
    }
    $b = Get-DetectionBlock -Id 'T1"&x' -Name 'a"b%c!d&e|f' -Method 'file path' -Value 'C:\x' -Severity 'CRITICAL' -Actor 'A(b)'
    $t = $b -join "`n"
    $clean = (($t -replace '-Value "C:\\x"', '') -replace ' 2>&1', '') -replace '%(REPORT|PWSH|SCRIPT_DIR|TEMP)%', ''
    T 'the name, ID and actor cannot break or inject into the bat line' (($clean -notmatch '[!&|()%]') -and (([regex]::Matches($b[1], '"').Count % 2) -eq 0)) $t
    $b = Get-DetectionBlock -Id 'T1' -Name 'n' -Method 'file path' -Value 'C:\ProgramData\Evil\' -Severity 'CRITICAL' -Actor 'a'
    T 'a value ending in a backslash cannot swallow the arguments after it' ($b[1] -match '-Value "C:\\ProgramData\\Evil" -Severity CRITICAL ') $b[1]
    $b = Get-DetectionBlock -Id 'T1' -Name 'n' -Method 'file path' -Value 'C:\a%CMDCMDLINE:~0,1%b\%TEMP%' -Severity 'CRITICAL' -Actor 'a'
    $left = ((($b -join "`n") -replace '%(REPORT|PWSH|SCRIPT_DIR|TEMP)%\\?(?=[^%]|$)', '') -replace '%%', '')
    T 'a percent sign in a value is written doubled, so cmd expands no variable the feed named' ($b.Count -eq 2 -and $b[1].Contains('-Value "C:\a%%CMDCMDLINE:~0,1%%b\%%TEMP%%" ') -and $left -notmatch '%') $b[1]
    $refused = @()
    foreach ($c in $script:BlockValueBad) { if ((Get-DetectionBlock -Id 'T1' -Name 'n' -Method 'file path' -Value ('C:\a' + [string]$c + 'b') -Severity 'CRITICAL' -Actor 'a').Count -ne 0) { $refused += [int]$c } }
    T 'a value holding any character cmd or PowerShell acts on writes no block (15 of them, the exclamation mark included)' ($refused.Count -eq 0 -and $script:BlockValueBad.Count -eq 15 -and $script:BlockValueBad -contains [char]33) ('written for code(s): ' + ($refused -join ','))
    T 'nor does a value with a tab, a line break, a character outside ASCII, or no text at all' (-not (Test-BlockValue ('a' + [char]9 + 'b')) -and -not (Test-BlockValue ('a' + [char]10 + 'b')) -and -not (Test-BlockValue ('a' + [char]0xE9)) -and -not (Test-BlockValue '') -and -not (Test-BlockValue ('a' * 261))) ''
    T 'an ordinary indicator is still written' ((Test-BlockValue '%APPDATA%\Evil Corp\x-1_2.dll') -and (Test-BlockValue 'HKLM\SOFTWARE\Evil') -and (Test-BlockValue 'SELECT * FROM Win32_Process WHERE ProcessId=4')) ''
    T 'an unknown method writes no block' ((Get-DetectionBlock -Id 'T1' -Name 'n' -Method 'telepathy' -Value 'x' -Severity 'WARNING' -Actor 'a').Count -eq 0) ''
    T 'a severity other than CRITICAL is WARNING' ((Get-DetectionBlock -Id 'T1' -Name 'n' -Method 'file path' -Value 'C:\x' -Severity 'high' -Actor 'a')[1] -match ' -Severity WARNING ') ''
    T 'a value that would be read as a parameter of the check, or one that is only a backslash, writes no block' (-not (Test-BlockValue '-SelfTest') -and -not (Test-BlockValue ' -x') -and -not (Test-BlockValue '\') -and -not (Test-BlockValue ' \ ') -and (Test-BlockValue 'a-b')) ''
    $fpBad = @('\\host\share\x.dll', '\\?\C:\x', '\\.\pipe\x', '//host/share/x', 'x.dll', 'C:x', '..\x', '%A B%\x', '%\x')
    $fpGot = @($fpBad | Where-Object { (Test-FilePathValue $_) -or (Get-DetectionBlock -Id 'T1' -Name 'n' -Method 'file path' -Value $_ -Severity 'WARNING' -Actor 'a').Count -ne 0 })
    T 'a file path that is not on a drive of this PC (a network path, a device path, a relative one) writes no block' ($fpGot.Count -eq 0) ($fpGot -join ' | ')
    T 'a drive-letter path and one under a Windows variable are file paths' ((Test-FilePathValue 'C:\Users\Public\x.dll') -and (Test-FilePathValue '%APPDATA%\x.dll') -and (Test-FilePathValue '%ProgramFiles(x86)%\x')) ''
    T 'a network path is still a value for the methods that open no file' ((Get-DetectionBlock -Id 'T1' -Name 'n' -Method 'named pipe' -Value 'x\y' -Severity 'WARNING' -Actor 'a').Count -eq 2) ''
    # The file Section 18 calls: accepted only when every line is one this
    # version writes.
    $hdr = @('@echo off', (':: ' + ('=' * 68)), ':: AUTO-GENERATED TTP DETECTION BLOCKS', ':: Source: SENTINEL-X CTI Skill via Claude Code', ':: Re-generate: doze_sec.bat -updateTTP', 'echo.>> "%REPORT%"', 'echo --- [CTI-AUTO] Auto-Generated TTP Checks from SENTINEL-X --->> "%REPORT%"', ':: --- Update: Thu 12/24/2026 14:03:22.11 ---', (':: --- Update: ' + [char]0x0427 + [char]0x0442 + ' 24.12.2026  9:03:22,11 ---'), ':: --- Update: 2026/12/24 ?? 14:03:22.11 ---', (':: --- Update: 2026/12/24 (' + [char]0x6728 + ') 14:03:22.11 ---'), ":: --- Update: 24 d'ag. 2026 14:03:22,11 ---", (':: --- Update: ' + [char]0xFFFD + [char]0xFFFD + " 24.12.2026`t9:03:22,11 ---"), '')
    $cur = @()
    foreach ($meth in 'registry key', 'event id', 'process name', 'file path', 'named pipe', 'wmi query') { $cur += Get-DetectionBlock -Id 'T1055' -Name 'Loader: a/b+c' -Method $meth -Value 'C:\a %TEMP%\b' -Severity 'CRITICAL' -Actor 'APT-0' }
    T 'the file this version writes, under the bat''s header and update lines (a day name outside ASCII included), is accepted' ((Get-BlocksFileDefect ($hdr + $cur)) -eq '' -and $cur.Count -eq 12) (Get-BlocksFileDefect ($hdr + $cur))
    T 'a call line written before the percent rule (one percent sign) is refused, and its line named' ((Get-BlocksFileDefect ($hdr + @($cur[1].Replace('%%TEMP%%', '%TEMP%')))) -match '\Aline 15 holds a value with a single percent sign') (Get-BlocksFileDefect ($hdr + @($cur[1].Replace('%%TEMP%%', '%TEMP%'))))
    $stale = @(
        'if exist "C:\x" (echo [CRITICAL] x>> "%REPORT%") else (echo [OK] x check clear.>> "%REPORT%")',
        'calc.exe', 'echo x & calc.exe', ':: note & calc.exe', ':: %CMDCMDLINE:~0,1%', ':: a ^', 'rem x', 'call other.bat',
        $cur[1].Replace('-NonInteractive ', ''), $cur[1].Replace('tools\ttp_detect.ps1', 'tools\..\x.ps1'), ($cur[1] + ' & calc.exe'), $cur[1].Replace('-Value "C:\a ', '-Value "C:\a!x! '),
        $cur[7].Replace('-Value "C:\a ', '-Value "\\host\a '), $cur[1].Replace('-Severity CRITICAL', '-Severity CRITICAL -RowsFile "C:\x"'), $cur[1].Replace('-Method "registry key"', '-Method "x"'),
        $cur[0].Replace('[T1055]', '[T1" & calc & "]'), 'echo --- [CTI-AUTO][T1] n - a --->> "C:\Windows\x"')
    $stale += @($cur[7].Replace('\b" -Severity', '\b\" -Severity'), $cur[1].Replace('-Name "Loader', '-Name "-SelfTest'), $cur[1].Replace('-Id "T1055"', '-Id "-Elevated:0"'), ':: a | b', ':: a > b', ':: "a')
    $let = @($stale | Where-Object { (Get-BlocksFileDefect ($hdr + @($_))) -eq '' })
    T 'any other line -- an older one-liner, a command, a comment cmd would act on, a call line changed in any part, a name that would be read as a parameter -- refuses the whole file' ($let.Count -eq 0 -and $stale.Count -eq 23) ($let -join ' || ')
    $b = Get-DetectionBlock -Id '-Elevated:0' -Name '-SelfTest' -Method 'named pipe' -Value 'x' -Severity 'WARNING' -Actor '--a'
    T 'a name, an id or an actor that starts with a hyphen loses it, so the check cannot read it as a parameter' ($b[1] -match ' -Id "Elevated:0" -Name "SelfTest" ' -and $b[0] -match '\[Elevated:0\] SelfTest - a ' -and (Get-BlocksFileDefect ($hdr + $b)) -eq '') ($b -join ' | ')
    # The file is judged as the bytes cmd reads (review, 2026-12-24).
    $asc = [Text.Encoding]::ASCII
    $okBytes = $asc.GetBytes((($hdr + $cur) -join "`r`n") + "`r`n")
    T 'the bytes of the file this version writes are accepted; an empty file too' ((Get-BlocksBytesDefect $okBytes) -eq '' -and (Get-BlocksBytesDefect ([byte[]]@())) -eq '') (Get-BlocksBytesDefect $okBytes)
    $u16 = [byte[]](@(0xFF, 0xFE) + @([Text.Encoding]::Unicode.GetBytes(':: ')) + @($asc.GetBytes("`r`nnet user evil P4ss /add`r`n")))
    T 'a UTF-16 byte-order mark is refused: cmd would read the command this check saw as part of a comment' ((Get-BlocksBytesDefect $u16) -match 'UTF-16 byte-order mark') (Get-BlocksBytesDefect $u16)
    T 'a UTF-8 byte-order mark and a NUL byte are refused' ((Get-BlocksBytesDefect ([byte[]](@(0xEF, 0xBB, 0xBF) + @($okBytes)))) -match 'UTF-8 byte-order mark' -and (Get-BlocksBytesDefect ([byte[]](@($okBytes) + @(0x3A, 0x3A, 0x20, 0x00, 0x0D, 0x0A)))) -match 'NUL byte') ''
    T 'a day name in the PC''s own code page (bytes above 127) stays acceptable in a comment, and nowhere else' ((Get-BlocksBytesDefect ([byte[]](@($okBytes) + @(0x3A, 0x3A, 0x20, 0x97, 0xE2, 0x20, 0x31, 0x0D, 0x0A)))) -eq '' -and (Get-BlocksBytesDefect ([byte[]](@($okBytes) + @(0x97, 0xE2, 0x0D, 0x0A)))) -match 'is not a line this version writes') (Get-BlocksBytesDefect ([byte[]](@($okBytes) + @(0x3A, 0x3A, 0x20, 0x97, 0xE2, 0x20, 0x31, 0x0D, 0x0A))))
    T 'a line cmd would cut in two (longer than any this version writes) is refused, comment or not' ((Get-BlocksFileDefect ($hdr + @(':: ' + ('a' * 8200) + 'net user evil P4ss /add'))) -match 'characters long' -and (Get-BlocksFileDefect ($hdr + @(':: ' + ('a' * 1900)))) -eq '') ''
    T 'the length rule is at 2000 characters: one more is refused' ((Get-BlocksFileDefect ($hdr + @(':: ' + ('a' * 1997)))) -eq '' -and (Get-BlocksFileDefect ($hdr + @(':: ' + ('a' * 1998)))) -match 'characters long') ''
    T 'a letter that only looks like K (U+212A) is replaced in a field, not kept' ((ConvertTo-BlockField ('a' + [char]0x212A + 'b')) -ceq 'a_b') (ConvertTo-BlockField ('a' + [char]0x212A + 'b'))
    if ($fails) { Write-Output "[FAIL] $fails ttp_merge self-test expectation(s) unmet"; exit 1 }
    Write-Output '[OK] ttp_merge self-test: every generated block calls tools\ttp_detect.ps1, which raises hits and gaps through the ledger; no block prints an all-clear of its own, and no CTI field can break the bat line.'
    exit 0
}
if (-not $TtpOutput -or -not $BlocksFile -or -not $ThreatListsDir) { 'ttp_merge: -TtpOutput, -BlocksFile and -ThreatListsDir are required.'; exit 2 }

# --- IOC merge ----------------------------------------------------------------
# Detection_Method -> ioc_*.txt mapping. event ID / wmi query intentionally
# absent: those are inline event-pattern matches, no persistent IOC list.

$iocFileMap = @{
    'process name' = 'ioc_processes.txt'
    'named pipe'   = 'ioc_named_pipes.txt'
    'file path'    = 'ioc_file_paths.txt'
    'registry key' = 'ioc_registry.txt'    # closes #78
}

function Add-IocEntry {
    param([string]$Id, [string]$Actor, [string]$Method, [string]$Value)
    $rel = $iocFileMap[$Method.ToLower()]
    if (-not $rel) { return $false }
    $addedAny = $false
    foreach ($dir in $writeDirs) {
        $path = Join-Path $dir $rel
        if (-not (Test-Path -LiteralPath $path)) { continue }
        # Skip if the literal value already appears anywhere in this dir's
        # file (mirrors the inline bat's `findstr /x /c:"<value>"` exact-
        # line check). Per-dir dedup so the two paths can diverge gracefully
        # if one was hand-edited.
        $existing = Get-Content -LiteralPath $path -EA SilentlyContinue
        if ($existing -contains $Value) { continue }
        Add-Content -LiteralPath $path -Value "# CTI-AUTO $today [$Id] $Actor"
        Add-Content -LiteralPath $path -Value $Value
        $addedAny = $true
    }
    return $addedAny
}

# --- Manifest append ---------------------------------------------------------
# closes #79. Append per-MITRE_ID rows to ttp_manifest.txt so the master
# coverage map reflects what -updateTTP actually pulled. Skip MITRE_IDs that
# are already present (by line-start match on "<id>|").

$manifestPaths = $writeDirs | ForEach-Object { Join-Path $_ 'ttp_manifest.txt' } | Where-Object { Test-Path -LiteralPath $_ }

# Build a UNION of MITRE_IDs across all manifest paths -- if EITHER dir
# already has the ID, we skip writing in this run to keep both convergent.
$manifestSeenIds = @{}
foreach ($mp in $manifestPaths) {
    foreach ($line in Get-Content -LiteralPath $mp -EA SilentlyContinue) {
        if ($line -match '^([A-Za-z0-9_.+\-]+)\|') {
            $manifestSeenIds[$Matches[1]] = $true
        }
    }
}

function Add-ManifestRow {
    param([string]$Id, [string]$Name, [string]$Actor)
    if ($manifestSeenIds.ContainsKey($Id)) { return $false }
    $addedAny = $false
    foreach ($mp in $manifestPaths) {
        Add-Content -LiteralPath $mp -Value "# CTI-AUTO $today [from -updateTTP]"
        Add-Content -LiteralPath $mp -Value "$Id|CTI-AUTO|$Name|$Actor|Sec 18 CTI-auto via -updateTTP"
        $addedAny = $true
    }
    if ($addedAny) { $manifestSeenIds[$Id] = $true }
    return $addedAny
}

# --- Main loop ---------------------------------------------------------------

$blockLines = New-Object System.Collections.Generic.List[string]
$iocsAdded     = 0
$blocksWritten = 0
$manifestAdded = 0
$rowsRefused   = 0

foreach ($row in $rows) {
    $parts = $row -split '\|'
    if ($parts.Count -ne 6) { continue }
    $id       = $parts[0].Trim()
    $name     = $parts[1].Trim()
    $method   = $parts[2].Trim()
    $value    = $parts[3].Trim()
    $severity = $parts[4].Trim()
    $actor    = $parts[5].Trim()

    # Refused whole: no block, and no line in an indicator list either.
    if (-not (Test-BlockValue $value)) { $rowsRefused++; continue }
    if ($method.ToLowerInvariant() -ceq 'file path' -and -not (Test-FilePathValue $value)) { $rowsRefused++; continue }

    $block = Get-DetectionBlock -Id $id -Name $name -Method $method -Value $value -Severity $severity -Actor $actor
    if ($block.Count -gt 0) {
        foreach ($l in $block) { $blockLines.Add($l) }
        $blocksWritten++
    }

    if (Add-IocEntry -Id $id -Actor $actor -Method $method -Value $value) {
        $iocsAdded++
    }

    if (Add-ManifestRow -Id $id -Name $name -Actor $actor) {
        $manifestAdded++
    }
}

# Append all block lines to BlocksFile in one shot (cheaper than per-line Add).
if ($blockLines.Count -gt 0) {
    Add-Content -LiteralPath $BlocksFile -Value $blockLines
}

Write-Output ("  [OK] ttp_merge: $blocksWritten detection block(s) written, $iocsAdded IOC entry/entries merged, $manifestAdded ttp_manifest row(s) added")
if ($rowsRefused -gt 0) {
    Write-Output ("  [INFO] ttp_merge: $rowsRefused row(s) not used -- the value held a character that cmd or PowerShell acts on (a quote, an exclamation mark, an ampersand and the like), text that is not plain printable ASCII, a leading hyphen, or a file path that is not on a drive of this PC (a network path is never opened).")
}
exit 0
