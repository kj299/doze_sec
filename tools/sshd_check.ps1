# sshd_check.ps1 -- is the OpenSSH Server running (T1021.004)? An attacker who
# adds a key to administrators_authorized_keys has a remote administrator
# shell that survives a password change.
#
# The check was an inline block:
#   $ssh = Get-Service sshd -EA SilentlyContinue
#   if ($ssh -and $ssh.Status -eq 'Running') {...} elseif ($ssh) {...}
#   else { '[OK] OpenSSH Server not installed.' }
# A service manager that did not answer left $ssh empty and printed "not
# installed" -- the WinRM defect, in a second service. Section 10's raw dump
# had the same hole in cmd: any failure of "sc query sshd" printed
# "[OK] OpenSSH Server (sshd) not installed."
#
# THE RULE (pure, in Get-SshdVerdict, pinned by -SelfTest; the winrm_check
# shape):
#   * Get-Service answered: Running (or about to be) is the WARNING the bats
#     always printed; Stopped is [OK] installed but not running;
#   * Get-Service failed: the service manager is asked directly (sc.exe
#     query, EXIT CODE only -- its text is localized). 1060 is its own "does
#     not exist" and the only way to read "[OK] not installed"; 5 on a
#     standard-user token is [DEFERRED - ADMIN REQUIRED]; anything else is a
#     raised gap;
#   * the authorized-keys file is context: how many keys, or that it could
#     not be read. It never decides.
# Markers: dz_sshd_hit / dz_sshd_gap / dz_sshd_keys_gap / dz_sshd_deferred. State:
# dz_sshd_state.txt  sshd=<running|stopped|absent|gap|deferred>.
#
# Usage:
#   powershell -File tools\sshd_check.ps1 [-MarkerDir <dir>] [-StateFile <path>] [-Elevated 0|1]
#   powershell -File tools\sshd_check.ps1 -SelfTest   (queries nothing)
#
# Windows PowerShell 5.1 compatible; pure ASCII. Read-only.

[CmdletBinding()]
param(
    [string]$MarkerDir = $env:TEMP,
    [string]$StateFile,
    [int]$Elevated = -1,
    # Only CI changes these: a service name that does not exist drives the
    # sc.exe path through the real readers, and a scratch keys file.
    [string]$ServiceName = 'sshd',
    [string]$KeysFile,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Continue'
if (-not $MarkerDir) { $MarkerDir = [IO.Path]::GetTempPath() }
if (-not $StateFile) { $StateFile = Join-Path $MarkerDir 'dz_sshd_state.txt' }

function Write-Marker {
    param([string]$Name, [string]$Sev)
    # An empty value is no verdict, never a marker.
    if (-not $Sev) { return }
    if (-not (Test-Path -LiteralPath $MarkerDir)) {
        New-Item -ItemType Directory -Path $MarkerDir -Force -EA SilentlyContinue | Out-Null
    }
    Set-Content -LiteralPath (Join-Path $MarkerDir ("dz_{0}.txt" -f $Name)) -Value $Sev -Encoding ASCII
}

function ConvertTo-PrintableText {
    # An error message goes into the report as text: no control characters.
    param([string]$s)
    return (([string]$s) -replace '[\x00-\x1F\x7F]', '?')
}

# PURE. $Svc: @{ Status; StartType; Error } (Status '' when Get-Service
# failed). $Sc: $null (not asked) or @{ Code; Error }. $Keys: $null or
# @{ Exists; Count; Error }. Returns @{ Lines; Hit; Gap; Deferred; State }.
function Get-SshdVerdict {
    param($Svc, $Sc = $null, $Keys = $null, [bool]$IsElevated = $true)
    $out = New-Object System.Collections.ArrayList
    $status = [string]$Svc.Status
    if ($status) {
        $st = if ([string]$Svc.StartType) { ', startup type ' + (ConvertTo-PrintableText ([string]$Svc.StartType)) } else { '' }
        if (@('Running', 'StartPending', 'ContinuePending') -contains $status) {
            [void]$out.Add('[WARNING] OpenSSH Server (sshd) is RUNNING')
            [void]$out.Add(('[INFO] Read by Get-Service: status ' + (ConvertTo-PrintableText $status) + $st + '.'))
            $keyGap = $false
            if ($null -ne $Keys) {
                if ($Keys.Refused) { $keyGap = $true; [void]$out.Add(('[WARNING] administrators_authorized_keys check NOT performed -- ' + (ConvertTo-PrintableText ([string]$Keys.Error)) + ', so the keys that grant an administrator shell were NOT counted (T1021.004).')) }
                elseif ([string]$Keys.Error) { [void]$out.Add(('[INFO] administrators_authorized_keys could not be read (' + (ConvertTo-PrintableText ([string]$Keys.Error)) + ') -- the keys that grant an administrator shell were NOT counted.')) }
                elseif ($Keys.Exists) { [void]$out.Add(('[INFO] administrators_authorized_keys has ' + [string]$Keys.Count + ' key(s) - verify each is legitimate')) }
                else { [void]$out.Add('[INFO] No administrators_authorized_keys file: no key grants an administrator shell from that file.') }
            }
            return @{ Lines = @($out.ToArray()); Hit = $true; Gap = $false; KeyGap = $keyGap; Deferred = 0; State = 'sshd=running' }
        }
        if ($status -eq 'Stopped') {
            [void]$out.Add('[OK] OpenSSH Server installed but not running.')
            [void]$out.Add(('[INFO] Read by Get-Service: status Stopped' + $st + '.'))
            return @{ Lines = @($out.ToArray()); Hit = $false; Gap = $false; Deferred = 0; State = 'sshd=stopped' }
        }
        [void]$out.Add(('[WARNING] OpenSSH Server check NOT performed -- the sshd service is in the transitional state ' + (ConvertTo-PrintableText $status) + $st + ', neither running nor stopped; re-run the audit to grade it (T1021.004).'))
        return @{ Lines = @($out.ToArray()); Hit = $false; Gap = $true; Deferred = 0; State = 'sshd=gap' }
    }
    $svcErr = ConvertTo-PrintableText ([string]$Svc.Error)
    $code = if ($null -ne $Sc) { [int]$Sc.Code } else { -1 }
    if ($code -eq 1060) {
        [void]$out.Add('[OK] OpenSSH Server not installed.')
        [void]$out.Add('[INFO] The service manager reports that the sshd service does not exist (sc.exe query exit 1060).')
        return @{ Lines = @($out.ToArray()); Hit = $false; Gap = $false; Deferred = 0; State = 'sshd=absent' }
    }
    $scSaid = if ($null -eq $Sc) { 'not asked' } elseif ($code -lt 0) { ('could not be run (' + (ConvertTo-PrintableText ([string]$Sc.Error)) + ')') } else { ('exit ' + $code) }
    $why = ('Get-Service: ' + $(if ($svcErr) { $svcErr } else { 'no answer' }) + '; sc.exe query: ' + $scSaid)
    if ($code -eq 5 -and -not $IsElevated) {
        [void]$out.Add(('[DEFERRED - ADMIN REQUIRED] OpenSSH Server check: a standard-user token cannot query the sshd service (' + $why + ') -- re-run as administrator to check it.'))
        return @{ Lines = @($out.ToArray()); Hit = $false; Gap = $false; Deferred = 1; State = 'sshd=deferred' }
    }
    [void]$out.Add(('[WARNING] OpenSSH Server check NOT performed -- the sshd service could not be queried (' + $why + '), so a running SSH server would go unseen (T1021.004).'))
    return @{ Lines = @($out.ToArray()); Hit = $false; Gap = $true; Deferred = 0; State = 'sshd=gap' }
}

function Read-Service {
    try {
        $s = Get-Service -Name $ServiceName -ErrorAction Stop
        $t = ''
        try { $t = [string]$s.StartType } catch {}
        return @{ Status = [string]$s.Status; StartType = $t; Error = '' }
    } catch { return @{ Status = ''; StartType = ''; Error = ($_.Exception.GetType().Name + ': ' + $_.Exception.Message) } }
}
function Read-Sc {
    try {
        $exe = Join-Path $env:SystemRoot 'System32\sc.exe'
        $null = & $exe query $ServiceName 2>&1
        return @{ Code = [int]$LASTEXITCODE; Error = '' }
    } catch { return @{ Code = -1; Error = ($_.Exception.GetType().Name + ': ' + $_.Exception.Message) } }
}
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

function Read-Keys {
    # Joined as text: Join-Path writes an error for a drive letter that is not there.
    $f = $KeysFile; if (-not $f) { $f = ([string]$env:ProgramData).TrimEnd('\') + '\ssh\administrators_authorized_keys' }
    # ProgramData is named by the environment: a value that is not on this PC
    # is not opened, and the file reads as there-but-unread (a raised gap).
    if (-not $KeysFile) { $kWhy = Get-RootRefusal ([string]$env:ProgramData); if ($kWhy) { return @{ Exists = $true; Count = 0; Refused = $true; Error = ('the ProgramData folder ' + $kWhy) } } }
    try {
        $dir = Split-Path -Parent $f
        # The folder's own listing says whether the file is there.
        if (-not [IO.Directory]::Exists($dir) -or @([IO.Directory]::GetFiles($dir, (Split-Path -Leaf $f))).Count -eq 0) { return @{ Exists = $false; Count = 0; Error = '' } }
        $n = @(Get-Content -LiteralPath $f -ErrorAction Stop | Where-Object { ([string]$_).Trim() -and ([string]$_).Trim() -notmatch '^#' }).Count
        return @{ Exists = $true; Count = $n; Error = '' }
    } catch { return @{ Exists = $true; Count = 0; Error = ($_.Exception.GetType().Name + ': ' + $_.Exception.Message) } }
}

if ($SelfTest) {
    $fails = 0
    function T { param([string]$Name, [bool]$Ok, [string]$Got)
        if ($Ok) { Write-Output "[OK]   $Name" } else { Write-Output "[FAIL] $Name$(if ($Got) { ": $Got" })"; $script:fails++ }
    }
    $nf = @{ Status = ''; StartType = ''; Error = 'InvalidOperationException: Cannot find any service with service name ''sshd''.' }
    $v = Get-SshdVerdict -Svc @{ Status = 'Running'; StartType = 'Automatic'; Error = '' } -Keys @{ Exists = $true; Count = 2; Error = '' }; $t = $v.Lines -join "`n"
    T 'sshd running: the WARNING wording the bats always printed, the key count, and a hit' ($v.Hit -and $v.State -eq 'sshd=running' -and $t -match '(?m)^\[WARNING\] OpenSSH Server \(sshd\) is RUNNING$' -and $t -match '(?m)^\[INFO\] administrators_authorized_keys has 2 key\(s\) - verify each is legitimate$') $t
    $v = Get-SshdVerdict -Svc @{ Status = 'Running'; StartType = 'Automatic'; Error = '' } -Keys @{ Exists = $true; Count = 0; Error = 'UnauthorizedAccessException: denied' }; $t = $v.Lines -join "`n"
    T 'sshd running and the keys file unreadable: said as NOT counted, never "0 key(s)"' ($v.Hit -and $t -match 'were NOT counted' -and $t -notmatch 'has 0 key') $t
    $v = Get-SshdVerdict -Svc @{ Status = 'Running'; StartType = 'Automatic'; Error = '' } -Keys @{ Exists = $true; Count = 0; Refused = $true; Error = 'the ProgramData folder is set to a network or device location or a mapped drive (\\h\s), so it was not opened' }; $t = $v.Lines -join "`n"
    T 'sshd running and the keys folder not on this PC: a NOT-performed WARNING and a raised gap beside the hit, never "0 key(s)" or "No ... file"' ($v.Hit -and $v.KeyGap -and -not $v.Gap -and $t -cmatch '(?m)^\[WARNING\] administrators_authorized_keys check NOT performed -- the ProgramData folder is set to a network' -and $t -notmatch 'has 0 key|No administrators_authorized_keys') $t
    $v = Get-SshdVerdict -Svc @{ Status = 'Running'; StartType = 'Automatic'; Error = '' } -Keys @{ Exists = $true; Count = 0; Error = 'UnauthorizedAccessException: denied' }
    T 'sshd running and the keys file merely unreadable: no gap is raised for it (as before)' ($v.Hit -and -not $v.Gap -and -not $v.KeyGap) ($v.Lines -join ' | ')
    $v = Get-SshdVerdict -Svc @{ Status = 'StartPending'; StartType = 'Manual'; Error = '' }
    T 'sshd starting is about to listen: the same WARNING' ($v.Hit -and $v.State -eq 'sshd=running') ($v.Lines -join ' | ')
    $v = Get-SshdVerdict -Svc @{ Status = 'Stopped'; StartType = 'Manual'; Error = '' }; $t = $v.Lines -join "`n"
    T 'sshd installed and stopped: the [OK] wording kept, nothing raised' ((-not ($v.Hit -or $v.Gap)) -and $v.State -eq 'sshd=stopped' -and $t -match '(?m)^\[OK\] OpenSSH Server installed but not running\.$') $t
    $v = Get-SshdVerdict -Svc $nf -Sc @{ Code = 1060; Error = '' }; $t = $v.Lines -join "`n"
    T 'Get-Service failed and the service manager says it does not exist (1060): [OK] not installed' ((-not $v.Gap) -and $v.State -eq 'sshd=absent' -and $t -match '(?m)^\[OK\] OpenSSH Server not installed\.$') $t
    $v = Get-SshdVerdict -Svc $nf -Sc $null; $t = $v.Lines -join "`n"
    T 'Get-Service failed and the service manager was never asked: a raised gap, never "[OK] OpenSSH Server not installed"' ($v.Gap -and $v.State -eq 'sshd=gap' -and $t -match '(?m)^\[WARNING\] OpenSSH Server check NOT performed -- ' -and $t -notmatch '\[OK\]') $t
    $v = Get-SshdVerdict -Svc $nf -Sc @{ Code = 1722; Error = '' }
    T 'the service manager did not answer (RPC error): a raised gap, never an all-clear' ($v.Gap -and ($v.Lines -join ' ') -match 'exit 1722' -and ($v.Lines -join ' ') -notmatch '\[OK\]') ($v.Lines -join ' | ')
    $v = Get-SshdVerdict -Svc $nf -Sc @{ Code = 5; Error = '' } -IsElevated $false; $t = $v.Lines -join "`n"
    T 'access denied (5) on a standard-user token: a counted deferral, never a row' ((-not $v.Gap) -and $v.Deferred -eq 1 -and $v.State -eq 'sshd=deferred' -and $t -match '(?m)^\[DEFERRED - ADMIN REQUIRED\] OpenSSH Server check') $t
    $v = Get-SshdVerdict -Svc $nf -Sc @{ Code = 5; Error = '' } -IsElevated $true
    T 'access denied (5) for an administrator: a raised gap, not a deferral' ($v.Gap -and $v.Deferred -eq 0) ($v.Lines -join ' | ')
    $v = Get-SshdVerdict -Svc $nf -Sc @{ Code = -1; Error = 'sc.exe not found' }
    T 'sc.exe could not be run: a gap that says so' ($v.Gap -and ($v.Lines -join ' ') -match 'could not be run') ($v.Lines -join ' | ')
    $v = Get-SshdVerdict -Svc @{ Status = 'Paused'; StartType = 'Manual'; Error = '' }
    T 'a transitional state is neither running nor stopped: a gap, not an all-clear' ($v.Gap -and ($v.Lines -join ' ') -notmatch '\[OK\]') ($v.Lines -join ' | ')
    $v = Get-SshdVerdict -Svc @{ Status = ''; StartType = ''; Error = ('bad' + [char]10 + '[OK] fine') } -Sc @{ Code = 2; Error = '' }
    T 'a control character in an error message cannot start a report line' (@($v.Lines | Where-Object { $_ -match '^\[OK\] fine' }).Count -eq 0) ($v.Lines -join ' | ')
    if ($fails) { Write-Output "[FAIL] $fails sshd_check self-test expectation(s) unmet"; exit 1 }
    Write-Output '[OK] sshd_check self-test: running is the WARNING, stopped and "does not exist" are [OK], and a service manager that did not answer is a raised gap (or a deferral for an access-denied standard user), never "not installed".'
    exit 0
}

# --- live ---------------------------------------------------------------------
if ($Elevated -lt 0) {
    $Elevated = 0
    try { if ((New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { $Elevated = 1 } } catch {}
}
$svc = Read-Service
$sc = $null
if (-not $svc.Status) { $sc = Read-Sc }
$keys = $null
if (@('Running', 'StartPending', 'ContinuePending') -contains [string]$svc.Status) { $keys = Read-Keys }
$v = $null
try { $v = Get-SshdVerdict -Svc $svc -Sc $sc -Keys $keys -IsElevated ($Elevated -eq 1) } catch { $v = $null }
if ($null -eq $v -or [string]$v.State -notmatch '^sshd=(running|stopped|absent|gap|deferred)$') {
    # No verdict is never a verdict: write no state, and the bat raises the
    # gap for a tool that ran without one.
    'sshd_check: the grading step failed; no verdict was written.'
    exit 1
}
foreach ($l in $v.Lines) { $l }
if ($v.Hit) { Write-Marker -Name 'sshd_hit' -Sev 'hit' }
if ($v.Gap) { Write-Marker -Name 'sshd_gap' -Sev 'WARNING' }
# Its own marker and its own ledger row: the service WAS read; the keys were not.
if ($v.KeyGap) { Write-Marker -Name 'sshd_keys_gap' -Sev 'WARNING' }
if ($v.Deferred -gt 0) { Write-Marker -Name 'sshd_deferred' -Sev ([string]$v.Deferred) }
try { Set-Content -LiteralPath $StateFile -Value $v.State -Encoding ASCII -ErrorAction Stop }
catch { ('sshd_check: the verdict above could not be saved for the dashboard (' + (ConvertTo-PrintableText $_.Exception.Message) + ').'); exit 1 }
exit 0
