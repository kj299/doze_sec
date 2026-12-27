# temp_guard.ps1 -- is this account's temporary folder on this PC?
#
# Both batch files keep every marker, list and staged script in %TEMP%. That
# value is the account's own setting (HKCU\Environment), so anything running
# as the account can change it. Set to \\host\share, every file the audit
# writes there goes to that computer, the account's credentials are offered
# to it, and whoever runs it can rewrite the markers the verdicts are read
# from. Set to a folder that is not there, no marker can be written and
# every check that answers through one reads as if it had said nothing.
#
# This runs before anything is written. It opens nothing but a folder on a
# local drive, and compiles nothing (Add-Type would itself use %TEMP%).
# PowerShell uses the temporary folder as it starts, before any line here
# runs, so the batch files start this tool with TEMP and TMP set to the
# Windows temporary folder and hand it the two values in question as
# DZ_TG_TEMP and DZ_TG_TMP. Those are what the guard judges. (A junction on
# a local drive that leads to a server is not seen: see the backlog.)
#
# The answer is the exit code (never a file: the place a file would go is
# the thing in question):
#   50      TEMP and TMP are folders on this PC, and so is the stored setting
#   51-53   TEMP or TMP is not a plain folder path on this PC (a network or
#           device path, a mapped drive, a form that is not a full path):
#           use candidate 1, 2 or 3
#   61-63   TEMP or TMP is a folder that is not there: use candidate 1, 2 or 3
#   54      not usable, and no candidate is: the caller stops
#   55      TEMP and TMP are usable, but the account's STORED setting is not
#           (this window was given another value): nothing to move, declared
# Any other code is no answer.
#
# -Mode Report prints the lines for the report (-State remote|missing|stored|
# noanswer); the caller raises the finding beside it.
[CmdletBinding()]
param(
    [string]$Mode = 'Guard',
    [string]$C1 = '',
    [string]$C2 = '',
    [string]$C3 = '',
    [string]$State = '',
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'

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

# A value of the process environment. A self-test names it in $script:EnvProbe.
function Get-EnvText {
    param([string]$Name)
    if ($script:EnvProbe) { return [string](& $script:EnvProbe $Name) }
    return [string][Environment]::GetEnvironmentVariable($Name, 'Process')
}

# The account's stored setting (HKCU\Environment), with its variables filled
# in from this process. '' when there is none or it cannot be read: this is
# evidence beside the process value, never the only source.
function Get-StoredText {
    param([string]$Name)
    if ($script:StoredProbe) { return [string](& $script:StoredProbe $Name) }
    try {
        $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment')
        if ($null -eq $k) { return '' }
        try {
            $v = $k.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        } finally { $k.Close() }
        if ($null -eq $v) { return '' }
        return [Environment]::ExpandEnvironmentVariables([string]$v)
    } catch { return '' }
}

# Is there a folder at this LOCAL path? Asked only after Get-PathLocality
# said local. A self-test names the answer in $script:DirProbe.
function Test-LocalDir {
    param([string]$Path)
    if (-not (Test-LocalFilePath $Path)) { return $false }
    if ($script:DirProbe) { return [bool](& $script:DirProbe $Path) }
    try { return [bool](Test-Path -LiteralPath $Path -PathType Container -ErrorAction Stop) } catch { return $false }
}

# 'ok' (a folder on this PC), 'remote' (a network or device path, a mapped
# drive, or a form that is not a plain drive path), 'missing' (a drive or a
# folder that is not there, or no value).
function Get-TempVerdict {
    param([string]$Value)
    # Judged exactly as it stands: cmd uses the value as it stands, so a
    # value in quotes or padded with spaces is not a plain folder path.
    $v = [string]$Value
    if ($v -eq '') { return 'missing' }
    if ($v -cmatch '\A[ \t"]|[ \t"]\z') { return 'remote' }
    $loc = Get-PathLocality $v
    if ($loc -ceq 'remote' -or $loc -ceq 'odd') { return 'remote' }
    if ($loc -ceq 'absent') { return 'missing' }
    if (Test-LocalDir $v) { return 'ok' }
    return 'missing'
}

function Get-Worse {
    param([string]$A, [string]$B)
    if ($A -ceq 'remote' -or $B -ceq 'remote') { return 'remote' }
    if ($A -ceq 'missing' -or $B -ceq 'missing') { return 'missing' }
    return 'ok'
}

# The whole decision, as the exit code. Pure but for the probes above.
function Get-GuardCode {
    param([string[]]$Candidates)
    $now = Get-Worse (Get-TempVerdict (Get-EnvText 'DZ_TG_TEMP')) (Get-TempVerdict (Get-EnvText 'DZ_TG_TMP'))
    if ($now -ceq 'ok') {
        # A stored value that is absent is the ordinary case on some accounts
        # (the value comes from the machine's table): only a stored value
        # that names somewhere else than this PC is declared.
        foreach ($n in 'TEMP', 'TMP') {
            $s = Get-StoredText $n
            if ($s -ne '' -and (Get-TempVerdict $s) -ceq 'remote') { return 55 }
        }
        return 50
    }
    $base = 50
    if ($now -ceq 'missing') { $base = 60 }
    for ($i = 0; $i -lt $Candidates.Count; $i++) {
        $c = [string]$Candidates[$i]
        if ($c -eq '') { continue }
        if ((Get-TempVerdict $c) -ceq 'ok') { return ($base + $i + 1) }
    }
    return 54
}

# Text from the environment or the registry, safe to print: plain printable
# characters only, cut to a length.
function Format-Shown {
    param([string]$Text)
    $t = [string]$Text
    if ($t -eq '') { return '(not set)' }
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $t.ToCharArray()) {
        $n = [int]$ch
        if ($n -ge 32 -and $n -le 126) { [void]$sb.Append($ch) } else { [void]$sb.Append('?') }
    }
    $o = $sb.ToString()
    if ($o.Length -gt 200) { $o = $o.Substring(0, 200) + '...' }
    return $o
}

function Get-ReportLines {
    param([string]$St)
    $out = New-Object System.Collections.ArrayList
    $shownStoredTemp = Format-Shown (Get-StoredText 'TEMP')
    $shownStoredTmp = Format-Shown (Get-StoredText 'TMP')
    $shownNow = Format-Shown (Get-EnvText 'TEMP')
    if ($St -ceq 'remote') {
        [void]$out.Add(' [WARNING] This account''s temporary folder was not set to a plain folder on this PC (it named a network or device location, or was not a full folder path). Every working file of this audit would have gone wherever that leads, and this account''s sign-in offered to the computer behind it. The audit did NOT use it.')
    } elseif ($St -ceq 'missing') {
        [void]$out.Add(' [WARNING] This account''s temporary folder was set to a folder that is not there. The audit could not have kept its working files, and its checks would have read as if they had found nothing. The audit did NOT use it.')
    } elseif ($St -ceq 'stored') {
        [void]$out.Add(' [WARNING] This account''s STORED temporary-folder setting does not name a plain folder on this PC (it names a network or device location, or is not a full folder path). This window was using a local folder, so the audit ran normally; programs started the ordinary way would use the stored one.')
    } else {
        [void]$out.Add(' [WARNING] The check of this account''s temporary folder was NOT performed (its tool gave no answer). The audit kept its working files in the folder shown below without knowing where that is.')
    }
    [void]$out.Add('   [INFO] Working files of this run are in: ' + $shownNow)
    [void]$out.Add('   [INFO] Stored setting (HKCU\Environment): TEMP = ' + $shownStoredTemp + ' ; TMP = ' + $shownStoredTmp)
    if ($St -ceq 'remote' -or $St -ceq 'stored') {
        [void]$out.Add('   [INFO] Windows does not put a temporary folder on another computer by itself, and ordinary folder redirection does not move it. If you did not set this, treat it as a sign that something on this account changed it.')
        [void]$out.Add('   [INFO] To look: Settings, search "environment variables", "Edit environment variables for your account", then the TEMP and TMP lines. The usual value is %USERPROFILE%\AppData\Local\Temp')
    }
    return ,$out.ToArray()
}

if ($SelfTest) {
    $script:fail = 0
    function T { param([string]$Name, [bool]$Ok, [string]$Detail = '')
        if ($Ok) { "[OK]   $Name" } else { $script:fail++; "[FAIL] ${Name}: $Detail" } }
    $script:DriveKindProbe = { param($l) if ($l -eq 'Z') { 'Network' } elseif ($l -eq 'Q') { 'NoRootDirectory' } else { 'Fixed' } }
    $script:dirs = @('C:\Users\a\AppData\Local\Temp', 'C:\Windows\Temp')
    $script:asked = New-Object System.Collections.ArrayList
    $script:DirProbe = { param($p) [void]$script:asked.Add([string]$p); return ($script:dirs -contains $p) }
    $script:envT = @{}
    $script:stoT = @{}
    $script:EnvProbe = { param($n) return [string]$script:envT[$n] }
    $script:StoredProbe = { param($n) return [string]$script:stoT[$n] }
    $good = 'C:\Users\a\AppData\Local\Temp'
    $cands = @($good, 'C:\Users\a\AppData\Local\Temp', 'C:\Windows\Temp')

    function Run-Case { param([string]$Te, [string]$Tm, [string]$STe = '', [string]$STm = '', [string[]]$Cs = $cands)
        $script:envT = @{ DZ_TG_TEMP = $Te; DZ_TG_TMP = $Tm; TEMP = 'C:\Windows\Temp'; TMP = 'C:\Windows\Temp' }
        $script:stoT = @{ TEMP = $STe; TMP = $STm }
        $script:asked.Clear()
        return (Get-GuardCode -Candidates $Cs)
    }

    $rc = Run-Case $good $good
    T 'both on this PC, nothing stored: 50' ($rc -eq 50) "$rc"
    $rc = Run-Case $good $good '%X%\Temp' ''
    T 'a stored value that is not a full path after filling in is declared (55), never passed' ($rc -eq 55) "$rc"

    # Every form that is not a folder on this PC, in TEMP and in TMP alone.
    $bad = @('\\198.51.100.7\s\t', '\\host@SSL\DavWWWRoot\t', '\\?\UNC\host\s\t', 'Z:\t', '\\.\C:\t', '//?/C:/../UNC/h/s', '\\?\C:\a\..\t', 'C:t', '\t', 'C:\t:s', '\\.\pipe\x', '\\?\GLOBALROOT\Device\Mup\h\s')
    foreach ($b in $bad) {
        $rc = Run-Case $b $good
        $touched = @($script:asked | Where-Object { $_ -eq $b }).Count
        T ("TEMP = $b : moved to candidate 1 (51), and it was never opened") ($rc -eq 51 -and $touched -eq 0) "rc=$rc touched=$touched"
        $rc = Run-Case $good $b
        $touched = @($script:asked | Where-Object { $_ -eq $b }).Count
        T ("TMP = $b alone: moved (51), never opened") ($rc -eq 51 -and $touched -eq 0) "rc=$rc touched=$touched"
        $rc = Run-Case $good $good $b ''
        $touched = @($script:asked | Where-Object { $_ -eq $b }).Count
        T ("stored TEMP = $b while this window is local: declared (55), never opened") ($rc -eq 55 -and $touched -eq 0) "rc=$rc touched=$touched"
    }
    $rc = Run-Case 'Q:\t' $good
    T 'a drive letter that is not there: missing, candidate 1 (61)' ($rc -eq 61) "$rc"
    $rc = Run-Case 'C:\gone' $good
    T 'a local folder that is not there: missing, candidate 1 (61)' ($rc -eq 61) "$rc"
    $rc = Run-Case '' ''
    T 'no value at all: missing (61)' ($rc -eq 61) "$rc"
    $rc = Run-Case 'C:\gone' '\\h\s\t'
    T 'one missing and one remote: the worse one decides (51)' ($rc -eq 51) "$rc"
    $rc = Run-Case '\\h\s\t' $good '' '' @('\\h\s\u', 'Z:\t', 'C:\Windows\Temp')
    T 'a candidate that is itself not local is passed over, never opened: candidate 3 (53)' ($rc -eq 53 -and @($script:asked | Where-Object { $_ -ne 'C:\Windows\Temp' -and $_ -ne $good }).Count -eq 0) "rc=$rc asked=$($script:asked -join '|')"
    $rc = Run-Case '\\h\s\t' $good '' '' @('C:\nope', '', 'C:\Windows\Temp')
    T 'a candidate that is not there or empty is passed over (53)' ($rc -eq 53) "$rc"
    $rc = Run-Case '\\h\s\t' $good '' '' @('C:\nope', 'Z:\t', '%LOCALAPPDATA%\Temp')
    T 'no usable candidate: 54, the caller stops' ($rc -eq 54) "$rc"
    $rc = Run-Case 'Q:\t' $good '' '' @('', '', '')
    T 'missing and no candidate: 54' ($rc -eq 54) "$rc"
    $rc = Run-Case ('"' + $good + '"') $good
    T 'a value in quotes is not a plain folder path: moved (51), as cmd would use it as it stands' ($rc -eq 51) "$rc"
    $rc = Run-Case ($good + ' ') $good
    T 'a value padded with a space is not a plain folder path: moved (51)' ($rc -eq 51) "$rc"
    $rc = Run-Case $good $good
    T 'the values in question are read from DZ_TG_TEMP and DZ_TG_TMP, never from this process''s own TEMP' ($rc -eq 50 -and @($script:asked | Where-Object { $_ -eq 'C:\Windows\Temp' }).Count -eq 0) "rc=$rc"
    $script:envT = @{ DZ_TG_TEMP = '\\h\s\t'; DZ_TG_TMP = $good; TEMP = $good; TMP = $good }
    $script:stoT = @{}
    T 'a good TEMP of this process does not hide a bad value in question (51)' ((Get-GuardCode -Candidates $cands) -eq 51) ''
    $rc = Run-Case $good $good 'C:\gone' 'Q:\x'
    T 'a stored value that is merely not there is not declared while this window is fine (50)' ($rc -eq 50) "$rc"

    # The report lines: one WARNING each, the values shown, nothing unprintable.
    $script:envT = @{ TEMP = $good; TMP = $good }
    $script:stoT = @{ TEMP = ('\\h\s' + [char]7 + [char]0x202E + 't'); TMP = '' }
    foreach ($st in 'remote', 'missing', 'stored', 'noanswer') {
        $ls = Get-ReportLines $st
        $w = @($ls | Where-Object { $_ -match '\[WARNING\]' }).Count
        $np = @($ls | Where-Object { $_ -cmatch '[^\x20-\x7E]' }).Count
        T ("report lines for '$st': exactly one WARNING, the rest INFO, all printable") ($w -eq 1 -and $np -eq 0 -and @($ls | Where-Object { $_ -notmatch '\[WARNING\]|\[INFO\]' }).Count -eq 0) "w=$w np=$np"
    }
    $want = @{ remote = 'was not set to a plain folder on this PC'; missing = 'a folder that is not there'; stored = 'STORED temporary-folder setting'; noanswer = 'NOT performed' }
    foreach ($st in 'remote', 'missing', 'stored', 'noanswer') {
        $joined = (Get-ReportLines $st) -join "`n"
        $others = @($want.Keys | Where-Object { $_ -cne $st -and $joined -cmatch [regex]::Escape($want[$_]) })
        T ("report lines for '$st' say that state and no other") ($joined -cmatch [regex]::Escape($want[$st]) -and $others.Count -eq 0) ($joined + ' // also: ' + ($others -join ','))
    }
    $joined = (Get-ReportLines 'remote') -join "`n"
    T 'a network value gets the where-to-look lines' ($joined -match 'Edit environment variables for your account') ''
    $joined = (Get-ReportLines 'missing') -join "`n"
    T 'a missing folder does not get them' ($joined -notmatch 'Edit environment variables for your account') ''
    $ls = Get-ReportLines 'remote'
    T 'the stored value is shown, with the control characters replaced' (($ls -join "`n") -match [regex]::Escape('\\h\s??t')) ($ls -join ' / ')

    # No Add-Type and nothing that compiles: that would use the folder in question.
    $src = [System.Management.Automation.Language.Parser]::ParseFile($MyInvocation.MyCommand.Path, [ref]$null, [ref]$null)
    $cmds = @($src.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { [string]$_.GetCommandName() })
    $banned = @($cmds | Where-Object { $_ -in @('Add-Type', 'New-TemporaryFile', 'Out-File', 'Set-Content', 'Add-Content', 'New-Item', 'Start-Process', 'Invoke-Expression') })
    T 'the tool compiles nothing and writes no file' ($banned.Count -eq 0) ($banned -join ',')

    if ($script:fail -gt 0) { "[FAIL] $($script:fail) temp_guard self-test expectation(s) unmet"; exit 1 }
    '[OK] temp_guard self-test: a temporary folder that is not on this PC is never opened, a usable local one is chosen in its place or the caller stops, and a stored setting that names another computer is declared.'
    exit 0
}

if ($Mode -ceq 'Report') {
    foreach ($l in (Get-ReportLines $State)) { $l }
    exit 0
}

$code = 0
try { $code = Get-GuardCode -Candidates @($C1, $C2, $C3) } catch { $code = 0 }
$nowBad = 'ok'
try { $nowBad = Get-Worse (Get-TempVerdict (Get-EnvText 'DZ_TG_TEMP')) (Get-TempVerdict (Get-EnvText 'DZ_TG_TMP')) } catch { $nowBad = 'ok' }
if ($nowBad -cne 'ok' -and $code -ne 0) {
    ''
    if ((Get-EnvText 'DZ_TG_TEMP') -eq '' -and (Get-EnvText 'DZ_TG_TMP') -eq '') { ' [i] No value was handed to this tool (DZ_TG_TEMP, DZ_TG_TMP). The batch files set them; run by hand, set them to the TEMP and TMP to be judged.' }
    if ($nowBad -ceq 'remote') { ' [!!] This account''s temporary folder is not set to a plain folder on this PC (a network or device location, or not a full folder path):' }
    else { ' [!!] This account''s temporary folder is set to a folder that is not there:' }
    '        TEMP = ' + (Format-Shown (Get-EnvText 'DZ_TG_TEMP'))
    '        TMP  = ' + (Format-Shown (Get-EnvText 'DZ_TG_TMP'))
    '      The audit will NOT keep its working files there.'
    if ($code -eq 54) {
        '      No other temporary folder on this PC could be found to use in its place.'
        '      WHAT TO DO: in this window, set TEMP and TMP to a folder on this PC that exists'
        '      (for example:  set "TEMP=C:\Windows\Temp"  and  set "TMP=C:\Windows\Temp" ),'
        '      then start the audit again.'
    } else {
        '      This run uses a temporary folder on this PC in its place, and says so in the report.'
        '      This Command Prompt window keeps that setting until it is closed.'
    }
    ''
}
exit $code
