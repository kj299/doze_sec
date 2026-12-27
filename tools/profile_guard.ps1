# profile_guard.ps1 -- are this account's profile folders on this PC?
#
# PowerShell itself opens what USERPROFILE and LOCALAPPDATA name as it
# starts, before the first line of any tool runs (measured on Windows
# PowerShell 5.1: one SMB connection for either variable on a network path).
# Both are this window's own values, so anything running as the account can
# set them. Set to \\host\share, every PowerShell this audit starts would
# connect to that computer and offer it this account's sign-in.
#
# So the batch files look at the two values with cmd alone first (a plain
# drive-letter path with no double quote in it, whose drive is not a mapped
# one, starts nothing here; whether the folder is there is not asked).
# Only when one is NOT such a path is this tool started, and then with both
# variables set to the SYSTEM account's profile folder -- a folder that is
# always there and that only administrators can write (measured: PowerShell
# MAKES a profile folder that is missing, and reads its module folder from
# below it) -- and with the two values in question handed over as
# DZ_PG_USERPROFILE and DZ_PG_LOCALAPPDATA.
#
# What to use in their place is not taken from the environment: Windows
# keeps its own record of where each account's profile is (ProfileList, a
# key only administrators can write). The batch file offers candidates, and
# one is accepted only when it IS that recorded folder, on a local drive,
# with its AppData\Local there. The candidates arrive as DZ_PG_C1 and
# DZ_PG_C2 (not as arguments: a value ending in a backslash would swallow
# the quote after it).
#
# The answer is the exit code:
#   70      both values are folders on this PC after all (cmd refuses
#           some local spellings, such as forward slashes; where net.exe
#           may not run, every run comes here):
#           nothing to change
#   71, 72  a value was not a plain folder path on this PC (a network or
#           device path, a mapped drive, not a full path): use candidate 1 / 2
#   81, 82  a value named a drive or a folder that is not there: use
#           candidate 1 / 2
#   74      no candidate is the recorded profile folder, or a candidate
#           holds a double quote: the caller stops
# Any other code is no answer, and the caller stops.
#
# -Mode Report prints the lines for the report (-State remote|missing|
# noanswer); the caller raises the finding beside it.
[CmdletBinding()]
param(
    [string]$Mode = 'Guard',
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

# Is there a folder at this LOCAL path? Asked only after Get-PathLocality
# said local. A self-test names the answer in $script:DirProbe.
function Test-LocalDir {
    param([string]$Path)
    if (-not (Test-LocalFilePath $Path)) { return $false }
    if ($script:DirProbe) { return [bool](& $script:DirProbe $Path) }
    try { return [bool](Test-Path -LiteralPath $Path -PathType Container -ErrorAction Stop) } catch { return $false }
}

# A text value under HKCU, as stored (no variables filled in). '' when there
# is none or it cannot be read: evidence for the report, never a decision.
# A self-test names it in $script:RegProbe.
function Get-UserRegText {
    param([string]$SubKey, [string]$Name)
    if ($script:RegProbe) { return [string](& $script:RegProbe $SubKey $Name) }
    try {
        $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($SubKey)
        if ($null -eq $k) { return '' }
        try {
            $v = $k.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        } finally { $k.Close() }
        if ($null -eq $v) { return '' }
        return [string]$v
    } catch { return '' }
}

# Where Windows itself records this account's profile folder
# (HKLM ...\ProfileList\<this account's SID>\ProfileImagePath). '' when it
# cannot be read or still holds a variable after %SystemDrive% is filled in
# from the system folder Windows reports (not from the environment).
# A self-test names it in $script:RecordedProbe.
function Get-RecordedProfile {
    if ($script:RecordedProbe) { return [string](& $script:RecordedProbe) }
    try {
        $sid = [string][Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        if ($sid -cnotmatch '\AS-1-[0-9-]+\z') { return '' }
        $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\' + $sid)
        if ($null -eq $k) { return '' }
        try {
            $v = $k.GetValue('ProfileImagePath', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        } finally { $k.Close() }
        if ($null -eq $v) { return '' }
        $p = [string]$v
        $sysDrive = [string][Environment]::SystemDirectory
        if ($sysDrive.Length -ge 2) { $p = [regex]::Replace($p, '(?i)%SystemDrive%', $sysDrive.Substring(0, 2)) }
        if ($p.Contains('%')) { return '' }
        return $p
    } catch { return '' }
}

# 'ok' (a folder on this PC), 'remote' (a network or device path, a mapped
# drive, or a form that is not a plain drive path), 'missing' (a drive or a
# folder that is not there, or no value).
function Get-FolderVerdict {
    param([string]$Value)
    # Judged exactly as it stands: a value in quotes or padded with spaces
    # is not a plain folder path.
    $v = [string]$Value
    if ($v.Length -eq 0) { return 'missing' }
    if ($v -cmatch '\A[ \t"]|[ \t"]\z') { return 'remote' }
    $loc = Get-PathLocality $v
    if ($loc -ceq 'remote' -or $loc -ceq 'odd') { return 'remote' }
    if ($loc -ceq 'absent') { return 'missing' }
    if (Test-LocalDir $v) { return 'ok' }
    return 'missing'
}

# Are two folder paths the same text, but for the case of letters?
# Compared by character code, nothing trimmed: the batch file sets the
# candidate as it stands.
function Test-SameFolderText {
    param([string]$A, [string]$B)
    $x = [string]$A
    $y = [string]$B
    if ($x.Length -eq 0 -or $y.Length -eq 0) { return $false }
    return [string]::Equals($x, $y, [StringComparison]::OrdinalIgnoreCase)
}

# 'fine' when both values in question are folders on this PC (cmd
# refuses some local spellings, and a PC where net.exe may not run sends
# every run here), 'remote' when either is not a plain folder on this PC, else
# 'missing'.
function Get-ProfileKind {
    $u = Get-FolderVerdict (Get-EnvText 'DZ_PG_USERPROFILE')
    $l = Get-FolderVerdict (Get-EnvText 'DZ_PG_LOCALAPPDATA')
    if ($u -ceq 'remote' -or $l -ceq 'remote') { return 'remote' }
    if ($u -ceq 'ok' -and $l -ceq 'ok') { return 'fine' }
    return 'missing'
}

# The whole decision, as the exit code. Pure but for the probes above.
function Get-GuardCode {
    param([string[]]$Candidates)
    # The batch file writes BOTH candidates into lines it then reads, so a
    # double quote in either, chosen or not, would become part of a command.
    foreach ($cand in $Candidates) { if (([string]$cand).IndexOf([char]34) -ge 0) { return 74 } }
    $kind = Get-ProfileKind
    if ($kind -ceq 'fine') { return 70 }
    $base = 70
    if ($kind -ceq 'missing') { $base = 80 }
    $rec = Get-RecordedProfile
    if ($rec.Length -eq 0) { return 74 }
    if ((Get-FolderVerdict $rec) -cne 'ok') { return 74 }
    if (-not (Test-LocalDir ($rec.TrimEnd([char]92) + '\AppData\Local'))) { return 74 }
    for ($i = 0; $i -lt $Candidates.Count; $i++) {
        $c = [string]$Candidates[$i]
        if ($c.Length -eq 0) { continue }
        if (Test-SameFolderText $c $rec) { return ($base + $i + 1) }
    }
    return 74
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
    param([string]$Kind)
    $out = New-Object System.Collections.ArrayList
    if ($Kind -ceq 'remote') {
        [void]$out.Add(' [WARNING] This window''s profile folder setting (USERPROFILE or LOCALAPPDATA) was not a plain folder on this PC (it named a network or device location or a mapped drive, or was not a full folder path). PowerShell opens what these name as it starts, so every check of this audit would have connected wherever that leads and offered it this account''s sign-in. The audit did NOT use it.')
    } elseif ($Kind -ceq 'missing') {
        [void]$out.Add(' [WARNING] This window''s profile folder setting (USERPROFILE or LOCALAPPDATA) named a drive or a folder that is not there. The checks of this account''s own folders would have looked at nothing. The audit did NOT use it.')
    } else {
        [void]$out.Add(' [WARNING] The check of this account''s profile folder setting was NOT performed (no answer was recorded). The audit used the values shown below without knowing where they lead.')
    }
    [void]$out.Add('   [INFO] This run used: USERPROFILE = ' + (Format-Shown (Get-EnvText 'USERPROFILE')) + ' ; LOCALAPPDATA = ' + (Format-Shown (Get-EnvText 'LOCALAPPDATA')))
    [void]$out.Add('   [INFO] Windows records this account''s profile folder as: ' + (Format-Shown (Get-RecordedProfile)))
    [void]$out.Add('   [INFO] Stored for this sign-in (HKCU\Volatile Environment): USERPROFILE = ' + (Format-Shown (Get-UserRegText 'Volatile Environment' 'USERPROFILE')) + ' ; LOCALAPPDATA = ' + (Format-Shown (Get-UserRegText 'Volatile Environment' 'LOCALAPPDATA')))
    [void]$out.Add('   [INFO] Stored account settings (HKCU\Environment): USERPROFILE = ' + (Format-Shown (Get-UserRegText 'Environment' 'USERPROFILE')) + ' ; LOCALAPPDATA = ' + (Format-Shown (Get-UserRegText 'Environment' 'LOCALAPPDATA')))
    if ($Kind -ceq 'remote' -or $Kind -ceq 'missing') {
        [void]$out.Add('   [INFO] The values this window held when the audit started are in the console output of this run. Windows sets both from its own record at sign-in and nothing ordinary changes them. If you did not set this, treat it as a sign that something on this account, or the program that opened this window, changed it.')
        [void]$out.Add('   [INFO] To look: Settings, search "environment variables", "Edit environment variables for your account". Neither USERPROFILE nor LOCALAPPDATA should be listed there.')
    }
    return ,$out.ToArray()
}

if ($SelfTest) {
    $script:fail = 0
    function T { param([string]$Name, [bool]$Ok, [string]$Detail = '')
        if ($Ok) { "[OK]   $Name" } else { $script:fail++; "[FAIL] ${Name}: $Detail" } }
    $script:DriveKindProbe = { param($l) if ($l -eq 'Z') { 'Network' } elseif ($l -eq 'Q') { 'NoRootDirectory' } else { 'Fixed' } }
    $script:dirs = @('C:\Users\ann', 'C:\Users\ann\AppData\Local', 'C:\Users\Public', 'C:\Users\Public\AppData\Local')
    $script:asked = New-Object System.Collections.ArrayList
    $script:DirProbe = { param($p) [void]$script:asked.Add([string]$p); return ($script:dirs -contains $p) }
    $script:envT = @{}
    $script:EnvProbe = { param($n) return [string]$script:envT[$n] }
    $script:recorded = 'C:\Users\ann'
    $script:RecordedProbe = { return [string]$script:recorded }
    $script:regT = @{}
    $script:RegProbe = { param($s, $n) return [string]$script:regT[($s + '|' + $n)] }
    $cands = @('C:\Users\ann', 'C:\Users\ann')

    function Run-Case { param([string]$Up, [string]$Lad, [string[]]$Cs = $cands, [string]$Rec = 'C:\Users\ann')
        $script:envT = @{ DZ_PG_USERPROFILE = $Up; DZ_PG_LOCALAPPDATA = $Lad; USERPROFILE = 'C:\Windows\System32\config\systemprofile'; LOCALAPPDATA = 'C:\Windows\System32\config\systemprofile\AppData\Local' }
        $script:recorded = $Rec
        $script:asked.Clear()
        return (Get-GuardCode -Candidates $Cs)
    }
    $goodLad = 'C:\Users\ann\AppData\Local'

    # Every form that is not a folder on this PC, in either variable.
    $bad = @('\\198.51.100.7\s\p', '\\host@SSL\DavWWWRoot\p', '\\?\UNC\host\s\p', 'Z:\p', '\\.\C:\p', '//?/C:/../UNC/h/s', '\\?\C:\a\..\p', 'C:p', '\p', 'C:\p:s', '\\.\pipe\x', '\\?\GLOBALROOT\Device\Mup\h\s')
    foreach ($b in $bad) {
        $rc = Run-Case $b $goodLad
        $touched = @($script:asked | Where-Object { $_ -eq $b -or $_.StartsWith($b) }).Count
        T ("USERPROFILE = $b : the recorded profile is used (71), and the value was never opened") ($rc -eq 71 -and $touched -eq 0) "rc=$rc touched=$touched"
        $rc = Run-Case 'C:\Users\ann' $b
        $touched = @($script:asked | Where-Object { $_ -eq $b -or $_.StartsWith($b) }).Count
        T ("LOCALAPPDATA = $b alone: 71, never opened") ($rc -eq 71 -and $touched -eq 0) "rc=$rc touched=$touched"
    }
    $rc = Run-Case 'Q:\p' $goodLad
    T 'USERPROFILE on a drive letter that is not there: missing (81)' ($rc -eq 81) "$rc"
    $rc = Run-Case 'C:\Users\gone' 'C:\Users\gone\AppData\Local'
    T 'both on a local folder that is not there: missing (81)' ($rc -eq 81) "$rc"
    $rc = Run-Case '' ''
    T 'no value at all: missing (81)' ($rc -eq 81) "$rc"
    $rc = Run-Case 'C:\Users\gone' '\\h\s\l'
    T 'one missing and one on the network: the network one decides (71)' ($rc -eq 71) "$rc"
    $rc = Run-Case 'C:/Users/ann' $goodLad
    T 'forward slashes, and the pretend disk has no such folder: 81, never 74' ($rc -eq 81) "$rc"
    $script:dirs += 'C:/Users/ann'
    $rc = Run-Case 'C:/Users/ann' $goodLad
    T 'forward slashes naming a folder that is there (cmd refused it, it is on this PC): 70' ($rc -eq 70) "$rc"
    $script:dirs = @('C:\Users\ann', 'C:\Users\ann\AppData\Local', 'C:\Users\Public', 'C:\Users\Public\AppData\Local')
    $script:dirs += ('C:\Users\ann' + [char]34)
    $rc = Run-Case ('C:\Users\ann' + [char]34) $goodLad
    T 'a value with a double quote in it is never kept, even when a folder answers to it (71)' ($rc -eq 71) "$rc"
    $script:dirs = @('C:\Users\ann', 'C:\Users\ann\AppData\Local', 'C:\Users\Public', 'C:\Users\Public\AppData\Local')

    # A candidate is accepted only when it IS the folder Windows records.
    $rc = Run-Case '\\h\s\p' $goodLad @('C:\Users\Public', 'C:\Users\ann')
    T 'a candidate that is a real local folder but not the recorded profile is passed over: candidate 2 (72)' ($rc -eq 72) "$rc"
    $rc = Run-Case '\\h\s\p' $goodLad @('C:\Users\Public', 'C:\Users\Public')
    T 'no candidate is the recorded profile: 74, the caller stops' ($rc -eq 74) "$rc"
    $rc = Run-Case '\\h\s\p' $goodLad @('c:\users\ANN', '')
    T 'a candidate that differs only in the case of letters is the same folder (71)' ($rc -eq 71) "$rc"
    $rc = Run-Case '\\h\s\p' $goodLad @('C:\Users\ann\', 'C:\Users\ann ')
    T 'a candidate with a backslash or a space at the end is not taken as it stands (74)' ($rc -eq 74) "$rc"
    $rc = Run-Case '\\h\s\p' $goodLad @(('C:\Users\ann' + [char]0x00AD), ('C:\Users\' + [char]0x212A + 'nn'))
    T 'a candidate with a soft hyphen or a look-alike letter is NOT the same folder (74)' ($rc -eq 74) "$rc"
    $rc = Run-Case '\\h\s\p' $goodLad @('\\h\s\p', 'Z:\p') '\\h\s\p'
    T 'a recorded profile that is itself not on this PC is never used, and never opened: 74' ($rc -eq 74 -and @($script:asked | Where-Object { $_.StartsWith('\\') -or $_.StartsWith('Z:') }).Count -eq 0) "rc=$rc asked=$($script:asked -join '|')"
    $rc = Run-Case '\\h\s\p' $goodLad $cands ''
    T 'no recorded profile: 74' ($rc -eq 74) "$rc"
    $rc = Run-Case '\\h\s\p' $goodLad @('C:\Users\gone', 'C:\Users\gone') 'C:\Users\gone'
    T 'a recorded profile folder that is not there: 74' ($rc -eq 74) "$rc"
    $script:dirs = @('C:\Users\ann')
    $rc = Run-Case '\\h\s\p' $goodLad
    T 'a recorded profile with no AppData\Local in it: 74' ($rc -eq 74) "$rc"
    $script:dirs = @('C:\Users\ann', 'C:\Users\ann\AppData\Local', 'C:\Users\Public', 'C:\Users\Public\AppData\Local')
    $rc = Run-Case '\\h\s\p' $goodLad @('', '')
    T 'no candidate offered: 74' ($rc -eq 74) "$rc"
    foreach ($rcAny in @((Run-Case '\\h\s\p' $goodLad), (Run-Case 'Q:\p' $goodLad), (Run-Case '' '' @('', '')), (Run-Case '\\h\s\p' '\\h\s\q'), (Run-Case 'C:\Users\ann' 'Z:\l'))) {
        T ("a value that is not a folder on this PC never gets the answer that nothing needs doing: $rcAny") ($rcAny -in @(71, 72, 81, 82, 74)) "$rcAny"
    }
    # Both values are folders on this PC: only cmd's own look sent
    # the run here (net.exe may not run on this PC), so nothing needs doing.
    $rc = Run-Case 'C:\Users\ann' $goodLad
    T 'both values are folders on this PC: 70, they are kept as they are' ($rc -eq 70) "$rc"
    $rc = Run-Case 'C:\Users\Public' 'C:\Users\Public\AppData\Local' @('', '') ''
    T 'both local, and it does not depend on a candidate or on the record: 70' ($rc -eq 70) "$rc"
    $rc = Run-Case 'C:\Users\ann' 'C:\Users\ann\nothing'
    T 'one of the two is a local folder that is not there: not 70 (81)' ($rc -eq 81) "$rc"
    $rc = Run-Case 'C:\Users\ann' ''
    T 'one of the two is not set: not 70 (81)' ($rc -eq 81) "$rc"
    # A double quote in EITHER candidate stops the run: the batch file
    # writes both into lines it reads, whichever is chosen.
    $q = [string][char]34
    $rc = Run-Case '\\h\s\p' $goodLad @('C:\Users\ann', ('x' + $q + ' & (rem) else set ' + $q + 'USERPROFILE=\\h\s\p'))
    T 'a double quote in the candidate that would NOT be chosen: 74, never 71' ($rc -eq 74) "$rc"
    $rc = Run-Case '\\h\s\p' $goodLad @(('C:\Users\ann' + $q), 'C:\Users\ann')
    T 'a double quote in the first candidate: 74, never 72' ($rc -eq 74) "$rc"
    $rc = Run-Case 'C:\Users\ann' $goodLad @(('a' + $q), '')
    T 'a double quote in a candidate, both values local: 74 comes before 70' ($rc -eq 74) "$rc"
    $script:envT = @{ DZ_PG_USERPROFILE = 'Q:\p'; DZ_PG_LOCALAPPDATA = $goodLad; USERPROFILE = 'C:\Users\ann'; LOCALAPPDATA = $goodLad }
    T 'the values in question are read from DZ_PG_*, never from this process''s own USERPROFILE (81; its own would give 70)' ((Get-GuardCode -Candidates $cands) -eq 81) ''
    $script:envT = @{ DZ_PG_USERPROFILE = 'C:\Users\ann'; DZ_PG_LOCALAPPDATA = $goodLad; USERPROFILE = '\\h\s\p'; LOCALAPPDATA = 'Q:\l' }
    T '...in the other direction too (70; its own would give 71)' ((Get-GuardCode -Candidates $cands) -eq 70) ''

    # The report lines: one WARNING each, the rest INFO, all printable.
    $script:envT = @{ USERPROFILE = 'C:\Users\ann'; LOCALAPPDATA = $goodLad }
    $script:regT = @{ 'Environment|USERPROFILE' = ('\\h\s' + [char]7 + [char]0x202E + 'p') }
    foreach ($st in 'remote', 'missing', 'noanswer') {
        $ls = Get-ReportLines $st
        $w = @($ls | Where-Object { $_ -match '\[WARNING\]' }).Count
        $np = @($ls | Where-Object { $_ -cmatch '[^\x20-\x7E]' }).Count
        T ("report lines for '$st': exactly one WARNING, the rest INFO, all printable") ($w -eq 1 -and $np -eq 0 -and @($ls | Where-Object { $_ -notmatch '\[WARNING\]|\[INFO\]' }).Count -eq 0) "w=$w np=$np"
    }
    $want = @{ remote = 'was not a plain folder on this PC'; missing = 'a drive or a folder that is not there'; noanswer = 'NOT performed' }
    foreach ($st in 'remote', 'missing', 'noanswer') {
        $joined = (Get-ReportLines $st) -join "`n"
        $others = @($want.Keys | Where-Object { $_ -cne $st -and $joined -cmatch [regex]::Escape($want[$_]) })
        T ("report lines for '$st' say that state and no other") ($joined -cmatch [regex]::Escape($want[$st]) -and $others.Count -eq 0) ($joined + ' // also: ' + ($others -join ','))
    }
    $ls = Get-ReportLines 'remote'
    T 'a stored value is shown, with the control characters replaced' (($ls -join "`n") -match [regex]::Escape('\\h\s??p')) ($ls -join ' / ')
    T 'the recorded profile and the values the run used are shown' ((($ls -join "`n") -match 'records this account''s profile folder as: C:\\Users\\ann') -and (($ls -join "`n") -match 'This run used: USERPROFILE = C:\\Users\\ann')) ($ls -join ' / ')

    # No Add-Type and nothing that writes.
    $src = [System.Management.Automation.Language.Parser]::ParseFile($MyInvocation.MyCommand.Path, [ref]$null, [ref]$null)
    $cmds = @($src.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { [string]$_.GetCommandName() })
    $banned = @($cmds | Where-Object { $_ -in @('Add-Type', 'New-TemporaryFile', 'Out-File', 'Set-Content', 'Add-Content', 'New-Item', 'Start-Process', 'Invoke-Expression') })
    T 'the tool compiles nothing and writes no file' ($banned.Count -eq 0) ($banned -join ',')

    if ($script:fail -gt 0) { "[FAIL] $($script:fail) profile_guard self-test expectation(s) unmet"; exit 1 }
    '[OK] profile_guard self-test: a profile folder setting that is not on this PC is never opened; the folder Windows records is used in its place only when a candidate IS that folder, and otherwise the caller stops.'
    exit 0
}

if ($Mode -ceq 'Report') {
    foreach ($l in (Get-ReportLines $State)) { $l }
    exit 0
}

$code = 0
try { $code = Get-GuardCode -Candidates @((Get-EnvText 'DZ_PG_C1'), (Get-EnvText 'DZ_PG_C2')) } catch { $code = 0 }
if ($code -eq 70) { exit 70 }
$kindNow = 'remote'
try { $kindNow = Get-ProfileKind } catch { $kindNow = 'remote' }
''
if ((Get-EnvText 'DZ_PG_USERPROFILE') -eq '' -and (Get-EnvText 'DZ_PG_LOCALAPPDATA') -eq '') { ' [i] No value was handed to this tool (DZ_PG_USERPROFILE, DZ_PG_LOCALAPPDATA). The batch files set them; run by hand, set them to the values to be judged.' }
if ($kindNow -cne 'missing') { ' [!!] This window''s profile folder setting is not a plain folder on this PC (a network or device location, a mapped drive, or not a full folder path):' }
else { ' [!!] This window''s profile folder setting names a drive or a folder that is not there:' }
'        USERPROFILE  = ' + (Format-Shown (Get-EnvText 'DZ_PG_USERPROFILE'))
'        LOCALAPPDATA = ' + (Format-Shown (Get-EnvText 'DZ_PG_LOCALAPPDATA'))
'      PowerShell opens what these name as it starts. The audit will NOT start it with them.'
$recShown = ''
try { $recShown = Get-RecordedProfile } catch { $recShown = '' }
if ($code -eq 71 -or $code -eq 72 -or $code -eq 81 -or $code -eq 82) {
    '      Windows records this account''s profile folder as ' + (Format-Shown $recShown) + ' .'
    '      This run uses that folder, and says so in the report.'
    '      This Command Prompt window keeps that setting until it is closed.'
} else {
    $code = 74
    '      The folder Windows records for this account (' + (Format-Shown $recShown) + ') could not be'
    '      confirmed as a folder on this PC that this window could use in their place'
    '      (or USERNAME, HOMEDRIVE, HOMEPATH or SystemDrive in this window holds a'
    '      double quote).'
    '      WHAT TO DO: open a new Command Prompt from the Start menu and run the audit there.'
    '      If the same message appears, something sets these values at every sign-in:'
    '      Settings, search "environment variables", "Edit environment variables for your account",'
    '      and remove a USERPROFILE or LOCALAPPDATA line from the upper list.'
}
''
exit $code
