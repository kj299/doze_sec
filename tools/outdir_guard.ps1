# outdir_guard.ps1 -- only administrators may write to the elevated audit's
# output folder. Called by both bats before anything reads or writes it.
#
# WHY. The elevated audit keeps its output in C:\SecurityAudit, made with a
# plain mkdir. MEASURED on a windows-latest runner (2026-12-25,
# .github/ci/runner_facts.ps1): a folder an administrator makes under C:\
# inherits  Authenticated Users: Modify  on itself, on every subfolder and on
# every file. So any account on the PC, or anything running as one, could
# change what the elevated audit then READS and RUNS from that folder:
#   ThreatLists\ttp_generated_checks.bat   Section 18 calls it
#   ThreatLists\ioc_*.txt, ttp_manifest.txt  a line removed is a check gone
#   baseline.snapshot                      an edit hides a change
#   Undo_<ts>.bat, Remediation_<ts>.ps1    the owner runs these elevated
# and could read every report (what the audit found on this PC).
#
# WHAT IT DOES, elevated:
#   folder absent    made WITH its rules, so there is no moment between the
#                    mkdir and the rule (Directory.CreateDirectory(path,
#                    security): measured)                        -> created
#   folder secure    owner Administrators or SYSTEM, inheritance off, nobody
#                    else may write: the account running this audit is given
#                    read if it has none                          -> ok
#   folder open      the state every PC that ran an earlier version is in.
#                    The rules are set on the top folder FIRST (nothing new
#                    can be planted), the tree is walked for links, every
#                    child is given back to Administrators and told to
#                    inherit, and every child is read back        -> hardened
#   a link           the folder itself, or anything in an open tree, is a
#                    junction or a symbolic link: a link planted while the
#                    folder was open still leads to a place its maker can
#                    write, whatever rule the folder carries      -> refused
#   cannot verify    a rule could not be set or read back         -> refused
# A refusal after the top folder was locked leaves a marker file in it
# (dz_outdir_hardening.pending), so the next run checks the contents again
# instead of reading the locked top folder as the whole answer.
# Not elevated it changes nothing                                 -> not-elevated
#
# THE RULES: SYSTEM and Administrators full control; the account that ran
# the audit read and execute (so its owner can open a report with an
# ordinary double-click: without administrator rights the Administrators
# rule does not apply to them). Accounts given read by an earlier run keep
# it, and only when the folder was already secure: a rule found on an OPEN
# folder may be one its attacker wrote. Nobody else may read: a report tells
# another account on the PC what was detected (owner's decision 2026-12-25).
#
# MEASURED, and why each step is what it is:
#   - icacls <folder> /inheritance:r /grant:r ... /T left a file already
#     there with a protected, EMPTY rule list. So the rules go on the top
#     folder only, and children are reset to inherit (icacls <folder>\*
#     /reset /T /C /L), which also drops a rule a child carried of its own
#     (Everyone: full, inheritance off -- measured).
#   - /L: the reset names a junction in the tree and leaves its target alone.
#   - Rules are written by SID. icacls prints localized NAMES, so nothing
#     here reads its words: every result is read back through Get-Acl.
#
# NOT CLOSED: a program that opened the folder while it was open keeps that
# handle until it exits, and can still create files through it. It ends at
# the next restart. The note says so on the run that hardens.
#
# SAFETY. This changes access rules through a whole tree, so it refuses any
# path but <drive>:\SecurityAudit (and the dz_ci_outdir_* folders its CI
# cases make): pointed at C:\ or a profile it would lock a machine's owner
# out of their own files.
#
# OUTPUT. -StateFile gets one word the bat reads with set /p: created, ok,
# hardened, refused or not-elevated (and, with -CreateOnly, present: a
# folder is there and was not looked at further). -NoteFile gets the lines the bat prints
# (console for refused, the report otherwise). Exit 0, or 1 for refused.
# Windows PowerShell 5.1. Pure ASCII.

[CmdletBinding()]
param(
    [string]$Path = '',
    [string]$StateFile = '',
    [string]$NoteFile = '',
    [switch]$CreateOnly,
    [switch]$SelfTest
)
$ErrorActionPreference = 'Stop'

$script:SidAdmins = 'S-1-5-32-544'
$script:SidSystem = 'S-1-5-18'
$script:SidTrustedInstaller = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
# What a reader holds: ReadData/ListDirectory 0x1, ReadExtendedAttributes 0x8,
# ExecuteFile/Traverse 0x20, ReadAttributes 0x80, ReadPermissions 0x20000,
# Synchronize 0x100000, and the generic forms of read (0x80000000) and
# execute (0x20000000), written in decimal: 0x80000000 is a NEGATIVE number
# to PowerShell.
$script:ReadMask = [int64](0x1 -bor 0x8 -bor 0x20 -bor 0x80 -bor 0x20000 -bor 0x100000) -bor [int64]2147483648 -bor [int64]536870912
$script:MaxVerify = 100000

function Test-SameText { param([string]$A, [string]$B) return [string]::Equals([string]$A, [string]$B, [StringComparison]::Ordinal) }

# PURE. May this SID write to the audit's folder?
function Test-TrustedSid {
    param([string]$Sid)
    return ((Test-SameText $Sid $script:SidAdmins) -or (Test-SameText $Sid $script:SidSystem) -or (Test-SameText $Sid $script:SidTrustedInstaller))
}

# PURE. Does this allow-rule give more than read? Rights is the access mask
# as a number; the sign bit of a 32-bit mask is GENERIC_READ.
function Test-WriteRights {
    param([int64]$Rights)
    $r = [int64]$Rights
    if ($r -lt 0) { $r = $r + 4294967296 }
    return (($r -band (-bnot $script:ReadMask)) -ne 0)
}

# PURE. The verdict on a folder's owner and rules.
#   $Owner: SID text. $Protected: inheritance is off. $Rules: objects with
#   Sid, Rights (number), Allow (bool).
# Returns @{ Secure = bool; Why = text; Readers = SIDs holding read only }.
function Get-AclVerdict {
    param([string]$Owner, [bool]$Protected, $Rules)
    $why = New-Object System.Collections.Generic.List[string]
    $readers = New-Object System.Collections.Generic.List[string]
    if (-not (Test-TrustedSid $Owner)) { $why.Add('its owner (' + $Owner + ') is not Administrators or SYSTEM, and an owner can always change the rules') }
    if (-not $Protected) { $why.Add('it inherits its rules from the folder above it') }
    foreach ($r in @($Rules)) {
        if ($null -eq $r) { continue }
        if (-not [bool]$r.Allow) { continue }
        $sid = [string]$r.Sid
        if (Test-TrustedSid $sid) { continue }
        if (Test-WriteRights ([int64]$r.Rights)) { $why.Add($sid + ' may write to it') }
        elseif ($sid -cmatch '\AS-1-5-21-[0-9\-]+\z' -and -not $readers.Contains($sid)) { $readers.Add($sid) }
    }
    return @{ Secure = ($why.Count -eq 0); Why = ($why -join '; '); Readers = $readers.ToArray() }
}

# PURE. Is this a path the guard may change? <drive>:\SecurityAudit, or a
# CI folder directly under a drive root.
function Test-GuardedPath {
    param([string]$P)
    return (([string]$P) -cmatch '\A[A-Za-z]:\\(SecurityAudit|dz_ci_outdir_[A-Za-z0-9_]{1,40})\z')
}

# PURE. A verdict on a child after the reset: it must inherit, carry no rule
# of its own, and belong to a trusted owner.
function Get-ChildVerdict {
    param([string]$Owner, [bool]$Protected, [int]$OwnRules)
    if (-not (Test-TrustedSid $Owner)) { return 'its owner is still ' + $Owner }
    if ($Protected) { return 'it still keeps rules of its own (inheritance off)' }
    if ($OwnRules -gt 0) { return 'it still carries ' + $OwnRules + ' rule(s) of its own' }
    return ''
}

function ConvertTo-ShownText { param([string]$s) return (([string]$s) -replace '[^\x20-\x7E]', '?') }

function Write-OutFile {
    param([string]$File, [string[]]$Lines)
    if (-not $File) { return }
    [IO.File]::WriteAllLines($File, [string[]]@($Lines), [Text.Encoding]::ASCII)
}

function Read-Acl {
    # @{ Owner; Protected; Rules; OwnRules } for a folder or a file, SIDs as
    # text. Throws when it cannot be read.
    param([string]$Target)
    $acl = Get-Acl -LiteralPath $Target -ErrorAction Stop
    $sidType = [System.Security.Principal.SecurityIdentifier]
    $owner = [string]$acl.GetOwner($sidType).Value
    $rules = New-Object System.Collections.Generic.List[object]
    $own = 0
    foreach ($r in @($acl.GetAccessRules($true, $true, $sidType))) {
        $rules.Add([pscustomobject]@{ Sid = [string]$r.IdentityReference.Value; Rights = [int64][int]$r.FileSystemRights; Allow = ([string]$r.AccessControlType -eq 'Allow') })
        if (-not $r.IsInherited) { $own++ }
    }
    return @{ Owner = $owner; Protected = [bool]$acl.AreAccessRulesProtected; Rules = $rules.ToArray(); OwnRules = $own }
}

function New-FolderSecurity {
    param([string[]]$ReaderSids)
    $ds = New-Object System.Security.AccessControl.DirectorySecurity
    $ds.SetAccessRuleProtection($true, $false)
    $inh = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $none = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    foreach ($s in @($script:SidSystem, $script:SidAdmins)) {
        $ds.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($s)), [System.Security.AccessControl.FileSystemRights]::FullControl, $inh, $none, $allow)))
    }
    foreach ($s in @($ReaderSids)) {
        if (-not $s -or (Test-TrustedSid $s)) { continue }
        $ds.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($s)), [System.Security.AccessControl.FileSystemRights]::ReadAndExecute, $inh, $none, $allow)))
    }
    $ds.SetOwner((New-Object System.Security.Principal.SecurityIdentifier($script:SidAdmins)))
    return $ds
}

function Get-TreeEntries {
    # Every entry under $Root, never stepping INTO a link. Returns
    # @{ Entries = paths; Links = paths; Truncated = bool }.
    param([string]$Root, [int]$Max)
    $entries = New-Object System.Collections.Generic.List[string]
    $links = New-Object System.Collections.Generic.List[string]
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($Root)
    $truncated = $false
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        foreach ($i in (New-Object System.IO.DirectoryInfo($dir)).EnumerateFileSystemInfos()) {
            if ($entries.Count -ge $Max) { $truncated = $true; break }
            $entries.Add($i.FullName)
            $isLink = (($i.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
            if ($isLink) { $links.Add($i.FullName); continue }
            if (($i.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0) { $stack.Push($i.FullName) }
        }
        if ($truncated) { break }
    }
    return @{ Entries = $entries.ToArray(); Links = $links.ToArray(); Truncated = $truncated }
}

# --- Self-test ----------------------------------------------------------------

if ($SelfTest) {
    $fails = 0
    function T { param([string]$Name, [bool]$Ok, [string]$Detail = '') if ($Ok) { Write-Output "[OK]   $Name" } else { $script:fails++; Write-Output "[FAIL] $Name $Detail" } }
    function Rule { param([string]$Sid, [int64]$Rights, [bool]$Allow = $true) return [pscustomobject]@{ Sid = $Sid; Rights = $Rights; Allow = $Allow } }
    $BA = 'S-1-5-32-544'; $SY = 'S-1-5-18'; $BU = 'S-1-5-32-545'; $AU = 'S-1-5-11'; $WD = 'S-1-1-0'
    $userA = 'S-1-5-21-1326781838-1725453237-3268527573-1001'
    $userB = 'S-1-5-21-1326781838-1725453237-3268527573-1002'
    $FA = 0x1F01FF; $RX = 0x1200A9; $MOD = 0x1301BF

    # The rule lists below are the ones the runner printed (2026-12-25).
    $measuredOpen = @((Rule $AU $MOD), (Rule $AU -536805376), (Rule $SY $FA), (Rule $BA $FA), (Rule $BU $RX))
    $v = Get-AclVerdict -Owner $BA -Protected $false -Rules $measuredOpen
    T 'the folder a plain mkdir makes under C:\ (measured: Authenticated Users may modify) is open' ((-not $v.Secure) -and $v.Why -match 'S-1-5-11 may write' -and $v.Why -match 'inherits its rules') $v.Why
    $v = Get-AclVerdict -Owner $BA -Protected $true -Rules @((Rule $SY $FA), (Rule $BA $FA), (Rule $userA $RX))
    T 'the folder this tool makes is secure, and its reader is named' ($v.Secure -and $v.Readers.Count -eq 1 -and $v.Readers[0] -ceq $userA) ($v.Why + ' / ' + ($v.Readers -join ','))
    $v = Get-AclVerdict -Owner $userA -Protected $true -Rules @((Rule $SY $FA), (Rule $BA $FA))
    T 'the right rules under the wrong owner are open: an owner can rewrite them' ((-not $v.Secure) -and $v.Why -match 'owner') $v.Why
    $v = Get-AclVerdict -Owner $BA -Protected $false -Rules @((Rule $SY $FA), (Rule $BA $FA))
    T 'rules that are inherited are open even when today they name nobody else: the folder above can change' ((-not $v.Secure) -and $v.Why -match 'inherits') $v.Why
    foreach ($case in @(@('modify', $MOD), @('write data alone', 0x2), @('append alone', 0x4), @('delete alone', 0x10000), @('change permissions', 0x40000), @('take ownership', 0x80000), @('delete child', 0x40), @('write attributes', 0x100), @('generic all, the inherit-only form icacls prints as (M)', -536805376), @('generic write', 0x40000000), @('generic all', 0x10000000))) {
        $v = Get-AclVerdict -Owner $BA -Protected $true -Rules @((Rule $SY $FA), (Rule $BA $FA), (Rule $userA ([int64]$case[1])))
        T ('a rule giving another account ' + $case[0] + ' makes the folder open') ((-not $v.Secure) -and $v.Readers.Count -eq 0) $v.Why
    }
    foreach ($case in @(@('read and execute', $RX), @('read', 0x120089), @('generic read', -2147483648), @('generic execute', 0x20000000))) {
        $v = Get-AclVerdict -Owner $BA -Protected $true -Rules @((Rule $SY $FA), (Rule $BA $FA), (Rule $userA ([int64]$case[1])))
        T ('a rule giving another account ' + $case[0] + ' only does not') ($v.Secure -and $v.Readers.Count -eq 1) $v.Why
    }
    $v = Get-AclVerdict -Owner $BA -Protected $true -Rules @((Rule $SY $FA), (Rule $BA $FA), (Rule $BU $RX), (Rule $WD $RX), (Rule $userA $RX), (Rule $userB $RX), (Rule $userA $RX))
    T 'a group that may read is not kept as a reader; each account is kept once' ($v.Secure -and $v.Readers.Count -eq 2) ($v.Readers -join ',')
    $v = Get-AclVerdict -Owner $BA -Protected $true -Rules @((Rule $SY $FA), (Rule $BA $FA), (Rule $userA $FA $false))
    T 'a deny rule opens nothing' ($v.Secure) $v.Why
    $v = Get-AclVerdict -Owner $BA -Protected $true -Rules @((Rule $SY $FA), (Rule $BA $FA), (Rule 'S-1-3-0' $FA))
    T 'CREATOR OWNER with full control is not a trusted writer' (-not $v.Secure) $v.Why
    T 'SYSTEM and TrustedInstaller are trusted owners; a look-alike SID is not' ((Get-AclVerdict -Owner $SY -Protected $true -Rules @()).Secure -and (Get-AclVerdict -Owner $script:SidTrustedInstaller -Protected $true -Rules @()).Secure -and -not (Get-AclVerdict -Owner 'S-1-5-32-5440' -Protected $true -Rules @()).Secure -and -not (Get-AclVerdict -Owner 's-1-5-32-544 ' -Protected $true -Rules @()).Secure) ''
    T 'no rules at all (nobody but the owner) is secure' ((Get-AclVerdict -Owner $BA -Protected $true -Rules @()).Secure) ''

    $okPaths = @('C:\SecurityAudit', 'D:\SecurityAudit', 'C:\dz_ci_outdir_123')
    $badPaths = @('C:\', 'C:', 'C:\Users', 'C:\Users\x\SecurityAudit', 'C:\SecurityAudit\', 'C:\SecurityAudit\selftest', 'C:\securityaudit2', '\\srv\share\SecurityAudit', 'SecurityAudit', 'C:\Windows', 'C:\SecurityAudit\..', 'C:\dz_ci_outdir_', '', 'C:/SecurityAudit', "C:\SecurityAudit`n")
    T 'the guard changes rules only on <drive>:\SecurityAudit or a CI folder' (@($okPaths | Where-Object { -not (Test-GuardedPath $_) }).Count -eq 0) (($okPaths | Where-Object { -not (Test-GuardedPath $_) }) -join ',')
    T 'any other path is refused: a drive, a profile, a subfolder, a share, a relative name' (@($badPaths | Where-Object { Test-GuardedPath $_ }).Count -eq 0) (($badPaths | Where-Object { Test-GuardedPath $_ }) -join ',')

    T 'a child that inherits under a trusted owner passes' ((Get-ChildVerdict -Owner $BA -Protected $false -OwnRules 0) -eq '') ''
    T 'a child that kept its own owner, its own rules or its own rule list does not' ((Get-ChildVerdict -Owner $userA -Protected $false -OwnRules 0) -match 'owner' -and (Get-ChildVerdict -Owner $BA -Protected $true -OwnRules 0) -match 'inheritance off' -and (Get-ChildVerdict -Owner $BA -Protected $false -OwnRules 1) -match '1 rule') ''

    if ($fails) { Write-Output "[FAIL] $fails outdir_guard self-test expectation(s) unmet"; exit 1 }
    Write-Output '[OK] outdir_guard self-test: the measured open folder is open, the folder this tool makes is secure, every way of writing counts and reading does not, an untrusted owner or inherited rules are open, and only the audit''s own folder may be changed.'
    exit 0
}

# --- Main ---------------------------------------------------------------------

$notes = New-Object System.Collections.Generic.List[string]
function Stop-Guard {
    param([string]$State, [int]$Code)
    try { Write-OutFile $NoteFile $notes.ToArray() } catch { }
    try { Write-OutFile $StateFile @($State) } catch { }
    foreach ($n in $notes) { Write-Output $n }
    exit $Code
}
function Stop-Refused {
    param([string]$Why)
    $notes.Add('*** AUDIT NOT PERFORMED -- the output folder ' + (ConvertTo-ShownText $Path) + ' could not be made safe ***')
    $notes.Add('  ' + $Why)
    $notes.Add('  The elevated audit reads its lists from that folder and runs a file in it. Until only')
    $notes.Add('  administrators can write there, another account on this PC could decide what the audit runs.')
    Stop-Guard 'refused' 1
}

if (-not (Test-GuardedPath $Path)) {
    $notes.Add('  outdir_guard: [' + (ConvertTo-ShownText $Path) + '] is not a folder this tool may change (<drive>:\SecurityAudit only).')
    Stop-Guard 'refused' 1
}

$me = [Security.Principal.WindowsIdentity]::GetCurrent()
$elevated = (New-Object Security.Principal.WindowsPrincipal($me)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $elevated) { Stop-Guard 'not-elevated' 0 }
$meSid = [string]$me.User.Value

try {
    # Ask the folder above for the name: Test-Path follows a link, and
    # [IO.Directory]::Exists answers false for what it may not read.
    $parent = [IO.Path]::GetPathRoot($Path)
    $leaf = $Path.Substring($parent.Length)
    $self = $null
    foreach ($i in (New-Object System.IO.DirectoryInfo($parent)).EnumerateFileSystemInfos($leaf)) { if (Test-SameText $i.Name.ToLowerInvariant() $leaf.ToLowerInvariant()) { $self = $i } }
} catch { Stop-Refused ('The drive could not be listed to look for it: ' + (ConvertTo-ShownText $_.Exception.Message)) }

if ($null -eq $self) {
    try { [void][System.IO.Directory]::CreateDirectory($Path, (New-FolderSecurity @($meSid))) }
    catch { Stop-Refused ('It could not be created with its access rules: ' + (ConvertTo-ShownText $_.Exception.Message)) }
    try { $now = Read-Acl $Path; $v = Get-AclVerdict -Owner $now.Owner -Protected $now.Protected -Rules $now.Rules }
    catch { Stop-Refused ('It was created, but its access rules could not be read back: ' + (ConvertTo-ShownText $_.Exception.Message)) }
    if (-not $v.Secure) { Stop-Refused ('It was created, but read back as not safe: ' + $v.Why) }
    $notes.Add('  [INFO] Output folder ' + $Path + ' created: only administrators can write to it; this account can read it.')
    Stop-Guard 'created' 0
}

if (($self.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    Stop-Refused 'It is a link to another place (a junction or a symbolic link), not a folder. Someone made it that way. Look at where it leads (dir /AL on the drive), remove the link, then run the audit again.'
}
if (($self.Attributes -band [System.IO.FileAttributes]::Directory) -eq 0) {
    Stop-Refused 'A FILE with that name is in the way. Move it aside, then run the audit again.'
}
# -CreateOnly (the console-log wrapper): a folder already there is left for
# the full call that follows, which can put what it finds in the report.
if ($CreateOnly) { Stop-Guard 'present' 0 }

try { $was = Read-Acl $Path; $verdict = Get-AclVerdict -Owner $was.Owner -Protected $was.Protected -Rules $was.Rules }
catch { Stop-Refused ('Its access rules could not be read: ' + (ConvertTo-ShownText $_.Exception.Message)) }

# A run that locked the top folder and then had to stop (a link, too many
# files) leaves this marker in it. Without it the next run would read the
# top folder as safe and never look at what it holds. Only an administrator
# can make or remove it once the folder is locked.
$marker = $Path + '\dz_outdir_hardening.pending'
$resume = $false
try { foreach ($i in (New-Object System.IO.DirectoryInfo($Path)).EnumerateFileSystemInfos('dz_outdir_hardening.pending')) { $resume = $true } }
catch { Stop-Refused ('It could not be listed: ' + (ConvertTo-ShownText $_.Exception.Message)) }

if ($verdict.Secure -and -not $resume) {
    # The few folders the audit itself makes must not be links either. On a
    # secure folder only an administrator could have made one.
    foreach ($sub in @('ThreatLists', 'SmartData', 'EventExports', 'selftest')) {
        try {
            foreach ($i in (New-Object System.IO.DirectoryInfo($Path)).EnumerateFileSystemInfos($sub)) {
                if (($i.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { Stop-Refused ('Its subfolder ' + $sub + ' is a link to another place. Remove the link, then run the audit again.') }
            }
        } catch { Stop-Refused ('It could not be listed: ' + (ConvertTo-ShownText $_.Exception.Message)) }
    }
    $has = $false
    foreach ($r in @($verdict.Readers)) { if (Test-SameText $r $meSid) { $has = $true } }
    if (-not $has -and -not (Test-TrustedSid $meSid)) {
        try {
            [System.IO.Directory]::SetAccessControl($Path, (New-FolderSecurity (@($verdict.Readers) + @($meSid))))
            $notes.Add('  [INFO] Output folder ' + $Path + ': this account was given read access to the reports.')
        } catch { $notes.Add('  [INFO] Output folder ' + $Path + ': this account could not be given read access (' + (ConvertTo-ShownText $_.Exception.Message) + '); open the reports from an elevated window.') }
    }
    Stop-Guard 'ok' 0
}

# --- The folder is open: the state an earlier version left it in. ---
# 1. The top folder first, so nothing new can be planted while the rest runs.
$whyOpen = $verdict.Why
if ($verdict.Secure) { $whyOpen = 'an earlier run locked the folder but had to stop before it finished checking what the folder holds' }
else {
    try { [System.IO.Directory]::SetAccessControl($Path, (New-FolderSecurity @($meSid))) }
    catch { Stop-Refused ('Its access rules could not be set: ' + (ConvertTo-ShownText $_.Exception.Message)) }
    try { $now = Read-Acl $Path; $v = Get-AclVerdict -Owner $now.Owner -Protected $now.Protected -Rules $now.Rules }
    catch { Stop-Refused ('Its access rules were set, but could not be read back: ' + (ConvertTo-ShownText $_.Exception.Message)) }
    if (-not $v.Secure) { Stop-Refused ('Its access rules were set, but read back as not safe: ' + $v.Why) }
}
# The marker: a file a standard user left under this name is replaced. A
# folder or a link under this name cannot be, and is refused.
try {
    foreach ($i in (New-Object System.IO.DirectoryInfo($Path)).EnumerateFileSystemInfos('dz_outdir_hardening.pending')) {
        if ((($i.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) -or (($i.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0)) { throw 'a folder or a link named dz_outdir_hardening.pending is in it; remove it' }
        $i.Attributes = [System.IO.FileAttributes]::Normal
        $i.Delete()
    }
    $fs = [System.IO.File]::Open($marker, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    $fs.Dispose()
} catch { Stop-Refused ('The folder was locked, but the note that its contents are still unchecked could not be written: ' + (ConvertTo-ShownText $_.Exception.Message)) }

# 2. Links. One made while the folder was open still leads where its maker
#    can write.
try { $tree = Get-TreeEntries -Root $Path -Max ($script:MaxVerify + 1) }
catch { Stop-Refused ('What it holds could not be listed: ' + (ConvertTo-ShownText $_.Exception.Message)) }
if (@($tree.Links).Count -gt 0) {
    $shown = (@($tree.Links | Select-Object -First 5) | ForEach-Object { ConvertTo-ShownText $_ }) -join ' ; '
    Stop-Refused ('It holds ' + @($tree.Links).Count + ' link(s) to other places, made while any account could write here: ' + $shown + '. The folder is now locked, so no more can be added. Remove each link (rmdir for a folder link, del for a file link: that removes the link, not what it leads to), then run the audit again.')
}
if ($tree.Truncated) {
    Stop-Refused ('It holds more than ' + $script:MaxVerify + ' files and folders, more than this check reads one by one. The folder is now locked. Move old reports and exports out of it, then run the audit again.')
}

# 3. Every child back to Administrators, and inheriting again.
if (@($tree.Entries).Count -gt 0) {
    $star = $Path + '\*'
    # Under 'Stop', a line a program writes to its error stream ends a 5.1
    # script when it is redirected. What icacls says is not read anyway.
    $ErrorActionPreference = 'Continue'
    try {
        & icacls.exe $star /setowner ('*' + $script:SidAdmins) /T /C /L /Q 2>&1 | Out-Null
        & icacls.exe $star /reset /T /C /L /Q 2>&1 | Out-Null
    } catch { }
    $ErrorActionPreference = 'Stop'
    # 4. Read every child back: icacls' words are localized and its exit
    #    code is not what this relies on.
    $bad = New-Object System.Collections.Generic.List[string]
    foreach ($e in @($tree.Entries)) {
        try {
            $c = Read-Acl $e
            $cv = Get-ChildVerdict -Owner $c.Owner -Protected $c.Protected -OwnRules $c.OwnRules
            if ($cv) { $bad.Add((ConvertTo-ShownText $e) + ' (' + $cv + ')') }
        } catch { $bad.Add((ConvertTo-ShownText $e) + ' (could not be read back: ' + (ConvertTo-ShownText $_.Exception.Message) + ')') }
    }
    if ($bad.Count -gt 0) {
        Stop-Refused ($bad.Count + ' of ' + @($tree.Entries).Count + ' file(s) and folder(s) in it could not be given back to administrators: ' + ((@($bad | Select-Object -First 5)) -join ' ; ') + '. Move them out of the folder, then run the audit again.')
    }
}

try { [System.IO.File]::Delete($marker) } catch { Stop-Refused ('Everything in it was checked, but the note that it was still unchecked could not be removed: ' + (ConvertTo-ShownText $_.Exception.Message)) }
$tree.Entries = @($tree.Entries | Where-Object { -not (Test-SameText $_ $marker) })

$notes.Add('  [WARNING] Until this run, any account on this PC could change the files in ' + $Path + ' (' + $whyOpen + ').')
$notes.Add('  [INFO] That is how every earlier version of doze_sec left it. It is locked now: only administrators can')
$notes.Add('  [INFO] write there, and only administrators and this account can read the reports. ' + @($tree.Entries).Count + ' file(s) and folder(s)')
$notes.Add('  [INFO] already in it were given back to administrators. What they HOLD is as it was: a saved baseline')
$notes.Add('  [INFO] or a downloaded list from before today cannot be vouched for. To start clean, run the audit once')
$notes.Add('  [INFO] with -resetTTP, and take a new baseline. A program that already had the folder open keeps that')
$notes.Add('  [INFO] until it exits; a restart of the PC ends it.')
Stop-Guard 'hardened' 0
