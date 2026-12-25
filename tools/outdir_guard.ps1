# outdir_guard.ps1 -- only administrators may write to the elevated audit's
# output folder. Called by both bats before anything reads or writes it.
#
# WHY. The elevated audit keeps its output in C:\SecurityAudit, made with a
# plain mkdir. MEASURED on a windows-latest runner (2026-12-25,
# .github/ci/runner_facts.ps1): a folder an administrator makes under C:\
# inherits  Authenticated Users: Modify  on itself, on every subfolder and on
# every file, and any account may create a folder at the root of C:. So any
# account on the PC, or anything running as one, could change what the
# elevated audit then READS and RUNS from that folder:
#   ThreatLists\ttp_generated_checks.bat   Section 18 calls it
#   ThreatLists\ioc_*.txt, ttp_manifest.txt  a line removed is a check gone
#   baseline.snapshot                      an edit hides a change
#   Undo_<ts>.bat, Remediation_<ts>.ps1    the owner runs these elevated
# and could read every report (what the audit found on this PC).
#
# WHAT IT DOES, elevated:
#   nothing there   the folder is made WITH its rules in one call
#                   (CreateDirectoryW with a security descriptor; "already
#                   exists" is an error, never a success)      -> created
#   a safe folder   owner Administrators, SYSTEM or TrustedInstaller,
#                   inheritance off, nobody else may write, AND it holds
#                   the marker this tool puts in a folder it made
#                   (dz_outdir_made.txt, see WHY A MARKER)        -> ok
#   anything else   an open folder (every PC that ran an earlier version), a
#                   folder a standard user made, a junction, a file: it is
#                   RENAMED ASIDE, as it is, to <path>_open_<time>, and a new
#                   folder is made in its place                 -> hardened
#   cannot do that  the rename is refused (a program is using the folder),
#                   or something keeps taking the name          -> refused
# Not elevated it changes nothing                               -> not-elevated
#
# WHY NOT REPAIR AN OPEN FOLDER IN PLACE. The first version did (rules on the
# top folder, then every child reset and read back). A review walked through
# it five ways, all from a standard account: a handle opened before the lock
# outlives it (and can put a rule back, or rename the folder away); the
# folder can be swapped for a junction between two checks made by path; a
# file can appear between the walk and the read-back; the note that work was
# unfinished lived in the folder its attacker could write. A folder somebody
# else could write to cannot be made trustworthy by changing it. A NEW one
# can: nothing has a handle into it, and nothing in it predates its rules.
# The old folder is kept, untouched, under its new name: it may hold the
# owner's reports. The lists are seeded again from the shipped copies; a
# saved baseline is not carried over, because it cannot be vouched for.
#
# WHY A HANDLE. A check by path can be answered by one thing and acted on
# against another. What is at the name is opened once, not following a
# link; its kind, owner and rules are read from that handle, and when it is
# not safe it is renamed THROUGH that handle, so what was judged is what is
# moved. The handle asks for list and delete access and does not share
# delete: Windows checks sharing only for handles that ask for data or
# delete access, so a handle asking for less would pin nothing (the second
# review caught the first version claiming it did).
#
# WHY A MARKER. "The top folder reads safe" says nothing about what is in
# it: an administrator who locked an open folder by hand leaves files a
# standard user still owns, and an owner can always rewrite a file's rules.
# Only a folder this tool MADE is known to hold nothing older than its
# rules, so only that is accepted; anything else is replaced.
#
# The marker is a plain file with one name, owner Administrators, its own
# rules (inheritance off; SYSTEM full control, Administrators MODIFY),
# holding the id of the folder. The odd rule for Administrators is on
# purpose: `icacls <folder> /inheritance:r /grant:r ... /T`, the command an
# administrator would lock a tree with, gives every file full control for
# both, which would otherwise be the marker's exact shape on a file a
# standard user had renamed and filled in beforehand. NOT CLOSED: an
# administrator who locks with Administrators MODIFY in place of full
# control, on the tree or on that file, gives it the marker's rules.
#
# WHY NO ANSWER FILE. The answer is the exit code. A file in %TEMP% is
# shared when the audit runs as SYSTEM (C:\Windows\Temp), and a word in it
# could be rewritten between the tool and the bat.
#
# THE RULES: SYSTEM and Administrators full control; the account that ran
# the audit read and execute (so its owner can open a report with an
# ordinary double-click: without administrator rights the Administrators
# rule does not apply to them). Nobody else may read: a report tells another
# account on the PC what was detected (owner's decision 2026-12-25).
#
# THE NOTE. A run that moved a folder aside writes what it did into the NEW
# folder (dz_outdir_moved.txt, which only administrators can write). The bat
# puts it in the report, raises it once, and deletes it only then, so a run
# that stops later does not lose it. A refusal AFTER a rename names the
# renamed folder on the console; a process killed between the rename and
# the note is the one case that leaves no line.
#
# NOT CLOSED: a standard user who keeps the open folder in use (a command
# window sitting in it) makes the rename fail, and the audit stops and says
# so; it never goes on in a folder it could not replace. The folder moved
# aside stays readable and writable by every account, as it always was.
#
# SAFETY. It renames and creates only <drive>:\SecurityAudit (and the
# dz_ci_outdir_* folders its CI cases make); it deletes nothing and changes
# no access rule on anything that already exists, except to add this
# account's read rule to a folder that is already safe. When what is at
# the name refuses even administrators, it turns on this process's own
# backup and restore privileges to open it; they end with the process.
#
# OUTPUT. The exit code is the answer:  40 created   41 ok   42 hardened
# 43 not-elevated   44 refused (the reason is printed). Any other code is no
# answer (1 is what PowerShell itself exits with when it will not run the
# file), which the bats never read as a pass. -StateFile and -NoteFile
# write the same word and lines to a file, for tests.
# Windows PowerShell 5.1. Pure ASCII.

[CmdletBinding()]
param(
    [string]$Path = '',
    [string]$StateFile = '',
    [string]$NoteFile = '',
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
        elseif ($sid -cmatch '\AS-1-(5-21|12-1)-[0-9\-]+\z' -and -not $readers.Contains($sid)) { $readers.Add($sid) }
    }
    return @{ Secure = ($why.Count -eq 0); Why = ($why -join '; '); Readers = $readers.ToArray() }
}

# PURE. Is this a path the guard may change? <drive>:\SecurityAudit, or a
# CI folder directly under a drive root.
function Test-GuardedPath {
    param([string]$P)
    return (([string]$P) -cmatch '\A[A-Za-z]:\\(SecurityAudit|dz_ci_outdir_[A-Za-z0-9_]{1,40})\z')
}

# PURE. The name an untrusted folder is moved to.
function Get-AsideName {
    param([string]$P, [datetime]$Now, [string]$Suffix = '')
    $n = $P + '_open_' + $Now.ToString('yyyyMMdd_HHmmss')
    $x = ([string]$Suffix) -replace '[^A-Za-z0-9]', ''
    if ($x) { $n = $n + '_' + $x }
    return $n
}

# PURE. Is this what the marker of the folder with this id looks like?
# Facts is "attributes|links|sddl|text" as [DzOutdir]::FileFacts gives it.
# '' when it is, else what is wrong. The marker must be a plain file with
# one name, owned by Administrators, with its OWN rules (inheritance off)
# naming only SYSTEM and Administrators, and it must hold the id of the
# folder it is in. A report an earlier audit wrote into an open folder is
# owned by Administrators too, and a standard user could rename it to the
# marker's name and write anything into it: what they could not do is
# change its rules, and those were inherited, never its own.
function Test-MarkerFacts {
    param([string]$Facts, [string]$FolderId)
    if (-not $Facts) { return 'its marker dz_outdir_made.txt could not be read' }
    $p = $Facts.Split([char[]]@([char]'|'), 4)
    if ($p.Count -lt 4) { return 'its marker dz_outdir_made.txt could not be read' }
    $attrs = 0; if (-not [int]::TryParse($p[0], [ref]$attrs)) { return 'its marker dz_outdir_made.txt could not be read' }
    if (($attrs -band 0x410) -ne 0) { return 'its marker dz_outdir_made.txt is not a plain file' }
    if (-not (Test-SameText $p[1] '1')) { return 'its marker dz_outdir_made.txt has more than one name (a hard link)' }
    if ($p[2] -cnotmatch '\AO:BAD:P(AI)?(\(A;;FA;;;SY\)\(A;;0x1301bf;;;BA\)|\(A;;0x1301bf;;;BA\)\(A;;FA;;;SY\))\z') { return ('its marker dz_outdir_made.txt does not carry the owner and rules this tool gives it (' + $p[2] + ')') }
    if (-not $FolderId -or -not (Test-SameText $p[3] ('doze_sec outdir_guard made folder ' + $FolderId))) { return 'its marker dz_outdir_made.txt was written for another folder' }
    return ''
}

# PURE. The exit code that carries the answer to the bats.
function Get-StateCode {
    param([string]$State)
    if (Test-SameText $State 'created') { return 40 }
    if (Test-SameText $State 'ok') { return 41 }
    if (Test-SameText $State 'hardened') { return 42 }
    if (Test-SameText $State 'not-elevated') { return 43 }
    if (Test-SameText $State 'refused') { return 44 }
    return 1
}

# PURE. The security descriptor a new folder is made with.
function Get-FolderSddl {
    param([string]$ReaderSid)
    $s = 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
    if ($ReaderSid -cmatch '\AS-1-(5-21|12-1)-[0-9\-]{1,80}\z') { $s = $s + '(A;OICI;0x1200a9;;;' + $ReaderSid + ')' }
    return $s
}

function ConvertTo-ShownText { param([string]$s) return (([string]$s) -replace '[^\x20-\x7E]', '?') }

function Write-OutFile {
    param([string]$File, [string[]]$Lines)
    if (-not $File) { return }
    [IO.File]::WriteAllLines($File, [string[]]@($Lines), [Text.Encoding]::ASCII)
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
    $badPaths = @('C:\', 'C:', 'C:\Users', 'C:\Users\x\SecurityAudit', 'C:\SecurityAudit\', 'C:\SecurityAudit\selftest', 'C:\securityaudit2', '\\srv\share\SecurityAudit', 'SecurityAudit', 'C:\Windows', 'C:\SecurityAudit\..', 'C:\dz_ci_outdir_', 'C:\SecurityAudit_open_20261225_101112', '', 'C:/SecurityAudit', "C:\SecurityAudit`n")
    T 'the guard changes rules only on <drive>:\SecurityAudit or a CI folder' (@($okPaths | Where-Object { -not (Test-GuardedPath $_) }).Count -eq 0) (($okPaths | Where-Object { -not (Test-GuardedPath $_) }) -join ',')
    T 'any other path is refused: a drive, a profile, a subfolder, a share, a relative name' (@($badPaths | Where-Object { Test-GuardedPath $_ }).Count -eq 0) (($badPaths | Where-Object { Test-GuardedPath $_ }) -join ',')

    $t0 = [datetime]'2026-12-25T10:11:12'
    T 'the folder moved aside keeps its name, with _open_ and the time' ((Get-AsideName 'C:\SecurityAudit' $t0) -ceq 'C:\SecurityAudit_open_20261225_101112' -and (Get-AsideName 'C:\SecurityAudit' $t0 'a1\..\b') -ceq 'C:\SecurityAudit_open_20261225_101112_a1b') (Get-AsideName 'C:\SecurityAudit' $t0)
    T 'the answer is an exit code: 40 created, 41 ok, 42 hardened, 43 not-elevated, 44 refused, and anything else is 1, which no bat reads as an answer' ((Get-StateCode 'created') -eq 40 -and (Get-StateCode 'ok') -eq 41 -and (Get-StateCode 'hardened') -eq 42 -and (Get-StateCode 'not-elevated') -eq 43 -and (Get-StateCode 'refused') -eq 44 -and (Get-StateCode '') -eq 1 -and (Get-StateCode 'OK') -eq 1 -and (Get-StateCode 'ok ') -eq 1) ''
    T 'an account signed in with a work or school identity (S-1-12-1-) is a reader too' ((Get-FolderSddl 'S-1-12-1-1111-2222-3333-4444') -cmatch ';;;S-1-12-1-1111-2222-3333-4444\)\z' -and (Get-AclVerdict -Owner $BA -Protected $true -Rules @((Rule 'S-1-12-1-1-2-3-4' $RX))).Readers.Count -eq 1) ''
    $mkOk = '32|1|O:BAD:P(A;;FA;;;SY)(A;;0x1301bf;;;BA)|doze_sec outdir_guard made folder AAAA0001-00000002-00000003'
    T 'the marker this tool writes is accepted for the folder it names' ((Test-MarkerFacts $mkOk 'AAAA0001-00000002-00000003') -ceq '') (Test-MarkerFacts $mkOk 'AAAA0001-00000002-00000003')
    T 'a report an earlier audit wrote, renamed to the marker name, is not the marker: its rules were inherited (measured shape: owner Administrators, Authenticated Users may modify)' ((Test-MarkerFacts '32|1|O:BAD:AI(A;ID;FA;;;BA)(A;ID;FA;;;SY)(A;ID;0x1301bf;;;AU)|doze_sec outdir_guard made folder AAAA0001-00000002-00000003' 'AAAA0001-00000002-00000003') -cne '' -and (Test-MarkerFacts '32|1|O:BAD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)|doze_sec outdir_guard made folder AAAA0001-00000002-00000003' 'AAAA0001-00000002-00000003') -cne '') ''
    T 'the rules a general lock gives every file (SYSTEM and Administrators full control, inheritance off) are not the marker''s: its own give Administrators modify, which the usual full-control lock does not produce' ((Test-MarkerFacts '32|1|O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)|doze_sec outdir_guard made folder AAAA0001-00000002-00000003' 'AAAA0001-00000002-00000003') -cne '' -and (Test-MarkerFacts '32|1|O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)|doze_sec outdir_guard made folder AAAA0001-00000002-00000003' 'AAAA0001-00000002-00000003') -cne '' -and (Test-MarkerFacts ($mkOk -replace 'D:P\(', 'D:PAI(') 'AAAA0001-00000002-00000003') -ceq '' -and (Test-MarkerFacts ($mkOk + '|x') 'AAAA0001-00000002-00000003') -cne '') ''
    # The compiled class is not loaded in a self-test, so a call with the
    # wrong number of arguments would fail only on Windows, at run time.
    $selfAst = [System.Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$null, [ref]$null)
    $openCalls = @($selfAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Static -and ([string]$n.Member.Extent.Text) -ceq 'Open' -and ([string]$n.Expression.Extent.Text) -ceq '[DzOutdir]' }, $true))
    T 'every call that opens what is at the name passes both arguments the compiled routine takes' ($openCalls.Count -eq 3 -and @($openCalls | Where-Object { @($_.Arguments).Count -ne 2 }).Count -eq 0) ''
    T 'a marker is refused when it names another folder, has a second name, is a link or a folder, belongs to someone else, or cannot be read' ((Test-MarkerFacts $mkOk 'AAAA0001-00000002-00000004') -cne '' -and (Test-MarkerFacts $mkOk '') -cne '' -and (Test-MarkerFacts ($mkOk -replace '\A32\|1\|', '32|2|') 'AAAA0001-00000002-00000003') -cne '' -and (Test-MarkerFacts ($mkOk -replace '\A32\|', '1056|') 'AAAA0001-00000002-00000003') -cne '' -and (Test-MarkerFacts ($mkOk -replace '\A32\|', '16|') 'AAAA0001-00000002-00000003') -cne '' -and (Test-MarkerFacts ($mkOk -replace 'O:BA', 'O:S-1-5-21-1-2-3-1001') 'AAAA0001-00000002-00000003') -cne '' -and (Test-MarkerFacts '' 'AAAA0001-00000002-00000003') -cne '' -and (Test-MarkerFacts ($mkOk + ' x') 'AAAA0001-00000002-00000003') -cne '') ''
    T 'a moved-aside name is not a folder the guard would then treat as the audit folder' (-not (Test-GuardedPath (Get-AsideName 'C:\SecurityAudit' $t0))) ''
    T 'a new folder: inheritance off, owner Administrators, SYSTEM and Administrators full, the account read' ((Get-FolderSddl $userA) -ceq ('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;' + $userA + ')')) (Get-FolderSddl $userA)
    T 'a reader that is not an account SID is left out of the new folder''s rules, never pasted in' ((Get-FolderSddl 'S-1-1-0') -ceq 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)' -and (Get-FolderSddl 'S-1-5-21-1)(A;;FA;;;WD') -ceq 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)' -and (Get-FolderSddl '') -ceq 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)') ''

    if ($fails) { Write-Output "[FAIL] $fails outdir_guard self-test expectation(s) unmet"; exit 1 }
    Write-Output '[OK] outdir_guard self-test: the measured open folder is open, the folder this tool makes is secure, every way of writing counts and reading does not, an untrusted owner or inherited rules are open, a new folder''s rules name nobody else, and only the audit''s own folder may be changed.'
    exit 0
}

# --- Main ---------------------------------------------------------------------

$notes = New-Object System.Collections.Generic.List[string]
$script:movedTo = ''
function Stop-Guard {
    param([string]$State)
    try { [DzOutdir]::Close() } catch { }
    try { Write-OutFile $NoteFile $notes.ToArray() } catch { }
    try { Write-OutFile $StateFile @($State) } catch { }
    foreach ($n in $notes) { Write-Output $n }
    exit (Get-StateCode $State)
}
function Stop-Refused {
    param([string]$Why, [string]$Remedy)
    $notes.Add('*** AUDIT NOT PERFORMED -- the output folder ' + (ConvertTo-ShownText $Path) + ' could not be made safe ***')
    $notes.Add('  ' + $Why)
    $notes.Add('  The elevated audit reads its lists from that folder and runs a file in it. Until only')
    $notes.Add('  administrators can write there, another account on this PC could decide what the audit runs.')
    if ($script:movedTo) { $notes.Add('  NOTE: before this stopped, what was at that name was renamed, as it was, to ' + $script:movedTo + ' (your earlier reports are there).') }
    if ($Remedy) { $notes.Add('  WHAT TO DO: ' + $Remedy) }
    Stop-Guard 'refused'
}

if (-not (Test-GuardedPath $Path)) {
    $notes.Add('  outdir_guard: [' + (ConvertTo-ShownText $Path) + '] is not a folder this tool may change (<drive>:\SecurityAudit only).')
    try { Write-OutFile $NoteFile $notes.ToArray() } catch { }
    try { Write-OutFile $StateFile @('refused') } catch { }
    foreach ($n in $notes) { Write-Output $n }
    exit (Get-StateCode 'refused')
}

$me = [Security.Principal.WindowsIdentity]::GetCurrent()
$elevated = (New-Object Security.Principal.WindowsPrincipal($me)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $elevated) {
    try { Write-OutFile $StateFile @('not-elevated') } catch { }
    exit (Get-StateCode 'not-elevated')
}
$meSid = [string]$me.User.Value

try {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class DzOutdir
{
    [StructLayout(LayoutKind.Sequential)]
    struct SECURITY_ATTRIBUTES { public int nLength; public IntPtr lpSecurityDescriptor; public int bInheritHandle; }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    struct BY_HANDLE_FILE_INFORMATION
    {
        public uint FileAttributes;
        public uint CreationLow; public uint CreationHigh;
        public uint AccessLow; public uint AccessHigh;
        public uint WriteLow; public uint WriteHigh;
        public uint VolumeSerialNumber; public uint FileSizeHigh; public uint FileSizeLow; public uint NumberOfLinks;
        public uint FileIndexHigh; public uint FileIndexLow;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, uint revision, out IntPtr sd, out uint size);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr sd, uint revision, uint info, out IntPtr str, out uint len);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern uint GetSecurityInfo(SafeFileHandle h, int objectType, uint info, IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl, out IntPtr sd);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateDirectoryW(string path, ref SECURITY_ATTRIBUTES sa);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileSaW(string path, uint access, uint share, ref SECURITY_ATTRIBUTES sa, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle h, out BY_HANDLE_FILE_INFORMATION info);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetFileInformationByHandle(SafeFileHandle h, int infoClass, IntPtr info, uint size);
    [DllImport("kernel32.dll")]
    static extern IntPtr LocalFree(IntPtr p);

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    struct TOKEN_PRIVILEGES1 { public uint Count; public long Luid; public uint Attributes; }
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool LookupPrivilegeValueW(string system, string name, out long luid);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TOKEN_PRIVILEGES1 state, uint len, IntPtr prev, IntPtr retLen);
    [DllImport("kernel32.dll")]
    static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr h);

    // Turn on the backup and restore privileges an elevated token holds but
    // does not use. With them, a folder whose own rules shut administrators
    // out can still be opened, judged and renamed. How many were turned on
    // (0-2); nothing depends on it succeeding.
    public static int EnableBackupRestore()
    {
        IntPtr tok; int n = 0;
        // TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY
        if (!OpenProcessToken(GetCurrentProcess(), 0x0020 | 0x0008, out tok)) { return 0; }
        try
        {
            foreach (string name in new string[] { "SeBackupPrivilege", "SeRestorePrivilege" })
            {
                long luid;
                if (!LookupPrivilegeValueW(null, name, out luid)) { continue; }
                TOKEN_PRIVILEGES1 tp = new TOKEN_PRIVILEGES1();
                tp.Count = 1; tp.Luid = luid; tp.Attributes = 0x2; // SE_PRIVILEGE_ENABLED
                if (AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero) && Marshal.GetLastWin32Error() == 0) { n++; }
            }
        }
        finally { CloseHandle(tok); }
        return n;
    }

    static SafeFileHandle held;
    static bool heldCanRename;

    // Make the folder WITH its rules. 0, or the Windows error (183 = a thing
    // with that name is already there, which is never a success here).
    public static int Create(string path, string sddl)
    {
        IntPtr sd; uint size;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out sd, out size)) { return Marshal.GetLastWin32Error(); }
        try
        {
            SECURITY_ATTRIBUTES sa = new SECURITY_ATTRIBUTES();
            sa.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)); sa.lpSecurityDescriptor = sd; sa.bInheritHandle = 0;
            if (!CreateDirectoryW(path, ref sa)) { int e = Marshal.GetLastWin32Error(); return e == 0 ? -1 : e; }
            return 0;
        }
        finally { LocalFree(sd); }
    }

    // Open what is at the path -- the thing itself, never where a link
    // leads -- and keep the handle. It asks for list access (so Windows
    // applies sharing to it) and, when it can, delete access (so the thing
    // can be renamed THROUGH this handle); delete is not shared, so nobody
    // else can rename or remove it meanwhile. A thing somebody else holds
    // open in a way that forbids that is opened without delete access: it
    // can then be judged, not renamed. 0, or the Windows error.
    // lessAccess false: a refusal (5) of the full open is returned as it is,
    // so the caller can turn the privileges on and ask again.
    public static int Open(string path, bool lessAccess)
    {
        Close();
        // DELETE | READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY ; share read+write ;
        // OPEN_EXISTING ; FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
        SafeFileHandle h = CreateFileW(path, 0x00010000 | 0x00020000 | 0x0080 | 0x0001, 0x1 | 0x2, IntPtr.Zero, 3, 0x02000000 | 0x00200000, IntPtr.Zero);
        if (!h.IsInvalid) { held = h; heldCanRename = true; return 0; }
        int e1 = Marshal.GetLastWin32Error();
        if (e1 == 2 || e1 == 3) { return e1; }
        if (e1 == 5)
        {
            if (!lessAccess) { return 5; }
            // Its own rules shut administrators out of reading it. A try
            // with less access, for when the privileges are not available;
            // Windows may refuse it too: DELETE | FILE_READ_ATTRIBUTES.
            h = CreateFileW(path, 0x00010000 | 0x0080, 0x1 | 0x2, IntPtr.Zero, 3, 0x02000000 | 0x00200000, IntPtr.Zero);
            if (!h.IsInvalid) { held = h; heldCanRename = true; return 0; }
        }
        h = CreateFileW(path, 0x00020000 | 0x0080 | 0x0001, 0x1 | 0x2 | 0x4, IntPtr.Zero, 3, 0x02000000 | 0x00200000, IntPtr.Zero);
        if (h.IsInvalid) { int e = Marshal.GetLastWin32Error(); return e == 0 ? -1 : e; }
        held = h; heldCanRename = false;
        return 0;
    }

    public static bool CanRename() { return held != null && heldCanRename; }

    // The attributes of the held thing (0x10 folder, 0x400 link), or -1.
    public static long Attributes()
    {
        if (held == null) { return -1; }
        BY_HANDLE_FILE_INFORMATION i;
        if (!GetFileInformationByHandle(held, out i)) { return -1; }
        return (long)i.FileAttributes;
    }

    // Owner and rules of the held thing as text, or "" when unreadable.
    public static string Sddl()
    {
        if (held == null) { return ""; }
        IntPtr sd;
        // SE_FILE_OBJECT ; OWNER | DACL
        if (GetSecurityInfo(held, 1, 0x1 | 0x4, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out sd) != 0) { return ""; }
        try
        {
            IntPtr str; uint len;
            if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 0x1 | 0x4, out str, out len)) { return ""; }
            try { return Marshal.PtrToStringUni(str); } finally { LocalFree(str); }
        }
        finally { LocalFree(sd); }
    }

    // "serial-high-low" of the held thing: which folder on which volume.
    public static string HeldId()
    {
        if (held == null) { return ""; }
        BY_HANDLE_FILE_INFORMATION i;
        if (!GetFileInformationByHandle(held, out i)) { return ""; }
        return i.VolumeSerialNumber.ToString("X8") + "-" + i.FileIndexHigh.ToString("X8") + "-" + i.FileIndexLow.ToString("X8");
    }

    // Make a NEW file with its own rules and write text into it. 0 or the
    // Windows error (80/183 = the name is taken, never a success).
    public static int CreateFileWithRules(string path, string sddl, string text)
    {
        IntPtr sd; uint size;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out sd, out size)) { return Marshal.GetLastWin32Error(); }
        try
        {
            SECURITY_ATTRIBUTES sa = new SECURITY_ATTRIBUTES();
            sa.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)); sa.lpSecurityDescriptor = sd; sa.bInheritHandle = 0;
            // GENERIC_WRITE ; no sharing ; CREATE_NEW ; FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT
            SafeFileHandle h = CreateFileSaW(path, 0x40000000, 0, ref sa, 1, 0x80 | 0x00200000, IntPtr.Zero);
            if (h.IsInvalid) { int e = Marshal.GetLastWin32Error(); return e == 0 ? -1 : e; }
            using (System.IO.FileStream fs = new System.IO.FileStream(h, System.IO.FileAccess.Write))
            {
                byte[] b = System.Text.Encoding.ASCII.GetBytes(text);
                fs.Write(b, 0, b.Length);
            }
            return 0;
        }
        finally { LocalFree(sd); }
    }

    // What a file is, read through one handle on the file itself:
    // "attributes|links|sddl|first 200 bytes", or "" when it cannot be read.
    public static string FileFacts(string path)
    {
        // READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_READ_DATA ; share everything (only SYSTEM and
        // Administrators can open the real marker at all) ; OPEN_EXISTING ; OPEN_REPARSE_POINT
        SafeFileHandle h = CreateFileW(path, 0x00020000 | 0x0080 | 0x0001, 0x1 | 0x2 | 0x4, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero);
        if (h.IsInvalid) { return ""; }
        try
        {
            BY_HANDLE_FILE_INFORMATION i;
            if (!GetFileInformationByHandle(h, out i)) { return ""; }
            IntPtr sd;
            if (GetSecurityInfo(h, 1, 0x1 | 0x4, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out sd) != 0) { return ""; }
            string sddl = "";
            try
            {
                IntPtr str; uint len;
                if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 0x1 | 0x4, out str, out len)) { return ""; }
                try { sddl = Marshal.PtrToStringUni(str); } finally { LocalFree(str); }
            }
            finally { LocalFree(sd); }
            string text = "";
            if ((i.FileAttributes & 0x410) == 0)
            {
                using (System.IO.FileStream fs = new System.IO.FileStream(h, System.IO.FileAccess.Read))
                {
                    byte[] b = new byte[200];
                    int n = fs.Read(b, 0, b.Length);
                    text = System.Text.Encoding.ASCII.GetString(b, 0, n);
                }
            }
            return i.FileAttributes.ToString() + "|" + i.NumberOfLinks.ToString() + "|" + sddl + "|" + text;
        }
        finally { h.Dispose(); }
    }

    public static void Close() { if (held != null) { held.Dispose(); held = null; } heldCanRename = false; }

    // Rename the HELD thing, never replacing: fails when the new name is
    // taken. 0, or the Windows error (-2 when the handle cannot rename).
    public static int RenameHeld(string to)
    {
        if (held == null || !heldCanRename) { return -2; }
        // FILE_RENAME_INFO: BOOLEAN ReplaceIfExists; HANDLE RootDirectory;
        // DWORD FileNameLength (bytes); WCHAR FileName[].
        int nameBytes = to.Length * 2;
        int offRoot = IntPtr.Size, offLen = IntPtr.Size * 2, offName = IntPtr.Size * 2 + 4;
        int size = offName + nameBytes + 2;
        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            for (int i = 0; i < size; i++) { Marshal.WriteByte(buf, i, 0); }
            Marshal.WriteIntPtr(buf, offRoot, IntPtr.Zero);
            Marshal.WriteInt32(buf, offLen, nameBytes);
            for (int i = 0; i < to.Length; i++) { Marshal.WriteInt16(buf, offName + i * 2, (short)to[i]); }
            // FileRenameInfo = 3
            if (!SetFileInformationByHandle(held, 3, buf, (uint)size)) { int e = Marshal.GetLastWin32Error(); return e == 0 ? -1 : e; }
            return 0;
        }
        finally { Marshal.FreeHGlobal(buf); }
    }
}
'@
} catch {
    # Cannot run here (a locked-down PowerShell, an antivirus product): that
    # is NO ANSWER, exit 1, never a verdict on the folder. The bats then
    # write nothing to it, and the script-policy probe explains in a report.
    try { [Console]::Error.WriteLine('outdir_guard: could not load its Windows calls: ' + $_.Exception.Message) } catch { }
    exit 1
}

function Get-HeldVerdict {
    # The verdict on the thing [DzOutdir] holds open. @{ Secure; Why; Readers }.
    # The rules are read from the raw list: .NET's GetAccessRules leaves out
    # rule kinds it does not model (a conditional allow rule is one, and
    # Windows enforces those), so any kind but plain allow and plain deny
    # reads as not safe.
    $attrs = [DzOutdir]::Attributes()
    if ($attrs -lt 0) { return @{ Secure = $false; Why = 'what it is could not be read'; Readers = @() } }
    if (($attrs -band 0x400) -ne 0) { return @{ Secure = $false; Why = 'it is a link to another place (a junction or a symbolic link), not a folder'; Readers = @() } }
    if (($attrs -band 0x10) -eq 0) { return @{ Secure = $false; Why = 'it is a file, not a folder'; Readers = @() } }
    $sddl = [DzOutdir]::Sddl()
    if (-not $sddl) { return @{ Secure = $false; Why = 'its owner and access rules could not be read'; Readers = @() } }
    try {
        $raw = New-Object System.Security.AccessControl.RawSecurityDescriptor($sddl)
        if ($null -eq $raw.Owner) { return @{ Secure = $false; Why = 'it has no owner that could be read'; Readers = @() } }
        if ($null -eq $raw.DiscretionaryAcl) { return @{ Secure = $false; Why = 'it has no access rules at all, which lets everyone in'; Readers = @() } }
        $protected = (([int]$raw.ControlFlags -band [int][System.Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -ne 0)
        $rules = New-Object System.Collections.Generic.List[object]
        foreach ($ace in $raw.DiscretionaryAcl) {
            $kind = [string]$ace.AceType
            if ($kind -ceq 'AccessDenied') { continue }
            if ($kind -cne 'AccessAllowed') { return @{ Secure = $false; Why = ('it carries an access rule of a kind this check does not read (' + $kind + ')'); Readers = @() } }
            $rules.Add([pscustomobject]@{ Sid = [string]$ace.SecurityIdentifier.Value; Rights = [int64][int]$ace.AccessMask; Allow = $true })
        }
        return (Get-AclVerdict -Owner ([string]$raw.Owner.Value) -Protected $protected -Rules $rules.ToArray())
    } catch { return @{ Secure = $false; Why = ('its access rules could not be understood (' + (ConvertTo-ShownText $_.Exception.Message) + ')'); Readers = @() } }
}

try {
    $movedWhy = ''
    $sddlNew = Get-FolderSddl $meSid
    $rng = New-Object System.Random
    for ($round = 1; $round -le 4; $round++) {
        $e = [DzOutdir]::Create($Path, $sddlNew)
        if ($e -eq 0) {
            # Read back what was made, from a handle on it.
            $eo = [DzOutdir]::Open($Path, $false)
            if ($eo -ne 0) { Stop-Refused ('It was created, but could not be opened to check it (Windows error ' + $eo + ').') 'Run the audit again. If this repeats, restart the PC and run it before anyone else signs in.' }
            $v = Get-HeldVerdict
            if (-not $v.Secure) { Stop-Refused ('It was created, but read back as not safe: ' + $v.Why + '.') 'Run the audit again. If this repeats, restart the PC and run it before anyone else signs in.' }
            $em = [DzOutdir]::CreateFileWithRules(($Path + '\dz_outdir_made.txt'), 'O:BAG:BAD:P(A;;FA;;;SY)(A;;0x1301bf;;;BA)', ('doze_sec outdir_guard made folder ' + [DzOutdir]::HeldId()))
            if ($em -ne 0) { Stop-Refused ('It was created, but its marker could not be written (Windows error ' + $em + ').') 'Check that the drive is not full, then run the audit again.' }
            $mk = Test-MarkerFacts ([DzOutdir]::FileFacts($Path + '\dz_outdir_made.txt')) ([DzOutdir]::HeldId())
            if ($mk) { Stop-Refused ('It was created, but ' + $mk + '.') 'Run the audit again. If this repeats, report it with this line.' }
            if ($script:movedTo) {
                $lines = @(
                    ('  [WARNING] Until this run, ' + $Path + ' was not a folder that only administrators could change (' + $movedWhy + ').'),
                    '  [INFO] What was at that name was renamed, exactly as it was, to',
                    ('  [INFO]     ' + $script:movedTo),
                    '  [INFO] and this run uses a NEW folder that only administrators can write to and only administrators',
                    '  [INFO] and this account can read. Nothing was deleted: if it was the folder an earlier version of',
                    '  [INFO] doze_sec made, your earlier reports are in the renamed one. A folder others could write to',
                    '  [INFO] cannot be made trustworthy by changing it, which is why it was replaced. The threat lists were',
                    '  [INFO] copied again from the tool''s own. A saved baseline was NOT carried over, because it cannot be',
                    '  [INFO] vouched for: take a new one (-baseline). Do not run an Undo or Remediation script from the',
                    '  [INFO] renamed folder without reading it first. If the renamed item is a link (dir /AL C:\ lists',
                    '  [INFO] links), remove the link itself with rmdir; never delete it together with what it leads to.'
                )
                # Kept in the new folder until the bat has put it in the
                # report and the ledger.
                try { Write-OutFile ($Path + '\dz_outdir_moved.txt') $lines }
                catch { Stop-Refused ('The new folder was made, but the note about the renamed one could not be written: ' + (ConvertTo-ShownText $_.Exception.Message)) 'Run the audit again.' }
                Stop-Guard 'hardened'
            }
            Stop-Guard 'created'
        }
        if ($e -ne 183 -and $e -ne 80) {
            Stop-Refused ('It could not be created (Windows error ' + $e + ').') 'Check that drive C: is not full, read-only or failing, then run the audit again.'
        }
        # Something has the name. Look at it through one handle.
        $why = ''
        $eo = [DzOutdir]::Open($Path, $false)
        if ($eo -eq 5) {
            # Its own rules shut administrators out. Only now are the backup
            # and restore privileges turned on (an elevated token holds them
            # unused), so it can be opened, judged and renamed; an ordinary
            # run never touches its token.
            [void][DzOutdir]::EnableBackupRestore()
            $eo = [DzOutdir]::Open($Path, $true)
        }
        if ($eo -eq 2 -or $eo -eq 3) { continue }
        if ($eo -eq 5) {
            Stop-Refused 'Something is at that name whose access rules shut administrators out, and it could not be renamed out of the way either (Windows error 5).' ('Restart the PC. Then open a Command Prompt as administrator and type these two lines:  takeown /f "' + $Path + '" /a    and    ren "' + $Path + '" SecurityAudit_old    Then run the audit again. Nothing in it is deleted.')
        }
        if ($eo -ne 0) {
            Stop-Refused ('Something is at that name, and it could not be opened to check it (Windows error ' + $eo + ').') ('Close every window and program that has ' + $Path + ' open, or restart the PC, then run the audit again. Or rename it yourself, to any other name, and run the audit again.')
        }
        $v = Get-HeldVerdict
        if ($v.Secure) {
            $mh = ''
            try {
                $mh = Test-MarkerFacts ([DzOutdir]::FileFacts($Path + '\dz_outdir_made.txt')) ([DzOutdir]::HeldId())
                if ($mh -and -not (Test-Path -LiteralPath ($Path + '\dz_outdir_made.txt'))) { $mh = 'it reads safe at the top, but this tool did not make it, so what it holds is not known to be safe (an administrator may have locked an open folder by hand)' }
            } catch { $mh = 'what it holds could not be checked (' + (ConvertTo-ShownText $_.Exception.Message) + ')' }
            if (-not $mh) {
                $has = (Test-TrustedSid $meSid)
                foreach ($r in @($v.Readers)) { if (Test-SameText $r $meSid) { $has = $true } }
                if (-not $has -and $meSid -cmatch '\AS-1-(5-21|12-1)-[0-9\-]{1,80}\z') {
                    # Add this account's read rule, keeping every rule there.
                    try {
                        $ds = New-Object System.Security.AccessControl.DirectorySecurity
                        $ds.SetSecurityDescriptorSddlForm([DzOutdir]::Sddl(), [System.Security.AccessControl.AccessControlSections]::Access)
                        $ds.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($meSid)), [System.Security.AccessControl.FileSystemRights]::ReadAndExecute, [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit', [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AccessControlType]::Allow)))
                        [System.IO.Directory]::SetAccessControl($Path, $ds)
                    } catch { }
                    $v2 = Get-HeldVerdict
                    if (-not $v2.Secure) { Stop-Refused ('Giving this account read access left it reading as not safe: ' + $v2.Why + '.') 'Run the audit again from the account that ran it before.' }
                }
                Stop-Guard 'ok'
            }
            $why = $mh
        } else { $why = $v.Why }
        # Not safe: move it aside, as it is, through the handle it was
        # judged by.
        if (-not [DzOutdir]::CanRename()) {
            Stop-Refused ('It is not safe to use (' + $why + '), and it could not be renamed out of the way: a program is using it.') ('Close every window and program that has ' + $Path + ' open (a File Explorer window, a command prompt sitting in it, an open report), or restart the PC, then run the audit again. Or rename the folder yourself, to any other name, and run the audit again. Nothing in it is deleted either way.')
        }
        $moved = $false; $em = 0
        $now = Get-Date
        for ($t = 0; $t -lt 6 -and -not $moved; $t++) {
            $sfx = ''; if ($t -gt 0) { $sfx = [string]$rng.Next(100000, 999999) }
            $aside = Get-AsideName -P $Path -Now $now -Suffix $sfx
            $em = [DzOutdir]::RenameHeld($aside)
            if ($em -eq 0) { $moved = $true; if (-not $script:movedTo) { $script:movedTo = $aside; $movedWhy = $why } }
            elseif ($em -ne 183 -and $em -ne 80) { break }
        }
        [DzOutdir]::Close()
        if (-not $moved) {
            Stop-Refused ('It is not safe to use (' + $why + '), and it could not be renamed out of the way (Windows error ' + $em + ').') ('Close every window and program that has ' + $Path + ' open (a File Explorer window, a command prompt sitting in it, an open report), or restart the PC, then run the audit again. Or rename the folder yourself, to any other name, and run the audit again. Nothing in it is deleted either way.')
        }
    }
    Stop-Refused 'Each time it was renamed out of the way, something made a new one with the same name before the audit could.' 'A program on this PC is doing that on purpose. Restart the PC and run the audit before any other account signs in.'
} catch {
    Stop-Refused ('The check stopped on an error: ' + (ConvertTo-ShownText $_.Exception.Message)) 'Run the audit again. If this repeats, report it with this line.'
}
