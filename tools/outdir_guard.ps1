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
#                   inheritance off, nobody else may write      -> ok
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
# against another. The existing folder is opened once (not following a link,
# not sharing delete, so it cannot be renamed or replaced while it is held),
# and its kind, owner and rules are read from that handle.
#
# THE RULES: SYSTEM and Administrators full control; the account that ran
# the audit read and execute (so its owner can open a report with an
# ordinary double-click: without administrator rights the Administrators
# rule does not apply to them). Nobody else may read: a report tells another
# account on the PC what was detected (owner's decision 2026-12-25).
#
# THE NOTE. A run that moved a folder aside writes what it did into the NEW
# folder (dz_outdir_moved.txt, which only administrators can write). The bat
# puts it in the report, raises it once, and deletes it only then: a run
# that stops early cannot lose it.
#
# NOT CLOSED: a standard user who keeps the open folder in use (a command
# window sitting in it) makes the rename fail, and the audit stops and says
# so; it never goes on in a folder it could not replace. The folder moved
# aside stays readable and writable by every account, as it always was.
#
# SAFETY. It renames and creates only <drive>:\SecurityAudit (and the
# dz_ci_outdir_* folders its CI cases make); it deletes nothing and changes
# no access rule on anything that already exists, except to add this
# account's read rule to a folder that is already safe.
#
# OUTPUT. -StateFile gets one word the bat reads with set /p: created, ok,
# hardened, refused or not-elevated. -NoteFile gets the lines for a refusal.
# Exit 0, or 1 for refused.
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

# PURE. The name an untrusted folder is moved to.
function Get-AsideName {
    param([string]$P, [datetime]$Now, [int]$Try = 0)
    $n = $P + '_open_' + $Now.ToString('yyyyMMdd_HHmmss')
    if ($Try -gt 0) { $n = $n + '_' + $Try }
    return $n
}

# PURE. The security descriptor a new folder is made with.
function Get-FolderSddl {
    param([string]$ReaderSid)
    $s = 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
    if ($ReaderSid -cmatch '\AS-1-5-21-[0-9\-]{1,80}\z') { $s = $s + '(A;OICI;0x1200a9;;;' + $ReaderSid + ')' }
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
    T 'the folder moved aside keeps its name, with _open_ and the time' ((Get-AsideName 'C:\SecurityAudit' $t0) -ceq 'C:\SecurityAudit_open_20261225_101112' -and (Get-AsideName 'C:\SecurityAudit' $t0 2) -ceq 'C:\SecurityAudit_open_20261225_101112_2') (Get-AsideName 'C:\SecurityAudit' $t0)
    T 'a moved-aside name is not a folder the guard would then treat as the audit folder' (-not (Test-GuardedPath (Get-AsideName 'C:\SecurityAudit' $t0))) ''
    T 'a new folder: inheritance off, owner Administrators, SYSTEM and Administrators full, the account read' ((Get-FolderSddl $userA) -ceq ('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;' + $userA + ')')) (Get-FolderSddl $userA)
    T 'a reader that is not an account SID is left out of the new folder''s rules, never pasted in' ((Get-FolderSddl 'S-1-1-0') -ceq 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)' -and (Get-FolderSddl 'S-1-5-21-1)(A;;FA;;;WD') -ceq 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)' -and (Get-FolderSddl '') -ceq 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)') ''

    if ($fails) { Write-Output "[FAIL] $fails outdir_guard self-test expectation(s) unmet"; exit 1 }
    Write-Output '[OK] outdir_guard self-test: the measured open folder is open, the folder this tool makes is secure, every way of writing counts and reading does not, an untrusted owner or inherited rules are open, a new folder''s rules name nobody else, and only the audit''s own folder may be changed.'
    exit 0
}

# --- Main ---------------------------------------------------------------------

$notes = New-Object System.Collections.Generic.List[string]
function Stop-Guard {
    param([string]$State, [int]$Code)
    try { [DzOutdir]::Close() } catch { }
    try { Write-OutFile $NoteFile $notes.ToArray() } catch { }
    try { Write-OutFile $StateFile @($State) } catch { }
    foreach ($n in $notes) { Write-Output $n }
    exit $Code
}
function Stop-Refused {
    param([string]$Why, [string]$Remedy)
    $notes.Add('*** AUDIT NOT PERFORMED -- the output folder ' + (ConvertTo-ShownText $Path) + ' could not be made safe ***')
    $notes.Add('  ' + $Why)
    $notes.Add('  The elevated audit reads its lists from that folder and runs a file in it. Until only')
    $notes.Add('  administrators can write there, another account on this PC could decide what the audit runs.')
    if ($Remedy) { $notes.Add('  WHAT TO DO: ' + $Remedy) }
    Stop-Guard 'refused' 1
}

if (-not (Test-GuardedPath $Path)) {
    $notes.Add('  outdir_guard: [' + (ConvertTo-ShownText $Path) + '] is not a folder this tool may change (<drive>:\SecurityAudit only).')
    try { Write-OutFile $NoteFile $notes.ToArray() } catch { }
    try { Write-OutFile $StateFile @('refused') } catch { }
    foreach ($n in $notes) { Write-Output $n }
    exit 1
}

$me = [Security.Principal.WindowsIdentity]::GetCurrent()
$elevated = (New-Object Security.Principal.WindowsPrincipal($me)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $elevated) {
    try { Write-OutFile $StateFile @('not-elevated') } catch { }
    exit 0
}
$meSid = [string]$me.User.Value

Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class DzOutdir
{
    [StructLayout(LayoutKind.Sequential)]
    struct SECURITY_ATTRIBUTES { public int nLength; public IntPtr lpSecurityDescriptor; public int bInheritHandle; }

    [StructLayout(LayoutKind.Sequential)]
    struct BY_HANDLE_FILE_INFORMATION
    {
        public uint FileAttributes; public long CreationTime; public long LastAccessTime; public long LastWriteTime;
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
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle h, out BY_HANDLE_FILE_INFORMATION info);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool MoveFileExW(string from, string to, uint flags);
    [DllImport("kernel32.dll")]
    static extern IntPtr LocalFree(IntPtr p);

    static SafeFileHandle held;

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
    // leads -- and keep the handle. Delete is not shared, so while it is
    // held nothing can rename or replace it. 0, or the Windows error.
    public static int Open(string path)
    {
        Close();
        // READ_CONTROL | FILE_READ_ATTRIBUTES ; share read+write ; OPEN_EXISTING ;
        // FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
        SafeFileHandle h = CreateFileW(path, 0x00020000 | 0x0080, 0x1 | 0x2, IntPtr.Zero, 3, 0x02000000 | 0x00200000, IntPtr.Zero);
        if (h.IsInvalid) { int e = Marshal.GetLastWin32Error(); return e == 0 ? -1 : e; }
        held = h;
        return 0;
    }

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

    public static void Close() { if (held != null) { held.Dispose(); held = null; } }

    // Rename, never replacing: fails when the new name is taken.
    public static int Move(string from, string to)
    {
        if (!MoveFileExW(from, to, 0)) { int e = Marshal.GetLastWin32Error(); return e == 0 ? -1 : e; }
        return 0;
    }
}
'@

function Get-HeldVerdict {
    # The verdict on the thing [DzOutdir] holds open. @{ Secure; Why; Readers }.
    $attrs = [DzOutdir]::Attributes()
    if ($attrs -lt 0) { return @{ Secure = $false; Why = 'what it is could not be read'; Readers = @() } }
    if (($attrs -band 0x400) -ne 0) { return @{ Secure = $false; Why = 'it is a link to another place (a junction or a symbolic link), not a folder'; Readers = @() } }
    if (($attrs -band 0x10) -eq 0) { return @{ Secure = $false; Why = 'it is a file, not a folder'; Readers = @() } }
    $sddl = [DzOutdir]::Sddl()
    if (-not $sddl) { return @{ Secure = $false; Why = 'its owner and access rules could not be read'; Readers = @() } }
    if ($sddl -cmatch 'NO_ACCESS_CONTROL' -or $sddl -cnotmatch 'D:') { return @{ Secure = $false; Why = 'it has no access rules at all, which lets everyone in'; Readers = @() } }
    $ds = New-Object System.Security.AccessControl.DirectorySecurity
    $ds.SetSecurityDescriptorSddlForm($sddl)
    $sidType = [System.Security.Principal.SecurityIdentifier]
    $rules = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($ds.GetAccessRules($true, $true, $sidType))) {
        $rules.Add([pscustomobject]@{ Sid = [string]$r.IdentityReference.Value; Rights = [int64][int]$r.FileSystemRights; Allow = ([string]$r.AccessControlType -eq 'Allow') })
    }
    return (Get-AclVerdict -Owner ([string]$ds.GetOwner($sidType).Value) -Protected ([bool]$ds.AreAccessRulesProtected) -Rules $rules.ToArray())
}

function Test-ListsTrusted {
    # On a folder that reads safe: the folder the audit reads its lists from
    # and calls a batch file in must not be a link or belong to anyone else.
    # (An administrator who locked only the top folder by hand would leave
    # that.) Returns '' or what is wrong. The top folder is held open and is
    # safe, so these paths cannot be swapped by a standard account.
    foreach ($sub in @('ThreatLists', 'selftest', 'selftest\ThreatLists')) {
        $d = $Path + '\' + $sub
        $di = New-Object System.IO.DirectoryInfo($d)
        if (-not $di.Exists) { continue }
        if (($di.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return ('its subfolder ' + $sub + ' is a link to another place') }
        $sidType = [System.Security.Principal.SecurityIdentifier]
        $o = [string](Get-Acl -LiteralPath $d -ErrorAction Stop).GetOwner($sidType).Value
        if (-not (Test-TrustedSid $o)) { return ('its subfolder ' + $sub + ' belongs to ' + $o) }
        if ($sub -eq 'selftest') { continue }
        foreach ($f in $di.EnumerateFileSystemInfos()) {
            if (($f.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return ($sub + '\' + (ConvertTo-ShownText $f.Name) + ' is a link to another place') }
            $o = [string](Get-Acl -LiteralPath $f.FullName -ErrorAction Stop).GetOwner($sidType).Value
            if (-not (Test-TrustedSid $o)) { return ($sub + '\' + (ConvertTo-ShownText $f.Name) + ' belongs to ' + $o) }
        }
    }
    return ''
}

$movedTo = ''
$movedWhy = ''
$sddlNew = Get-FolderSddl $meSid
for ($round = 1; $round -le 4; $round++) {
    $e = [DzOutdir]::Create($Path, $sddlNew)
    if ($e -eq 0) {
        # Read back what was made, from a handle on it.
        $eo = [DzOutdir]::Open($Path)
        if ($eo -ne 0) { Stop-Refused ('It was created, but could not be opened to check it (Windows error ' + $eo + ').') 'Run the audit again. If this repeats, restart the PC and run it before anyone else signs in.' }
        $v = Get-HeldVerdict
        if (-not $v.Secure) { Stop-Refused ('It was created, but read back as not safe: ' + $v.Why + '.') 'Run the audit again. If this repeats, restart the PC and run it before anyone else signs in.' }
        if ($movedTo) {
            $lines = @(
                ('  [WARNING] Until this run, any account on this PC could change the files in ' + $Path + ' (' + $movedWhy + ').'),
                '  [INFO] That is how every earlier version of doze_sec left it. A folder others could write to cannot be',
                '  [INFO] made trustworthy by changing it, so it was renamed, as it was, to',
                ('  [INFO]     ' + $movedTo),
                '  [INFO] and this run uses a NEW folder that only administrators can write to and only administrators',
                '  [INFO] and this account can read. Your earlier reports are in the renamed folder; nothing was deleted.',
                '  [INFO] The threat lists were copied again from the tool''s own. A saved baseline was NOT carried over,',
                '  [INFO] because it cannot be vouched for: take a new one (-baseline). Do not run an Undo or Remediation',
                '  [INFO] script from the renamed folder without reading it first: any account could have edited it.'
            )
            # Kept in the new folder until the bat has put it in the report
            # and the ledger: a run that stops early cannot lose it.
            try { Write-OutFile ($Path + '\dz_outdir_moved.txt') $lines }
            catch { Stop-Refused ('The new folder was made, but the note about the renamed one could not be written: ' + (ConvertTo-ShownText $_.Exception.Message)) 'Run the audit again.' }
            Stop-Guard 'hardened' 0
        }
        Stop-Guard 'created' 0
    }
    if ($e -ne 183 -and $e -ne 80) {
        Stop-Refused ('It could not be created (Windows error ' + $e + ').') 'Check that the drive is not full or read-only, then run the audit again.'
    }
    # Something has the name. Look at it through one handle.
    $why = ''
    $eo = [DzOutdir]::Open($Path)
    if ($eo -eq 2 -or $eo -eq 3) { continue }
    if ($eo -ne 0) { $why = 'it could not be opened to check it (Windows error ' + $eo + ')' }
    else {
        $v = Get-HeldVerdict
        if ($v.Secure) {
            $lt = ''
            try { $lt = Test-ListsTrusted } catch { $lt = 'what it holds could not be checked (' + (ConvertTo-ShownText $_.Exception.Message) + ')' }
            if (-not $lt) {
                $has = (Test-TrustedSid $meSid)
                foreach ($r in @($v.Readers)) { if (Test-SameText $r $meSid) { $has = $true } }
                if (-not $has) {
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
                Stop-Guard 'ok' 0
            }
            $why = $lt
        } else { $why = $v.Why }
    }
    [DzOutdir]::Close()
    # Not safe: move it aside, as it is.
    $moved = $false; $em = 0
    $now = Get-Date
    for ($t = 0; $t -lt 6 -and -not $moved; $t++) {
        $aside = Get-AsideName -P $Path -Now $now -Try $t
        $em = [DzOutdir]::Move($Path, $aside)
        if ($em -eq 0) { $moved = $true; if (-not $movedTo) { $movedTo = $aside; $movedWhy = $why } }
        elseif ($em -eq 2 -or $em -eq 3) { $moved = $true }
        elseif ($em -ne 183 -and $em -ne 80) { break }
    }
    if (-not $moved) {
        Stop-Refused ('Any account on this PC can change it (' + $why + '), and it could not be renamed out of the way (Windows error ' + $em + '): a program is using it.') ('Close every window and program that has ' + $Path + ' open (a File Explorer window, a command prompt sitting in it, an open report), or restart the PC, then run the audit again. Or rename the folder yourself, to any other name, and run the audit again. Nothing in it is deleted either way.')
    }
}
Stop-Refused 'Each time it was renamed out of the way, something made a new one with the same name before the audit could.' 'A program on this PC is doing that on purpose. Restart the PC and run the audit before any other account signs in.'
