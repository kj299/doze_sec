# lsass_dump_config.ps1 -- settings that would have LSASS's memory written to a
# file, and any such file already on disk (T1003.001). Section 12.
#
# WHY. A copy of LSASS made to read its secrets lives for seconds, so the live
# snapshot will rarely catch one (Section 4) and the Security log holds the
# record only while process creation is audited (Section 12's companion check,
# lsass_copy_events.ps1). This check reads what PERSISTS whatever the auditing
# state: the three documented ways Windows can be told to write a memory dump
# of a named program, all of them an ordinary registry write, and none of them
# read by this audit before now.
#
#   * Silent process exit monitoring. Microsoft ("Registry Entries for Silent
#     Process Exit"): turning it on "sets the FLG_MONITOR_SILENT_PROCESS_EXIT
#     flag in ... Image File Execution Options\<ProcessName>\GlobalFlag" (that
#     flag is 0x200), and the per-program settings live under
#     ...\SilentProcessExit\<ProcessName>: ReportingMode (0x2 is LOCAL_DUMP,
#     "a dump file is created for the monitored process"), LocalDumpFolder
#     (default "%TEMP%\Silent Process Exit"), DumpType, MonitorProcess.
#   * Windows Error Reporting local dumps. Microsoft ("Collecting User-Mode
#     Dumps"): ...\Windows Error Reporting\LocalDumps[\<ProcessName>] with
#     DumpFolder, DumpCount, DumpType (2 is a full dump).
#   * A dump file already written, where those settings point.
#
# GRADE THE VALUES, NEVER THE KEY. Microsoft documents
# IFEO\LSASS.exe\AuditLevel=00000008 for LSA protection's audit mode, which is
# on by default on a clean-installed Windows 11 22H2 or later, so the IFEO key
# for lsass.exe EXISTS on healthy machines and says nothing by itself. The same
# mistake once reported an empty leftover PortProxy key as an indicator
# (CLAUDE.md, "Key existence is not evidence").
#
# WHAT IT CANNOT SEE, said where it applies: a program that dumps LSASS without
# asking Windows to do it leaves none of these settings -- only, perhaps, the
# file. A dump written somewhere this check does not look is invisible, so the
# OK line names the folders it looked in rather than claiming none exists.
#
# WHAT IT DOES NOT OPEN, and says so: a dump folder -- named by the registry
# or a default one -- that is not on a drive of this machine, or has on its
# path a folder that does not answer, a name (as written OR as the disk
# stores it: an 8.3 short name can stand for any long one) .NET or Win32
# would read differently, or a link that does not lead to such a path (a
# network path would make this elevated audit connect to that machine); and,
# inside a dump folder, a link, an item whose data is not on this disk, and a
# name .NET cannot open (a trailing dot or space, or a device name such as
# NUL). Each is NAMED -- a folder link in [INFO], any other folder as a gap,
# a file named like a dump as a dump that was not read, saying why. The
# search lists the path the walk checked (the walk, every re-check, the name
# on disk and the header read go through \\?\, so an 8.3 name is never
# expanded behind the walk's back; the listings get the walked, long path).
# The dump folder is asked for its attributes before anything in it is
# opened, and every later open -- a listing, a reparse-tag read (which lists
# the folder above), a header read, a link-target read -- comes right after
# every folder from the dump folder down to it is asked again, against what
# its listing showed. A compressed or deduplicated file is read through its reparse
# point only while it is still the kind it was listed as; any other header
# is read through a handle that never follows a link. The first change
# those checks see (to a folder or file the search reads through) stops the
# search of that dump folder, and what was not opened is named. That
# leaves the list-then-open race to a blind swap in the moment between a
# check and the open after it (each open is one such moment), and to a
# swap of a folder ABOVE the dump folder, which the walk checked once and
# nothing asks again (both declared; backlog).
# Find-DumpFiles and Get-FolderRefusal hold those rules, pure, with their
# self-tests.
#
# MARKERS (the log_gap_check idiom): dz_lsadump.txt holds the highest severity
# found; dz_lsadump_gap.txt when a key could not be read at all, or a dump
# folder or a folder inside one could not be searched (its own ledger row):
# refused, not opened (above), or listed by its folder yet not openable by
# name; dz_lsadump_deferred.txt holds the count a standard-user token could
# not perform -- a key, or a dump folder outside this account's profile that
# it was DENIED -- added to DEFERRED_COUNT, never a ledger row. Any other
# folder failure is a gap on any token: the token does not explain it.
#
# -ImageName is the program whose dump settings are read; the audit leaves it
# at lsass.exe. CI points it at a harmless test name to prove the grading
# without touching the runner's real LSASS (the -Image idiom of
# lsass_copy_events.ps1).
#
# Read-only. Windows PowerShell 5.1 and pwsh. Pure ASCII.

[CmdletBinding()]
param(
    [string]$MarkerDir = '',
    [string]$ImageName = 'lsass.exe',
    [int]$Elevated = -1,
    [switch]$SelfTest
)
$ErrorActionPreference = 'Continue'

function Write-Marker {
    param([string]$Name, [string]$Sev)
    if ($Sev -eq 'OK') { return }
    # The marker IS the route to the findings ledger: a failed write turns a
    # finding into a CLEAN section. Create the directory, and let a genuine
    # write failure print instead of vanishing.
    if (-not (Test-Path -LiteralPath $MarkerDir)) {
        New-Item -ItemType Directory -Path $MarkerDir -Force -EA SilentlyContinue | Out-Null
    }
    Set-Content -LiteralPath (Join-Path $MarkerDir ("dz_{0}.txt" -f $Name)) -Value $Sev -Encoding ASCII
}

function Get-MaxSev {
    param([string]$A, [string]$B)
    if ($A -eq 'CRITICAL' -or $B -eq 'CRITICAL') { return 'CRITICAL' }
    if ($A -eq 'WARNING' -or $B -eq 'WARNING') { return 'WARNING' }
    return 'OK'
}

# Copied from tools\ioc_hash_check.ps1 and pinned by lint_shared_copies
# (every function from here to Get-ReparseTag): the characters .NET drops
# from the end of a path (a name ending in one is listed but opens a decoy
# without it), text shown by number, and what kind of item may be opened.
function Get-DroppedAtEnd {
    return [char[]]@([char]0x2E, [char]0x09, [char]0x0A, [char]0x0B, [char]0x0C, [char]0x0D, [char]0x20, [char]0x85, [char]0xA0)
}
$script:DroppedAtEnd = [char[]](Get-DroppedAtEnd)
function Test-TrailingDropped {
    param([string]$Name)
    if ($Name.Length -eq 0) { return $false }
    return ([Array]::IndexOf($script:DroppedAtEnd, $Name[$Name.Length - 1]) -ge 0)
}
function Test-DeviceName {
    param([string]$Name)
    # A name Win32 reads as a DOS device: CON, PRN, AUX, NUL, COM0-9 and
    # LPT0-9 (with the superscript digits 1-3), CONIN$, CONOUT$, CLOCK$ --
    # whatever follows a dot, and trailing spaces before it. Windows lists such
    # an entry, and asking for it by name reaches the device instead.
    # Compared ordinally without case (which can over-match, never miss).
    $b = [string]$Name
    $dot = $b.IndexOf([char]46)
    if ($dot -ge 0) { $b = $b.Substring(0, $dot) }
    $b = $b.TrimEnd([char]32)
    foreach ($d in @('CON', 'PRN', 'AUX', 'NUL', 'CONIN$', 'CONOUT$', 'CLOCK$')) { if ([string]::Equals($b, $d, [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    if ($b.Length -eq 4) {
        $p = $b.Substring(0, 3)
        if ([string]::Equals($p, 'COM', [StringComparison]::OrdinalIgnoreCase) -or [string]::Equals($p, 'LPT', [StringComparison]::OrdinalIgnoreCase)) {
            $c = [int]$b[3]
            if (($c -ge 48 -and $c -le 57) -or $c -eq 185 -or $c -eq 178 -or $c -eq 179) { return $true }
        }
    }
    return $false
}
function Get-ShownText {
    param([string]$Text)
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in ([string]$Text).ToCharArray()) {
        $c = [int]$ch
        if ($c -lt 0x20 -or $c -gt 0x7E) { [void]$sb.Append(('<U+{0:X4}>' -f $c)) } else { [void]$sb.Append($ch) }
    }
    $t = $sb.ToString()
    $m = [regex]::Match($t, ' +\z')
    if ($m.Success) { $t = $t.Substring(0, $m.Index) + ('<U+0020>' * $m.Length) }
    return $t
}
function Get-OpenKind {
    param([long]$Attributes, $Tag)
    # Only a reparse point keeps its data off this disk: offline (0x1000),
    # recall on open (0x40000) and recall on data access (0x400000) are acted
    # on by the filter behind a reparse tag. On an ordinary file or folder
    # they recall nothing -- there 0x40000 is FILE_ATTRIBUTE_EA (extended
    # attributes: WSL metadata), and anyone can set offline (attrib +O) -- so
    # it is opened: refusing it let that one bit turn a finding into a gap.
    if (($Attributes -band 0x400) -eq 0) { return 'open' }
    $remote = (($Attributes -band 0x441000) -ne 0)
    if ($null -eq $Tag) { return 'unknown' }
    # As 32 unsigned bits, whatever type the tag arrives in, compared with
    # DECIMAL constants: PowerShell reads a hex literal of 0x80000000 or more
    # as a NEGATIVE Int32 (and engines may differ on a suffixed one), so
    # 0x80000017 never equals the [uint32] Get-ReparseTag returns. A decimal
    # past the Int32 range is an Int64 on every engine (file_walk_check
    # writes its tags the same way).
    $t = ([long]$Tag) -band 4294967295
    if (($t -band 536870912) -ne 0) { return 'link' }    # 0x20000000, the name-surrogate bit
    if ($remote) { return 'remote' }
    # 0x80000017 WOF, 0x80000013 dedup, 0x9000x01A cloud (mask 0xFFFF0FFF).
    if ($t -eq 2147483671 -or $t -eq 2147483667 -or ($t -band 4294905855) -eq 2415919130) { return 'open' }
    return 'unknown'
}
function Get-NotOpenedWhy {
    param([string]$Kind)
    if ($Kind -eq 'link') { return 'a link, not followed' }
    if ($Kind -eq 'remote') { return 'its data is not on this disk (a cloud placeholder), not downloaded' }
    return 'a reparse point of a kind this check does not open'
}
function Get-ReparseTag {
    param([string]$Path)
    try {
        if (-not ('DozeSec.ReparseTag' -as [type])) {
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace DozeSec {
    public static class ReparseTag {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WIN32_FIND_DATAW {
            public uint dwFileAttributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME c, a, w;
            public uint nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string cFileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string cAlternateFileName;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr FindFirstFileW(string name, out WIN32_FIND_DATAW data);
        [DllImport("kernel32.dll")]
        static extern bool FindClose(IntPtr h);
        public static long Get(string path) {
            WIN32_FIND_DATAW d;
            IntPtr h = FindFirstFileW(path, out d);
            if (h == new IntPtr(-1)) { return -1; }
            FindClose(h);
            if ((d.dwFileAttributes & 0x400) == 0) { return 0; }
            return (long)d.dwReserved0;
        }
    }
}
'@
        }
        $p = $Path
        if ($p.Length -ge 248 -and -not $p.StartsWith('\\')) { $p = '\\?\' + $p }
        $r = [DozeSec.ReparseTag]::Get($p)
        if ($r -lt 0) { return $null }
        return [uint32]$r
    } catch { return $null }
}

# Is an exception of the named type anywhere in the chain?
function Test-ErrIs {
    param($Exception, [string]$TypeName)
    $x = $Exception
    while ($null -ne $x) { if ($x.GetType().FullName -eq $TypeName) { return $true }; $x = $x.InnerException }
    return $false
}

# The innermost message of an error: a .NET method's own failure arrives
# wrapped ("Exception calling ..."), and the reader needs what Windows said.
function Get-ErrText {
    param($Exception)
    $x = $Exception
    while ($null -ne $x -and $null -ne $x.InnerException) { $x = $x.InnerException }
    if ($null -eq $x) { return '' }
    return [string]$x.Message
}

# PURE. A link's target as Windows stores it, written as a path: \??\C:\x is
# C:\x; \??\UNC\h\s and UNC\h\s are \\h\s. Anything else is left as it is,
# and so refused by the walk unless it begins with a drive letter: a volume
# (Volume{guid}\x, as a volume mounted on a folder reads) is NOT taken as one
# -- Windows PowerShell's .Target reads a relative link's text the same way,
# so a relative link named like a volume would be approved while Windows
# resolves it beside the link, somewhere else (round three's review).
function ConvertTo-LinkTargetPath {
    param([string]$Target)
    $t = [string]$Target
    if ($t.StartsWith('\??\', [StringComparison]::Ordinal)) { $t = $t.Substring(4) }
    if ($t.StartsWith('UNC\', [StringComparison]::OrdinalIgnoreCase)) { $t = '\' + $t.Substring(3) }
    return $t
}

# PURE. Whether a dump folder may be opened, walked from the drive root one
# folder at a time BEFORE anything is opened. A folder the registry names is
# whatever anyone who could write that key chose: a network path would make
# this elevated audit connect to that machine and offer it this account's
# credentials, and break -readonly's "no network connections" -- and so would
# a link anywhere on the way. A default folder can hold a link too (any user
# can create C:\Windows\Temp\Silent Process Exit). So a folder is opened only
# when it is on a drive of this machine (fixed, removable, disc or RAM:
# none can connect anywhere) and every folder on its path is a plain
# folder, or a link whose target is itself such a path, written with a drive
# letter (followed by walking the target, at most 8 links deep): a junction
# relocating a profile to D:\ is fine; a link to \\host\share, a relative
# link and a volume mounted on a folder are not (the last is a declared gap
# on a profile-disk machine; docs\design\backlog.md). No name on the path may
# end in a character .NET drops or be a device name. A folder on the path
# that does not answer refuses the whole path, default or not: a link past
# it could not be seen (a standard user cannot list C:\Windows\Temp, so a
# link planted there with its attributes denied would otherwise be
# followed). Every name is checked as the disk stores it too (an 8.3 short
# name can stand for any long one), and the walk goes on under that name.
# The search then lists the path that was WALKED, never the one as written,
# so nothing it lists was reached through a link the walk did not see.
#   $DriveKind  { param($letter) } the drive's type: Fixed, Network,
#                                  NoRootDirectory ...
#   $Attr       { param($path) }  @{ Ok; Value; Name } | @{ Missing } |
#                                 @{ Ok = $false; Denied; Why } -- Name is
#                                 the step's name as the disk stores it
#   $LinkTarget { param($path) }  where a link points, as Windows stores it
# Returns @{ Why; Denied; Absent; Path }: Why is '' when the folder may be
# opened, and Path is then the walked path to search ('' when the folder is
# not there); Denied says a refusal was this token being denied (a deferral
# on a standard-user token, outside this account's profile); Absent says the
# drive is not there at all.
function Get-FolderRefusal {
    param([string]$Path, [scriptblock]$DriveKind, [scriptblock]$Attr, [scriptblock]$LinkTarget, [int]$Hops = 0)
    if ($Path.IndexOf([char]47) -ge 0) { return @{ Why = 'holds a forward slash, so it was not opened'; Denied = $false; Absent = $false; Path = '' } }
    if ($Path -cnotmatch '^[A-Za-z]:\\') { return @{ Why = 'is not a plain path on a local drive (it does not begin with a drive letter), so it was not opened: a network path would make this audit connect to another machine'; Denied = $false; Absent = $false; Path = '' } }
    $root = $Path.Substring(0, 3)
    $kind = [string](& $DriveKind $Path.Substring(0, 1))
    if ($kind -ceq 'NoRootDirectory') { return @{ Why = ''; Denied = $false; Absent = $true; Path = '' } }
    # A drive on this machine -- a fixed disk, a removable one, a disc, a RAM
    # disk -- cannot make this audit connect anywhere. A network drive can,
    # and a drive whose type Windows will not say is treated as one.
    if (@('Fixed', 'Removable', 'CDRom', 'Ram') -cnotcontains $kind) {
        $shownKind = 'a type it could not tell'
        if ($kind) { $shownKind = $kind }
        return @{ Why = ('is on a drive Windows reports as ' + $shownKind + ', not a drive on this machine, so it was not opened'); Denied = $false; Absent = $false; Path = '' }
    }
    $parts = $Path.Substring($root.Length).Split([char]92)
    $cur = $root
    for ($i = 0; $i -lt $parts.Length; $i++) {
        $part = [string]$parts[$i]
        if ($part.Length -eq 0) { continue }
        if ($part -ceq '.' -or $part -ceq '..') { return @{ Why = 'holds a . or .. step, so it was not opened'; Denied = $false; Absent = $false; Path = '' } }
        # A wildcard or a character no file name holds: through \\?\ the
        # disk would match the first name that fits, and walk that.
        if ($part -cmatch '[\*\?<>"|\x00-\x1F]') { return @{ Why = ('has a folder name holding a character no file name holds (' + (Get-ShownText $part) + '), so it was not opened'); Denied = $false; Absent = $false; Path = '' } }
        if (Test-TrailingDropped $part) { return @{ Why = ('has a folder name ending in a character this check cannot open it by (' + (Get-ShownText $part) + '), so it was not opened'); Denied = $false; Absent = $false; Path = '' } }
        if (Test-DeviceName $part) { return @{ Why = ('has a folder name Windows reads as a device (' + (Get-ShownText $part) + '): asked for by name it is the device, so it was not opened'); Denied = $false; Absent = $false; Path = '' } }
        $parent = $cur
        $cur = $cur.TrimEnd('\') + '\' + $part
        $a = & $Attr $cur
        # Missing: nothing past here exists, so nothing past here can be a
        # link either -- the search names the folder as absent.
        if ($a.Missing) { return @{ Why = ''; Denied = $false; Absent = $false; Path = '' } }
        if (-not $a.Ok) { return @{ Why = ('could not be checked for a link on its path: ' + (Get-ShownText $cur) + ' did not answer (' + [string]$a.Why + '), so it was not opened'); Denied = [bool]$a.Denied; Absent = $false; Path = '' } }
        # The name as the DISK stores it. A short (8.3) name -- which can be
        # set to anything, with no ~ in it -- names a folder whose real name
        # the rules above never saw (dumps. behind DUMPS~1, nul.abcd behind
        # NUL~1.ABC), and every later step reaches that real name: the rules
        # apply to it too, and the walk goes on under it.
        $disk = [string]$a.Name
        if (-not $disk) { return @{ Why = ('could not be checked: the name on disk of ' + (Get-ShownText $cur) + ' could not be read, so it was not opened'); Denied = $false; Absent = $false; Path = '' } }
        if (-not [string]::Equals($disk, $part, [StringComparison]::Ordinal)) {
            if (Test-TrailingDropped $disk) { return @{ Why = ('has a folder written ' + (Get-ShownText $part) + ' whose name on disk, ' + (Get-ShownText $disk) + ', ends in a character this check cannot open it by, so it was not opened'); Denied = $false; Absent = $false; Path = '' } }
            if (Test-DeviceName $disk) { return @{ Why = ('has a folder written ' + (Get-ShownText $part) + ' whose name on disk, ' + (Get-ShownText $disk) + ', Windows reads as a device, so it was not opened'); Denied = $false; Absent = $false; Path = '' } }
            $cur = $parent.TrimEnd('\') + '\' + $disk
        }
        if ((([long]$a.Value) -band 0x400) -eq 0) { continue }
        # A link or other reparse point: followed only by walking its target.
        $link = Get-ShownText $cur
        $t = ''
        try { $t = ConvertTo-LinkTargetPath ([string](& $LinkTarget $cur)) } catch { $t = '' }
        if (-not $t) { return @{ Why = ('has a link or other reparse point on its path (' + $link + ') whose target this check could not read, not followed'); Denied = $false; Absent = $false; Path = '' } }
        if ($Hops -ge 8) { return @{ Why = ('has more than 8 links on its path (the last at ' + $link + '), not followed'); Denied = $false; Absent = $false; Path = '' } }
        $next = $t.TrimEnd('\')
        if ($i + 1 -lt $parts.Length) { $next = $next + '\' + [string]::Join('\', $parts, $i + 1, $parts.Length - $i - 1) }
        if ($next -cmatch '^[A-Za-z]:$') { $next = $next + '\' }
        $sub = Get-FolderRefusal -Path $next -DriveKind $DriveKind -Attr $Attr -LinkTarget $LinkTarget -Hops ($Hops + 1)
        if ($sub.Why) { return @{ Why = ('has a link on its path (' + $link + ' leads to ' + (Get-ShownText $t) + '), and that path ' + $sub.Why); Denied = [bool]$sub.Denied; Absent = $false; Path = '' } }
        return $sub
    }
    return @{ Why = ''; Denied = $false; Absent = $false; Path = $cur }
}

# PURE. Where a refusal goes. A denial is the token's to explain (a deferral
# on a standard-user token, outside this account's profile; a gap anywhere
# else). The every-program WER folder refused for any other reason is a
# general setting this check names but does not grade ([INFO]). Anything
# else is a raised gap.
function Get-RefusalRoute {
    param([string]$Kind, [bool]$Denied)
    if ($Denied) { return 'failure' }
    if ($Kind -ceq 'global') { return 'info' }
    return 'gap'
}

# PURE. The search of one dump folder and the folders directly inside it.
# Nothing in it is skipped without a word: a name .NET cannot open, a device
# name, a link, and an item whose data is not on this disk are NAMED -- a
# folder link in [INFO] (a gap when named like this program's dump
# subfolder), any other such folder as a gap, a file named like a dump as a
# dump that was not read, saying why -- and a
# folder that is listed but cannot be opened by name is churn only when its
# folder, asked again, no longer lists it (CLAUDE.md, "a walk has three ways
# to read clean without looking"): a reserved device name such as NUL is
# listed and then "not found" by name, which is exactly how it hides.
#   $ListDir   { param($dir) }  its items (Name, FullName, PSIsContainer,
#                               Attributes, Length, LastWriteTimeUtc, Target),
#                               or throws
#   $ListNames { param($dir) }  the names it holds, as the disk spells them,
#                               or throws
#   $Tag       { param($path) } a reparse tag, or $null
#   $ReadHead  { param($path, $allowReparse) } $true when the file begins
#                               with the minidump signature, $false when it
#                               does not, 'reparse' when the file is now a
#                               link or other reparse point (never followed
#                               unless $allowReparse: one it was listed as),
#                               or throws
#   $Recheck   { param($path) } attribute-only, as Get-FolderRefusal's $Attr:
#                               asked of the dump folder when its search
#                               begins (the baseline) and before anything
#                               is opened through it, of a subfolder just
#                               before it is listed, of each folder above an
#                               item just before its tag, header or target
#                               is read, and of a file read through its
#                               reparse point just before that read
# Returns @{ Files; Gaps; Links; Failures }. Files: @{ Path; Length;
# Modified; IsDump; NotRead }, NotRead saying why a file was not opened.
# Gaps: raised on any token -- the token explains none of them. Links: folder
# links, named in [INFO] and not followed. Failures: @{ Path; Exception }
# for a subfolder that refused, which the caller classifies by token. The
# folder's own listing failing throws, for the caller to classify the same way.
function Find-DumpFiles {
    param([string]$Folder, [string]$Base, [scriptblock]$ListDir, [scriptblock]$ListNames, [scriptblock]$Tag, [scriptblock]$ReadHead, [scriptblock]$Recheck)
    $res = @{ Files = (New-Object System.Collections.ArrayList); Gaps = (New-Object System.Collections.ArrayList); Links = (New-Object System.Collections.ArrayList); Failures = (New-Object System.Collections.ArrayList) }
    # The base name is matched literally: a [ or ] in it is not a wildcard.
    $baseLit = [System.Management.Automation.WildcardPattern]::Escape($Base)
    $pattern = '*' + $baseLit + '*.dmp'
    $dirPattern = '*' + $baseLit + '*'
    $devWhy = 'its name is one Windows reads as a device (NUL, CON, COM1 ...), so opening it by that name would open the device'
    $hideWhy = 'its name ends in a character this check cannot open it by (a trailing dot, space or similar), a way to hide a file'
    $toRead = New-Object System.Collections.ArrayList
    $subs = New-Object System.Collections.ArrayList
    $late = New-Object System.Collections.ArrayList
    # Is a folder still what its listing showed? '' when it is, otherwise
    # why not. Attribute-only (an open for attributes alone breaks no lock,
    # so it gives no signal an attacker can wait on; it does resolve the
    # whole path, so a folder above is asked first), and a reparse tag is read from the
    # folder above (FindFirstFileW lists, never opens). A folder listed as a
    # reparse point this check opens (a cloud folder kept on this disk) must
    # still carry the same tag; any other folder must still be none.
    $sameAsListed = {
        param([string]$P, [long]$Now, [long]$Was, $WasTag)
        $wasRp = (($Was -band 0x400) -ne 0)
        $nowRp = (($Now -band 0x400) -ne 0)
        if ($nowRp -and -not $wasRp) { return 'it was not a link or other reparse point when it was listed and is one now' }
        if ($wasRp) {
            if (-not $nowRp) { return 'its reparse kind is not the one it was listed with' }
            $nt = & $Tag $P
            if ($null -eq $nt -or $null -eq $WasTag -or ((([long]$nt) -band 4294967295) -ne (([long]$WasTag) -band 4294967295))) { return 'its reparse kind is not the one it was listed with' }
        }
        return ''
    }
    $changedSince = {
        param([string]$P, [long]$Was, $WasTag)
        $ra = & $Recheck $P
        if ($ra.Missing) { return 'it was not found when asked again' }
        if (-not $ra.Ok) { return ('it could not be asked again (' + [string]$ra.Why + ')') }
        return (& $sameAsListed $P ([long]$ra.Value) $Was $WasTag)
    }
    # What a folder that failed its re-check did, as a sentence: a folder
    # that did not answer is not said to have changed.
    $askedWhy = {
        param([string]$P, [string]$Chg)
        if ($Chg.StartsWith('it could not be asked again', [StringComparison]::Ordinal)) { return ((Get-ShownText $P) + ' did not answer when asked again' + $Chg.Substring(27)) }
        return ((Get-ShownText $P) + ' changed after it was listed (' + $Chg + ')')
    }
    # Every folder an item is reached through, asked again; '' when all are
    # as listed, otherwise the first that is not, as a sentence. The search
    # stops there.
    $parentsWhy = {
        param($Ps)
        foreach ($pp in @($Ps)) {
            $pc = & $changedSince ([string]$pp.Path) ([long]$pp.Attr) $pp.Tag
            if ($pc) { $w = & $askedWhy ([string]$pp.Path) $pc; $halt.Why = $w; return $w }
        }
        return ''
    }
    # One listing's items: files to read, files named without opening, and
    # (at the top level only) folders to look inside. $Parents: the folders
    # a file there is reached through, each with what its listing showed.
    $sort = {
        param($items, [bool]$Top, $Parents)
        foreach ($it in @($items)) {
            if ($null -eq $it) { continue }
            $nm = [string]$it.Name
            $shown = Get-ShownText ([string]$it.FullName)
            $isDir = [bool]$it.PSIsContainer
            if ($isDir -and -not $Top) { continue }
            if (Test-TrailingDropped $nm) {
                if ($isDir) { [void]$res.Gaps.Add($shown + ' has a name this check cannot open (a trailing dot, space or similar character, which can be used to hide what is inside)') }
                elseif ($nm.TrimEnd($script:DroppedAtEnd) -like $pattern) { [void]$res.Files.Add(@{ Path = $shown; Length = $it.Length; Modified = $it.LastWriteTimeUtc; IsDump = $null; NotRead = $hideWhy }) }
                continue
            }
            # A device name (NUL, CON, COM1, nul.640 ...): Windows lists the
            # entry, and asking for it by name reaches the device -- on 5.1
            # Get-ChildItem calls such a folder "not found", or may list the
            # device. Never asked for by name.
            if (Test-DeviceName $nm) {
                if ($isDir) { [void]$res.Gaps.Add($shown + ' has a name Windows reads as a device (NUL, CON, COM1 ...): asked for by name it is the device, not this folder, so what is inside was not searched') }
                elseif ($nm -like $pattern) { [void]$res.Files.Add(@{ Path = $shown; Length = $it.Length; Modified = $it.LastWriteTimeUtc; IsDump = $null; NotRead = $devWhy }) }
                continue
            }
            # Opened or not, by Get-OpenKind: only a reparse point keeps its
            # data off this disk, so a plain folder with offline bits set
            # (anyone can set them) is listed like any other.
            $attr = [long]$it.Attributes
            $tg = $null
            $tagWhy = ''
            if (($attr -band 0x400) -ne 0) {
                # Reading a tag lists the folder above (FindFirstFileW) by
                # its full path: every folder it is reached through is asked
                # again first, and once the search has stopped none is read.
                if (-not $halt.Why) { [void](& $parentsWhy $Parents) }
                if ($halt.Why) { $tagWhy = 'its kind was not read: the search of its dump folder stopped when ' + $halt.Why }
                else { $tg = & $Tag ([string]$it.FullName) }
            }
            $kind = Get-OpenKind -Attributes $attr -Tag $tg
            if ($kind -ne 'open') {
                # Named at the end (below), never opened here.
                if ($isDir -or $nm -like $pattern) { [void]$late.Add(@{ It = $it; Kind = $kind; IsDir = $isDir; Shown = $shown; Nm = $nm; Parents = @($Parents); TagWhy = $tagWhy }) }
                continue
            }
            if ($isDir) { [void]$subs.Add(@{ It = $it; Attr = $attr; Tag = $tg }) }
            elseif ($nm -like $pattern) { [void]$toRead.Add(@{ It = $it; Attr = $attr; Tag = $tg; Parents = @($Parents) }) }
        }
    }
    # The folder itself, as it stands before anything in it is opened: the
    # walk that chose it saw no link or other reparse point on its path.
    # Its own state when its search begins is the baseline every
    # later re-check compares against. One that does not answer is thrown,
    # as its listing failing is, for the caller to classify by token; one
    # that has become a link since the walk is a gap, never listed.
    $tq = & $Recheck $Folder
    if ($tq.Missing) { throw (New-Object System.IO.DirectoryNotFoundException ((Get-ShownText $Folder) + ' was not found when its search began')) }
    if (-not $tq.Ok) {
        $bm = 'its attributes could not be read when its search began: ' + [string]$tq.Why
        if ($tq.Denied) { throw (New-Object System.UnauthorizedAccessException $bm) }
        throw (New-Object System.IO.IOException $bm)
    }
    if (((([long]$tq.Value) -band 0x400) -ne 0)) {
        [void]$res.Gaps.Add((Get-ShownText $Folder) + ' is a link or other reparse point when its search began, so it was not searched')
        return $res
    }
    $topWas = [long]$tq.Value
    $topParent = @{ Path = $Folder; Attr = $topWas; Tag = $null }
    # Once anything in this dump folder is seen to change while it is
    # searched, nothing more in it is opened: a change detected mid-search
    # is tampering, and every further open would be another try at the
    # swap. What was not yet opened is named, never cleared.
    $halt = @{ Why = ''; Pending = (New-Object System.Collections.ArrayList) }
    & $sort (@(& $ListDir $Folder)) $true @($topParent)
    # The race between a listing and an open by name. Each subfolder is asked
    # again, attribute-only, IMMEDIATELY before it is listed, and each folder
    # a file is reached through is asked again immediately before the file
    # is read (below). One that has become a link or other reparse point
    # since it was listed is named, never listed or read through. Not closed:
    # a swap made blind, in the moment between such a query and the open
    # that follows it (backlog).
    foreach ($sde in @($subs.ToArray())) {
        $sd = $sde.It
        $sp = [string]$sd.FullName
        $shown = Get-ShownText $sp
        $notFound = $null
        $items = $null
        $pend = @{ Shown = $shown; Match = ([string]$sd.Name -like $dirPattern) }
        if ($halt.Why) { [void]$halt.Pending.Add($pend); continue }
        # Everything below is reached THROUGH the dump folder: it is asked
        # again first.
        if (& $parentsWhy @($topParent)) { [void]$halt.Pending.Add($pend); continue }
        $a = & $Recheck $sp
        if ($a.Missing) { $notFound = 'not found when asked again' }
        elseif (-not $a.Ok) {
            $why = [string]$a.Why
            if ($a.Denied) { $exn = New-Object System.UnauthorizedAccessException $why } else { $exn = New-Object System.IO.IOException $why }
            [void]$res.Failures.Add(@{ Path = $sp; Exception = $exn })
            continue
        }
        else {
            $chg = & $sameAsListed $sp ([long]$a.Value) ([long]$sde.Attr) $sde.Tag
            if ($chg) {
                [void]$res.Gaps.Add($shown + ' changed after its folder was listed (' + $chg + '), so it was not searched')
                $halt.Why = $shown + ' changed after it was listed (' + $chg + ')'
                continue
            }
            try { $items = @(& $ListDir $sp) }
            catch {
                $ex = $_.Exception
                if ((Test-ErrIs $ex 'System.IO.DirectoryNotFoundException') -or (Test-ErrIs $ex 'System.Management.Automation.ItemNotFoundException')) { $notFound = Get-ErrText $ex }
                else { [void]$res.Failures.Add(@{ Path = $sp; Exception = $ex }); continue }
            }
        }
        if ($null -ne $notFound) {
            # Gone since it was listed, or never openable by that name? The
            # folder that listed it is asked again.
            $nm = [string]$sd.Name
            $still = $null
            if (& $parentsWhy @($topParent)) { [void]$res.Gaps.Add($shown + ' could not be opened by name (' + $notFound + '), and its folder was not listed again: ' + $halt.Why); continue }
            try { $still = (@(& $ListNames $Folder | Where-Object { [string]::Equals([string]$_, $nm, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0) } catch { $still = $null }
            if ($null -eq $still) { [void]$res.Gaps.Add($shown + ' could not be opened by name (' + $notFound + '), and its folder could not be listed again to tell whether it was removed') }
            elseif ($still) { [void]$res.Gaps.Add($shown + ' is listed by its folder, yet opening it by that name finds nothing (' + $notFound + '), so what is inside was not searched') }
            # Otherwise it is gone: churn, nothing to name.
            continue
        }
        & $sort $items $false @($topParent, @{ Path = $sp; Attr = [long]$sde.Attr; Tag = $sde.Tag })
    }
    foreach ($fe in @($toRead.ToArray())) {
        $file = $fe.It
        $fp = [string]$file.FullName
        # The first four bytes of a minidump are MDMP. A file merely NAMED
        # like one is reported as that, not as credentials on disk; a header
        # that cannot be read is treated as a dump. Every folder the file is
        # reached through is asked again first; then the file is opened
        # itself, never what a link there leads to -- except a reparse point
        # it was LISTED as and still is (a compressed or deduplicated file),
        # whose data is read through it as Windows reads it.
        $isDump = $null
        $nr = ''
        if ($halt.Why) { $nr = 'the search of its dump folder stopped when ' + $halt.Why + ', so it was not opened' }
        else {
            $pw = & $parentsWhy $fe.Parents
            if ($pw) { $nr = 'its folder ' + $pw + ', so it was not opened' }
        }
        $allow = ((([long]$fe.Attr) -band 0x400) -ne 0)
        if (-not $nr -and $allow) {
            # Read THROUGH its reparse point, so it is asked again first: the
            # same tag, and still a kind this check opens (a cloud file that
            # became a placeholder would be downloaded by the read). Not
            # closed: a swap made blind between this and the open (backlog).
            $fq = & $Recheck $fp
            $nt = & $Tag $fp
            if (-not $fq.Ok) {
                $fw = 'it was not found'
                if (-not $fq.Missing) { $fw = 'it did not answer (' + [string]$fq.Why + ')' }
                $nr = $fw + ' when asked again just before its read, so it was not opened'
                $halt.Why = (Get-ShownText $fp) + ' ' + $fw.Substring(3) + ' when asked again'
            }
            elseif ($null -eq $nt -or $null -eq $fe.Tag -or ((([long]$nt) -band 4294967295) -ne (([long]$fe.Tag) -band 4294967295)) -or (Get-OpenKind -Attributes ([long]$fq.Value) -Tag $nt) -ne 'open') { $nr = 'its reparse kind is not the one it was listed with, so it was not opened'; $halt.Why = (Get-ShownText $fp) + ' changed after it was listed (its reparse kind is not the one it was listed with)' }
        }
        if (-not $nr) {
            try {
                $h = & $ReadHead $fp $allow
                if ($h -is [string] -and [string]::Equals([string]$h, 'reparse', [StringComparison]::Ordinal)) { $nr = 'it was a plain file when its folder was listed and is now a link or other reparse point, so it was not opened'; $halt.Why = (Get-ShownText $fp) + ' changed after it was listed (it was a plain file and is now a link or other reparse point)' }
                else { $isDump = [bool]$h }
            } catch { $isDump = $null }
        }
        [void]$res.Files.Add(@{ Path = $fp; Length = $file.Length; Modified = $file.LastWriteTimeUtc; IsDump = $isDump; NotRead = $nr })
    }
    # Links and other reparse points, named last: reading where a link points
    # opens it, and an open is a signal an attacker can wait on -- so it comes
    # after every listing and every read.
    foreach ($l in @($late.ToArray())) {
        $it = $l.It
        $why = Get-NotOpenedWhy $l.Kind
        if ($l.TagWhy) { $why = $why + '; ' + $l.TagWhy }
        $chg = ''
        if ($l.Kind -eq 'link') {
            # Reading where it points opens the link by its full path, and
            # every folder above it is followed: each is asked again first,
            # as before a header read. One that changed is named, and the
            # target is not read.
            if ($halt.Why) { $chg = 'stopped'; $why = $why + '; where it points was not read: the search of its dump folder stopped when ' + $halt.Why }
            else {
                $pw = & $parentsWhy $l.Parents
                if ($pw) { $chg = 'changed'; $why = $why + '; where it points was not read: its folder ' + $pw }
            }
            if (-not $chg) {
                $to = ''
                try { $to = (@($it.Target) | Where-Object { $_ } | ForEach-Object { Get-ShownText (ConvertTo-LinkTargetPath ([string]$_)) }) -join '; ' } catch { $to = '' }
                if ($to) { $why = $why + '; it points to ' + $to }
            }
        }
        # A folder link is named in [INFO], not raised, unless it is named
        # like a dump subfolder of this program: Windows Error Reporting
        # writes into the folder itself, a dump-on-exit writer makes a fresh
        # subfolder named for the program, and a dump folder set to a broad
        # folder holds Windows' own compatibility junctions (18k names links
        # the same way). Any other reparse point, or a folder whose data is
        # not on this disk, is a gap.
        # A folder link whose dump folder changed mid-search is a gap: the
        # change is the finding, never [INFO].
        if ($l.IsDir -and $l.Kind -eq 'link' -and -not ($l.Nm -like $dirPattern) -and -not $chg) { [void]$res.Links.Add($l.Shown + ': ' + $why) }
        elseif ($l.IsDir) { [void]$res.Gaps.Add($l.Shown + ': ' + $why) }
        else { [void]$res.Files.Add(@{ Path = $l.Shown; Length = $it.Length; Modified = $it.LastWriteTimeUtc; IsDump = $null; NotRead = $why }) }
    }
    if ($halt.Why) {
        $more = ''
        $pn = @($halt.Pending.ToArray())
        if ($pn.Count -gt 0) {
            # Named, those named like this program's dump subfolders first;
            # past twenty, counted.
            $ordered = @(@($pn | Where-Object { $_.Match }) + @($pn | Where-Object { -not $_.Match }))
            $shownNames = @($ordered | Select-Object -First 20 | ForEach-Object { [string]$_.Shown })
            $more = '; ' + $pn.Count + ' subfolder(s) were not searched: ' + ($shownNames -join ', ')
            if ($pn.Count -gt 20) { $more = $more + ', and ' + ($pn.Count - 20) + ' more' }
        }
        [void]$res.Gaps.Add((Get-ShownText $Folder) + ': the search of it stopped when ' + $halt.Why + ' while it was searched' + $more)
    }
    return $res
}

# PURE. The folders a configured dump-folder value names. The value arrives
# as stored (REG_EXPAND_SZ unexpanded), because the program that writes the
# dump expands it in ITS environment, and LSASS and Windows Error Reporting's
# writer run as SYSTEM: %TEMP% is searched as this account's, as
# C:\Windows\Temp and as the system profile's; %LOCALAPPDATA%, %APPDATA% and
# %USERPROFILE% as this account's and the system profile's. Nothing is
# trimmed: a trailing space is part of a folder's name (Win32 keeps it on a
# folder inside a path), and Get-FolderRefusal refuses a name .NET would open
# a decoy of. A '/' is read as a separator once variables are expanded, so
# one a variable brings in is split too.
#   $Expand { param($text) } expands %VAR% in this account's environment
function Get-ConfiguredFolders {
    param([string]$Value, [scriptblock]$Expand, [string]$WinDir)
    if ([string]::IsNullOrEmpty($Value) -or $Value.Trim().Length -eq 0) { return }
    $forms = New-Object System.Collections.ArrayList
    [void]$forms.Add($Value)
    if ($WinDir) {
        $w = $WinDir.TrimEnd('\')
        $sysProfile = $w + '\System32\config\systemprofile'
        $asSystem = @(
            @{ Var = '(?i)%(TEMP|TMP)%'; To = ($w + '\Temp') },
            @{ Var = '(?i)%(TEMP|TMP)%'; To = ($sysProfile + '\AppData\Local\Temp') },
            @{ Var = '(?i)%LOCALAPPDATA%'; To = ($sysProfile + '\AppData\Local') },
            @{ Var = '(?i)%APPDATA%'; To = ($sysProfile + '\AppData\Roaming') },
            @{ Var = '(?i)%USERPROFILE%'; To = $sysProfile }
        )
        # A -replace REPLACEMENT treats only '$' specially, so only '$' is
        # escaped: [regex]::Escape, which is for PATTERNS, once doubled every
        # backslash and reported the same file twice.
        foreach ($m in $asSystem) { if ($Value -match $m.Var) { [void]$forms.Add(($Value -replace $m.Var, ([string]$m.To).Replace('$', '$$'))) } }
    }
    foreach ($f in @($forms.ToArray())) {
        $x = [string]$f
        try { $x = [string](& $Expand $x) } catch { }
        $x = $x.Replace([char]47, [char]92).TrimEnd([char]92)
        if (-not $x) { continue }
        if ($x -cmatch '^[A-Za-z]:$') { $x = $x + '\' }
        $x
    }
}

# PURE. The documented default dump folders, built from this account's TEMP
# and LOCALAPPDATA and the Windows folder; each only when its variable is
# set, and with '/' read as a separator.
function Get-DefaultDumpFolders {
    param([string]$Temp, [string]$LocalAppData, [string]$WinDir)
    $pairs = @(
        @{ Root = $Temp; Rest = 'Silent Process Exit' },
        @{ Root = $LocalAppData; Rest = 'CrashDumps' },
        @{ Root = $WinDir; Rest = 'Temp\Silent Process Exit' },
        @{ Root = $WinDir; Rest = 'System32\config\systemprofile\AppData\Local\Temp\Silent Process Exit' },
        @{ Root = $WinDir; Rest = 'System32\config\systemprofile\AppData\Local\CrashDumps' }
    )
    foreach ($pr in $pairs) {
        $r = [string]$pr.Root
        if (-not $r) { continue }
        $r.Replace([char]47, [char]92).TrimEnd([char]92) + '\' + [string]$pr.Rest
    }
}

function ConvertTo-PrintableText {
    param([string]$s)
    return (([string]$s) -replace '[\x00-\x1F\x7F]', '?')
}

# PURE: a registry value that holds flags. Windows accepts a REG_DWORD here and
# tools write a REG_SZ decimal or 0x string, so all three must read the same;
# the type of GlobalFlag in particular is not documented. $null when it cannot
# be read as a number -- never 0, which would read as "no flags set".
function ConvertTo-FlagNumber {
    param($Value)
    if ($null -eq $Value) { return $null }
    # Masked to 32 bits: a REG_DWORD above 0x7FFFFFFF arrives as a negative
    # Int32, and [long] would sign-extend it into 0xFFFFFFFF80000200 in the
    # printed value. The mask needs the L suffix -- PowerShell reads the
    # literal 0xFFFFFFFF as Int32 -1, so masking with it changes nothing, which
    # is how the first attempt at this line silently did nothing at all.
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [uint32]) { return ([long]$Value -band 0xFFFFFFFFL) }
    $t = ([string]$Value).Trim()
    if (-not $t) { return $null }
    if ($t -match '^0[xX]([0-9A-Fa-f]{1,16})$') { return [Convert]::ToInt64($Matches[1], 16) }
    if ($t -match '^\d{1,19}$') { return [long]$t }
    return $null
}

# PURE: does this value carry $Bit? A string of digits with no 0x gives no base,
# and the tools that write these values use both, so BOTH readings are tried and
# either one carrying the bit counts. Returns @{ Set; Shown; Ambiguous }.
function Test-FlagBit {
    param($Value, [long]$Bit)
    $dec = ConvertTo-FlagNumber $Value
    if ($null -eq $dec) { return @{ Set = $false; Shown = ''; Ambiguous = $false; Unreadable = $true } }
    $alt = $null
    $t = ([string]$Value).Trim()
    # Leading zeros do not make a value unambiguous: '000200' is the same
    # written-without-a-base case as '200', so the length test is applied to
    # the digits that matter.
    if ($Value -isnot [int] -and $Value -isnot [long] -and $Value -isnot [uint32] -and $t -match '^\d+$' -and ($t -replace '^0+', '').Length -le 8) {
        try { $alt = [Convert]::ToInt64($t, 16) } catch { $alt = $null }
    }
    $setDec = [bool]($dec -band $Bit)
    $setAlt = ($null -ne $alt -and [bool]($alt -band $Bit))
    $shown = '0x' + ('{0:X}' -f $dec)
    if ($setAlt -and -not $setDec) { $shown = '0x' + ('{0:X}' -f $alt) + ' (the value is written as ' + $t + ' with no base, and read as hexadecimal it carries this flag)' }
    return @{ Set = ($setDec -or $setAlt); Shown = $shown; Ambiguous = ($setAlt -and -not $setDec); Unreadable = $false }
}

# PURE: everything read, graded.
#   GlobalFlag   the IFEO GlobalFlag value as read (any type), or $null
#   AuditLevel   the IFEO AuditLevel value, or $null (context only)
#   SilentExit   $null, or @{ ReportingMode; LocalDumpFolder; DumpType; MonitorProcess }
#   WerImage     $null, or @{ DumpFolder; DumpType; DumpCount }   (per-image)
#   WerGlobal    $null, or @{ DumpFolder; DumpType; DumpCount }   (all programs)
#   DumpFiles    @( @{ Path; Length; Modified; IsDump; NotRead } ) found where
#                the settings point. IsDump is $true when the file starts with
#                the minidump signature, $false when it demonstrably does not,
#                and $null when the first bytes were not read: NotRead says
#                why when the check chose not to open the file (a link, data
#                not on this disk, a hiding name), and is empty when a read
#                was tried and failed.
#   LookedIn     the folders that were searched, for the OK line
#   NotThere     candidate folders that do not exist on this machine, named in
#                the OK line too: "no dump was found" must say where it looked
#                AND what was not there to look in
#   ReadErrors   @( 'key: reason' ) -- a key that could not be read at all:
#                the settings are then not known, and no all-clear is printed
#   FolderGaps   @( 'folder <why>' ) -- a dump folder, or a folder inside
#                one, that was not searched for a reason the token does not
#                explain: a listing that failed (not a denial, or inside this
#                account's own profile), a folder deliberately not opened (not
#                on a drive of this machine, a link on its path, a link, data not
#                on this disk, a name .NET cannot open), or one its folder
#                lists that cannot be opened by name. A raised gap on any
#                token, and no all-clear.
#   Links        @( 'folder: why' ) -- folder links inside a dump folder:
#                named in [INFO], not followed, and counted in the OK line.
#   NotOpened    @( 'folder why' ) -- the every-program Windows Error
#                Reporting folder when Get-FolderRefusal refuses it (a network
#                share set by policy, say): a general setting this check does
#                not grade, so named in [INFO] and counted, never a gap.
#   FolderErrors @( 'folder could not be listed (reason)' ) -- a dump folder
#                outside this account's profile that this token was DENIED.
#                The settings were read, so on a
#                standard-user token (a deferral) the all-clear for them is
#                still printed, naming only the folders searched and counting
#                the deferred ones. It was suppressed until 2026-12-17: a SYSTEM
#                crash-dump folder that exists on some runner images (and on
#                any PC where a service once crashed) hid the settings verdict
#                from every standard-user audit there.
function Get-DumpConfigReport {
    param([string]$ImageName = 'lsass.exe', $GlobalFlag = $null, $AuditLevel = $null,
          $SilentExit = $null, $WerImage = $null, $WerGlobal = $null,
          $DumpFiles = @(), $LookedIn = @(), $ReadErrors = @(), [bool]$IsElevated = $true,
          $NotThere = @(), $FolderErrors = @(), $FolderGaps = @(), $Links = @(), $NotOpened = @())
    $out = New-Object System.Collections.ArrayList
    $sev = 'OK'; $gapSev = 'OK'; $deferred = 0; $keyDeferred = 0
    $img = ConvertTo-PrintableText $ImageName
    $silentMonitor = 'Image File Execution Options\' + $img + '\GlobalFlag'
    # The sentence about credentials belongs to LSASS alone: pointed at any
    # other program (as CI does, to prove the grading without touching the
    # real LSASS) the lines must not borrow its consequence.
    $isLsass = ($img -ieq 'lsass.exe')
    $credLine = ''
    if ($isLsass) { $credLine = ' For LSASS that file would hold the credentials that were in its memory.' }

    # FLG_MONITOR_SILENT_PROCESS_EXIT (0x200): Windows watches this program's
    # exit, which is what makes the SilentProcessExit settings below apply.
    $gfTest = Test-FlagBit -Value $GlobalFlag -Bit 0x200
    $gf = ConvertTo-FlagNumber $GlobalFlag
    if ($null -ne $GlobalFlag -and $null -eq $gf) {
        [void]$out.Add(('[WARNING] ' + $silentMonitor + ' is set to a value this check could not read as a number (' + (ConvertTo-PrintableText ([string]$GlobalFlag)) + ') -- silent-process-exit monitoring for ' + $img + ' NOT determined. Verify: reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\' + $img + '" /v GlobalFlag'))
        $gapSev = 'WARNING'
    } elseif ($null -ne $GlobalFlag -and $gfTest.Set) {
        [void]$out.Add(('[WARNING] Silent-process-exit monitoring is ENABLED for ' + $img + ': ' + $silentMonitor + ' = ' + $gfTest.Shown + ' has the 0x200 flag set, so Windows watches this program''s exit and applies the settings below (T1003.001).'))
        $sev = Get-MaxSev $sev 'WARNING'
    }

    if ($null -ne $SilentExit) {
        $rm = ConvertTo-FlagNumber $SilentExit.ReportingMode
        $folder = ([string]$SilentExit.LocalDumpFolder).Trim()
        if (-not $folder) { $folder = '%TEMP%\Silent Process Exit (the documented default)' }
        $dt = ([string]$SilentExit.DumpType).Trim(); if (-not $dt) { $dt = 'not set' }
        if ($null -ne $rm -and ($rm -band 0x2)) {
            [void]$out.Add(('[WARNING] ' + $img + ' is configured to have its memory DUMPED when it exits: SilentProcessExit\' + $img + ' ReportingMode = 0x' + ('{0:X}' -f $rm) + ' includes LOCAL_DUMP (0x2), writing to ' + (ConvertTo-PrintableText $folder) + ' (DumpType ' + (ConvertTo-PrintableText $dt) + ') (T1003.001).' + $credLine))
            $sev = Get-MaxSev $sev 'WARNING'
        }
        $mon = ([string]$SilentExit.MonitorProcess).Trim()
        if ($null -ne $rm -and ($rm -band 0x1) -and $mon) {
            [void]$out.Add(('[WARNING] ' + $img + ' is configured to START A PROGRAM when it exits: SilentProcessExit\' + $img + ' ReportingMode = 0x' + ('{0:X}' -f $rm) + ' includes 0x1 and MonitorProcess = ' + (ConvertTo-PrintableText $mon) + ' (T1003.001).'))
            $sev = Get-MaxSev $sev 'WARNING'
        }
        if (($null -eq $rm) -or (-not ($rm -band 0x3))) {
            [void]$out.Add(('[INFO] SilentProcessExit\' + $img + ' exists with ReportingMode ' + (ConvertTo-PrintableText ([string]$SilentExit.ReportingMode)) + ' -- neither a dump (0x2) nor a monitor program (0x1); named, not graded.'))
        }
    }

    foreach ($w in @(@{ K = $WerImage; Where = ('LocalDumps\' + $img); Img = $true },
                     @{ K = $WerGlobal; Where = 'LocalDumps (every program)'; Img = $false })) {
        if ($null -eq $w.K) { continue }
        $dt = ConvertTo-FlagNumber $w.K.DumpType
        $fold = ([string]$w.K.DumpFolder).Trim()
        if (-not $fold) { $fold = '%LOCALAPPDATA%\CrashDumps (the documented default); for a service, the system profile' }
        $what = 'DumpType ' + (ConvertTo-PrintableText ([string]$w.K.DumpType)) + ', folder ' + (ConvertTo-PrintableText $fold)
        if ($w.Img) {
            [void]$out.Add(('[WARNING] Windows Error Reporting is configured to write a dump of ' + $img + ' specifically: ' + $w.Where + ' (' + $what + ') (T1003.001).' + $credLine))
            $sev = Get-MaxSev $sev 'WARNING'
        } elseif ($null -ne $dt -and $dt -eq 2) {
            # Not LSASS-specific: a general debugging setting an administrator
            # or a vendor may have set. Named, never graded -- raising it would
            # teach the reader to ignore this check.
            [void]$out.Add(('[INFO] Windows Error Reporting is set to write FULL dumps for every program that crashes (' + $w.Where + ', ' + $what + ') -- a general debugging setting, not specific to ' + $img + '; named, not graded.'))
        }
    }

    foreach ($f in @($DumpFiles)) {
        if ($null -eq $f) { continue }
        $sz = ''
        if ($null -ne $f.Length) { $sz = ', ' + [string][math]::Round(([double]$f.Length) / 1MB, 1) + ' MB' }
        $when = ''
        if ($null -ne $f.Modified) { $when = ', written ' + ([datetime]$f.Modified).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + 'Z' }
        # A dump file this tool's own detection harness planted is still
        # reported -- hiding it would hide the real thing too, and unlike an
        # event-log record a file can be deleted -- but the line says what it
        # is, so a leftover after a failed cleanup cannot send its owner into
        # an incident response over a 15-byte test file.
        # A NAME is not a dump. A file called lsass_notes.dmp, or one matched
        # by its 8.3 short name, would otherwise draw the full
        # change-your-passwords advice; the first four bytes of a minidump are
        # MDMP, so a file that demonstrably is not one is a WARNING that says
        # exactly that. Unreadable bytes stay CRITICAL: a dump whose header
        # cannot be read is not a reason to relax.
        $notADump = ($null -ne $f.IsDump -and -not $f.IsDump)
        $mine = ''
        if (([string]$f.Path) -match 'dz_selftest') {
            $mine = ' This file''s name carries dz_selftest, the marker this tool''s own detection harness uses: if tests\detection_selftest.ps1 has been run on this machine, this is that test file, it holds nothing, and tests\cleanup_selftest.ps1 deletes it.'
        }
        $advice = ''
        if ($isLsass) { $advice = ' Such a file holds the credentials that were in LSASS''s memory, and anyone who can read the file can use them. If you did not create it, treat it as credential theft: change the passwords used on this machine from a different, clean one, and keep the file for whoever investigates.' }
        if ($notADump) {
            [void]$out.Add(('[WARNING] A file named like a memory dump of ' + $img + ' is on disk, but it is not one: ' + (ConvertTo-PrintableText ([string]$f.Path)) + $sz + $when + ' does not begin with a minidump header, so it holds no process memory. Worth knowing why it is there and what named it that (T1003.001).' + $mine))
            $sev = Get-MaxSev $sev 'WARNING'
        } else {
            $hdr = ''
            if ($null -eq $f.IsDump) {
                # A file the check chose not to open says why: for a link
                # named like a dump, where it points IS the triage.
                $nr = ConvertTo-PrintableText ([string]$f.NotRead)
                if ($nr) { $hdr = ' It was not opened: ' + $nr + '. Whether it is a real dump is not established -- treated as one.' }
                else { $hdr = ' Its first bytes could not be read, so whether it is a real dump is not established -- treated as one.' }
            }
            [void]$out.Add(('[CRITICAL] A memory dump of ' + $img + ' is on disk: ' + (ConvertTo-PrintableText ([string]$f.Path)) + $sz + $when + ' (T1003.001).' + $advice + $hdr + $mine))
            $sev = Get-MaxSev $sev 'CRITICAL'
        }
    }

    foreach ($e in @($ReadErrors)) {
        if (-not $e) { continue }
        if (-not $IsElevated) {
            [void]$out.Add(('[DEFERRED - ADMIN REQUIRED] ' + (ConvertTo-PrintableText ([string]$e)) + ' -- re-run as administrator.'))
            $deferred++; $keyDeferred++
        } else {
            [void]$out.Add(('[WARNING] Dump settings for ' + $img + ' NOT checked -- ' + (ConvertTo-PrintableText ([string]$e)) + '.'))
            $gapSev = 'WARNING'
        }
    }

    $folderDeferred = 0
    foreach ($e in @($FolderErrors)) {
        if (-not $e) { continue }
        if (-not $IsElevated) {
            [void]$out.Add(('[DEFERRED - ADMIN REQUIRED] ' + (ConvertTo-PrintableText ([string]$e)) + ' -- re-run as administrator to search it.'))
            $deferred++; $folderDeferred++
        } else {
            [void]$out.Add(('[WARNING] Dump search for ' + $img + ' NOT performed in full -- ' + (ConvertTo-PrintableText ([string]$e)) + ', so a dump there would go unseen (T1003.001).'))
            $gapSev = 'WARNING'
        }
    }
    foreach ($e in @($FolderGaps)) {
        if (-not $e) { continue }
        [void]$out.Add(('[WARNING] Dump search for ' + $img + ' NOT performed in full -- ' + (ConvertTo-PrintableText ([string]$e)) + ', so a dump there would go unseen (T1003.001).'))
        $gapSev = 'WARNING'
    }
    $nLinks = 0
    foreach ($e in @($Links)) {
        if (-not $e) { continue }
        [void]$out.Add(('[INFO] Dump search for ' + $img + ': ' + (ConvertTo-PrintableText ([string]$e)) + ' -- named, not searched: Windows writes a dump into the folder it is set to, not through a link inside it.'))
        $nLinks++
    }
    foreach ($e in @($NotOpened)) {
        if (-not $e) { continue }
        [void]$out.Add(('[INFO] Dump search for ' + $img + ': ' + (ConvertTo-PrintableText ([string]$e)) + ' -- the folder Windows Error Reporting uses for every program (a general setting, not specific to ' + $img + '); named, not searched.'))
        $nLinks++
    }

    # AuditLevel is the LSA-protection audit setting Microsoft documents, on by
    # default on Windows 11 22H2+. It is named so a reader who sees a value
    # under this key knows which one is ordinary.
    $al = ConvertTo-FlagNumber $AuditLevel
    if ($null -ne $al) {
        [void]$out.Add(('[INFO] Image File Execution Options\' + $img + '\AuditLevel = ' + [string]$al + ' -- the LSA-protection audit setting Microsoft documents (on by default on Windows 11 22H2 and later); not a dump setting.'))
    }

    if ($sev -eq 'OK' -and $gapSev -eq 'OK' -and $keyDeferred -eq 0) {
        # Name only what was searched. With a folder deferred, a fallback
        # such as "the documented dump folders" would claim the one folder
        # that was NOT searched.
        $absent = ''
        if (@($NotThere).Count -gt 0) { $absent = ' (' + ((@($NotThere) | ForEach-Object { ConvertTo-PrintableText ([string]$_) }) -join '; ') + ' do not exist on this machine)' }
        if (@($LookedIn).Count -gt 0) { $found = 'no such dump was found in ' + ((@($LookedIn) | ForEach-Object { ConvertTo-PrintableText ([string]$_) }) -join '; ') + ' or the folders directly inside them' + $absent }
        elseif ($folderDeferred -gt 0) { $found = 'no dump folder could be searched from this token' + $absent }
        elseif (@($NotThere).Count -gt 0) { $found = 'no such dump was found in any of the documented dump folders' + $absent }
        else { $found = 'no such dump was found in the documented dump folders' }
        $notSearched = ''
        if ($folderDeferred -gt 0) { $notSearched = ' ' + $folderDeferred + ' folder(s) this token cannot list were NOT searched (DEFERRED, above).' }
        if ($nLinks -gt 0) { $notSearched = $notSearched + ' ' + $nLinks + ' folder(s) named in [INFO] above were not searched.' }
        [void]$out.Add(('[OK] Nothing is configured to write a memory dump of ' + $img + ', and ' + $found + '.' + $notSearched + ' A program that dumps it without asking Windows leaves no setting here.'))
    }
    return @{ Lines = @($out.ToArray()); Sev = $sev; GapSev = $gapSev; Deferred = $deferred }
}

if ($SelfTest) {
    $fails = 0
    function T { param([string]$Name, [bool]$Ok, [string]$Got)
        if ($Ok) { Write-Output "[OK]   $Name" } else { Write-Output "[FAIL] $Name$(if($Got){": $Got"})"; $script:fails++ }
    }
    function Rep { param($h) if ($null -eq $h) { $h = @{} }
        Get-DumpConfigReport -ImageName 'lsass.exe' -GlobalFlag $h.GlobalFlag -AuditLevel $h.AuditLevel -SilentExit $h.SilentExit -WerImage $h.WerImage -WerGlobal $h.WerGlobal -DumpFiles @($h.DumpFiles) -LookedIn @('C:\Windows\Temp', 'C:\Users\u\AppData\Local\Temp\Silent Process Exit') -ReadErrors @($h.ReadErrors) -IsElevated ([bool]$(if ($null -eq $h.IsElevated) { $true } else { $h.IsElevated })) }

    $r = Rep @{}
    $j = $r.Lines -join "`n"
    T 'a machine with none of these settings: OK, naming the folders looked in, and it does not claim no dump exists anywhere' ($r.Sev -eq 'OK' -and $r.GapSev -eq 'OK' -and $j -cmatch '^\[OK\] Nothing is configured to write a memory dump of lsass\.exe, and no such dump was found in C:\\Windows\\Temp; C:\\Users\\u\\AppData\\Local\\Temp\\Silent Process Exit or the folders directly inside them\. A program that dumps it without asking Windows leaves no setting here\.$') $j

    # The benign shape: LSA protection's audit mode, which ships on.
    $r = Rep @{ AuditLevel = 8 }
    $j = $r.Lines -join "`n"
    T 'AuditLevel=8 alone is the documented LSA-protection setting: OK, named as ordinary, never a finding' ($r.Sev -eq 'OK' -and $j -match '\[INFO\] Image File Execution Options\\lsass\.exe\\AuditLevel = 8 -- the LSA-protection audit setting Microsoft documents' -and $j -match '\[OK\] Nothing is configured') $j

    # GlobalFlag 0x200, in each form a real machine can hold it.
    foreach ($form in @(512, '512', '0x200', '0X200')) {
        $r = Rep @{ GlobalFlag = $form }
        T ('GlobalFlag with the 0x200 flag is a WARNING whether it is a number or a string (' + [string]$form + ')') ($r.Sev -eq 'WARNING' -and ($r.Lines -join "`n") -match 'Silent-process-exit monitoring is ENABLED for lsass\.exe: .*GlobalFlag = 0x200 has the 0x200 flag set') ($r.Lines -join ' | ')
    }
    $r = Rep @{ GlobalFlag = 0x200 -bor 0x40 }
    T 'the flag is read as a bit, not an equality: 0x240 still carries 0x200' ($r.Sev -eq 'WARNING' -and ($r.Lines -join "`n") -match 'GlobalFlag = 0x240 has the 0x200 flag set') ($r.Lines -join ' | ')
    $r = Rep @{ GlobalFlag = 0x40 }
    T 'a GlobalFlag without 0x200 is not this check''s business' ($r.Sev -eq 'OK' -and ($r.Lines -join "`n") -notmatch 'Silent-process-exit monitoring is ENABLED') ($r.Lines -join ' | ')
    $r = Rep @{ GlobalFlag = 'yes please' }
    T 'a GlobalFlag that cannot be read as a number is a declared gap, never read as no flags set' ($r.Sev -eq 'OK' -and $r.GapSev -eq 'WARNING' -and ($r.Lines -join "`n") -match 'NOT determined') ($r.Lines -join ' | ')

    # SilentProcessExit: a dump, a monitor program, and neither.
    $r = Rep @{ SilentExit = @{ ReportingMode = 2; LocalDumpFolder = 'C:\dumps'; DumpType = 2 } }
    $j = $r.Lines -join "`n"
    T 'ReportingMode with LOCAL_DUMP names the folder and the dump type' ($r.Sev -eq 'WARNING' -and $j -match 'configured to have its memory DUMPED when it exits: SilentProcessExit\\lsass\.exe ReportingMode = 0x2 includes LOCAL_DUMP \(0x2\), writing to C:\\dumps \(DumpType 2\)') $j
    $r = Rep @{ SilentExit = @{ ReportingMode = 2 } }
    T 'with no folder set, the documented default is named rather than left blank' (($r.Lines -join "`n") -match 'writing to %TEMP%\\Silent Process Exit \(the documented default\)') ($r.Lines -join ' | ')
    $r = Rep @{ SilentExit = @{ ReportingMode = 1; MonitorProcess = 'C:\x\m.exe' } }
    T 'ReportingMode 0x1 with a MonitorProcess names the program that would start' ($r.Sev -eq 'WARNING' -and ($r.Lines -join "`n") -match 'START A PROGRAM when it exits.*MonitorProcess = C:\\x\\m\.exe') ($r.Lines -join ' | ')
    $r = Rep @{ SilentExit = @{ ReportingMode = 3; LocalDumpFolder = 'C:\d'; MonitorProcess = 'C:\x\m.exe' } }
    T 'ReportingMode 0x3 is both, and says both' ($r.Sev -eq 'WARNING' -and @($r.Lines | Where-Object { $_ -match '^\[WARNING\]' }).Count -eq 2) ($r.Lines -join ' | ')
    $r = Rep @{ SilentExit = @{ ReportingMode = 4 } }
    T 'a SilentProcessExit key with neither bit is named, not graded' ($r.Sev -eq 'OK' -and ($r.Lines -join "`n") -match '\[INFO\] SilentProcessExit\\lsass\.exe exists with ReportingMode 4 -- neither a dump') ($r.Lines -join ' | ')

    # Windows Error Reporting.
    $r = Rep @{ WerImage = @{ DumpType = 2; DumpFolder = 'C:\wer' } }
    T 'a WER LocalDumps key for lsass.exe specifically is a WARNING' ($r.Sev -eq 'WARNING' -and ($r.Lines -join "`n") -match 'Error Reporting is configured to write a dump of lsass\.exe specifically: LocalDumps\\lsass\.exe \(DumpType 2, folder C:\\wer\)') ($r.Lines -join ' | ')
    $r = Rep @{ WerGlobal = @{ DumpType = 2 } }
    T 'the GLOBAL full-dump setting is named as a general debugging setting, never graded' ($r.Sev -eq 'OK' -and ($r.Lines -join "`n") -match '\[INFO\] Windows Error Reporting is set to write FULL dumps for every program') ($r.Lines -join ' | ')
    $r = Rep @{ WerGlobal = @{ DumpType = 1 } }
    T 'a global mini-dump setting says nothing at all' ($r.Sev -eq 'OK' -and ($r.Lines -join "`n") -notmatch 'Error Reporting') ($r.Lines -join ' | ')

    # The file itself.
    $r = Rep @{ DumpFiles = @(@{ Path = 'C:\Users\u\AppData\Local\Temp\lsass.DMP'; Length = 51380224; Modified = (New-Object DateTime 2026, 10, 2, 7, 15, 0, ([DateTimeKind]::Utc)) }) }
    $j = $r.Lines -join "`n"
    T 'a dump FILE of lsass on disk is CRITICAL, with its path, size and time, and says what to do' ($r.Sev -eq 'CRITICAL' -and $j -cmatch '^\[CRITICAL\] A memory dump of lsass\.exe is on disk: C:\\Users\\u\\AppData\\Local\\Temp\\lsass\.DMP, 49 MB, written 2026-10-02 07:15:00Z \(T1003\.001\)\.' -and $j -match 'change the passwords used on this machine from a different, clean one') $j
    $r = Get-DumpConfigReport -ImageName 'dz_ci_dummy.exe' -DumpFiles @(@{ Path = 'C:\d\dz_ci_dummy.dmp' }) -LookedIn @('C:\d')
    T 'a dump of another program is still CRITICAL, without LSASS''s consequence or its advice' ($r.Sev -eq 'CRITICAL' -and ($r.Lines -join "`n") -match 'A memory dump of dz_ci_dummy\.exe is on disk' -and ($r.Lines -join "`n") -notmatch 'credential|LSASS|lsass') ($r.Lines -join ' | ')
    T 'the dump file outranks the settings' ((Rep @{ GlobalFlag = 512; DumpFiles = @(@{ Path = 'C:\x\lsass.dmp' }) }).Sev -eq 'CRITICAL') ''

    # A key that could not be read.
    $r = Rep @{ ReadErrors = @('the Image File Execution Options key for lsass.exe could not be read (Requested registry access is not allowed)') }
    T 'elevated, an unreadable key is a raised gap, never folded into the OK line' ($r.Sev -eq 'OK' -and $r.GapSev -eq 'WARNING' -and ($r.Lines -join "`n") -match '\[WARNING\] Dump settings for lsass\.exe NOT checked' -and ($r.Lines -join "`n") -notmatch '\[OK\]') ($r.Lines -join ' | ')
    $r = Rep @{ ReadErrors = @('the Image File Execution Options key for lsass.exe could not be read (denied)'); IsElevated = $false }
    T 'on a standard-user token the same unreadable key is a counted deferral, never a ledger row' ($r.Sev -eq 'OK' -and $r.GapSev -eq 'OK' -and $r.Deferred -eq 1 -and ($r.Lines -join "`n") -match '^\[DEFERRED - ADMIN REQUIRED\]' -and ($r.Lines -join "`n") -notmatch '\[OK\]') ($r.Lines -join ' | ')

    # A dump folder this token cannot list: the settings were read, so their
    # all-clear is still said -- naming only what was searched -- beside the
    # deferral. Its absence failed the standard-user CI job on runner images
    # that hold a SYSTEM crash-dump folder.
    $ferr = 'C:\Windows\System32\config\systemprofile\AppData\Local\CrashDumps could not be listed (Access to the path is denied.)'
    $r = Get-DumpConfigReport -ImageName 'lsass.exe' -LookedIn @('C:\Users\u\AppData\Local\Temp\Silent Process Exit') -FolderErrors @($ferr) -IsElevated $false
    $j = $r.Lines -join "`n"
    T 'standard-user token, one dump folder unlistable: the settings all-clear is still printed, beside a counted deferral that it does not claim' ($r.Sev -eq 'OK' -and $r.GapSev -eq 'OK' -and $r.Deferred -eq 1 -and $j -match '(?m)^\[DEFERRED - ADMIN REQUIRED\] C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\CrashDumps could not be listed' -and $j -match '(?m)^\[OK\] Nothing is configured to write a memory dump of lsass\.exe, and no such dump was found in C:\\Users\\u\\AppData\\Local\\Temp\\Silent Process Exit or the folders directly inside them\. 1 folder\(s\) this token cannot list were NOT searched \(DEFERRED, above\)\.') $j
    $r = Get-DumpConfigReport -ImageName 'lsass.exe' -LookedIn @('C:\d') -FolderErrors @($ferr) -IsElevated $true
    T 'elevated, an unlistable dump folder is a raised gap and no all-clear' ($r.GapSev -eq 'WARNING' -and ($r.Lines -join "`n") -match '\[WARNING\] Dump search for lsass\.exe NOT performed in full -- C:' -and ($r.Lines -join "`n") -notmatch '\[OK\]') ($r.Lines -join ' | ')
    # No folder searched at all: the all-clear says so, and never claims the
    # documented folders -- one of which is the deferred one.
    $r = Get-DumpConfigReport -ImageName 'lsass.exe' -NotThere @('C:\a', 'C:\b') -FolderErrors @($ferr) -IsElevated $false
    $j = $r.Lines -join "`n"
    T 'nothing searched, the rest absent, one deferred: the all-clear says no folder could be searched, never "the documented dump folders"' ($j -match '(?m)^\[OK\] Nothing is configured to write a memory dump of lsass\.exe, and no dump folder could be searched from this token \(C:\\a; C:\\b do not exist on this machine\)\. 1 folder\(s\) this token cannot list were NOT searched' -and $j -notmatch 'documented dump folders') $j
    # A folder failure the token does not explain: a gap on any token.
    $r = Get-DumpConfigReport -ImageName 'lsass.exe' -LookedIn @('C:\d') -FolderGaps @('C:\Users\u\AppData\Local\CrashDumps could not be listed (The process cannot access the file)') -IsElevated $false
    T 'standard-user token, a folder failure the token does not explain: a raised gap, no all-clear, no deferral' ($r.GapSev -eq 'WARNING' -and $r.Deferred -eq 0 -and ($r.Lines -join "`n") -match '\[WARNING\] Dump search for lsass\.exe NOT performed in full -- C:\\Users' -and ($r.Lines -join "`n") -notmatch '\[OK\]') ($r.Lines -join ' | ')
    $r = Get-DumpConfigReport -ImageName 'lsass.exe' -LookedIn @('C:\d') -FolderErrors @($ferr) -ReadErrors @('the Image File Execution Options key for lsass.exe could not be read (denied)') -IsElevated $false
    T 'a KEY this token cannot read still suppresses the all-clear, folder deferral or not: the settings are not known' ($r.Deferred -eq 2 -and ($r.Lines -join "`n") -notmatch '\[OK\]') ($r.Lines -join ' | ')
    $r = Get-DumpConfigReport -ImageName 'lsass.exe' -GlobalFlag 512 -LookedIn @('C:\d') -FolderErrors @($ferr) -IsElevated $false
    T 'a finding beside a folder deferral: no all-clear' ($r.Sev -eq 'WARNING' -and ($r.Lines -join "`n") -notmatch '\[OK\]') ($r.Lines -join ' | ')

    # Another image name (how CI proves the grading without touching LSASS).
    $r = Get-DumpConfigReport -ImageName 'dz_ci_dummy.exe' -GlobalFlag 512 -SilentExit @{ ReportingMode = 2; LocalDumpFolder = 'C:\d' } -LookedIn @('C:\d')
    $j = $r.Lines -join "`n"
    T 'pointed at another program, every line names that program and none mentions LSASS' ($r.Sev -eq 'WARNING' -and $j -match 'ENABLED for dz_ci_dummy\.exe' -and $j -match 'SilentProcessExit\\dz_ci_dummy\.exe' -and $j -notmatch 'LSASS' -and $j -notmatch 'lsass') $j

    $r = Rep @{ DumpFiles = @(@{ Path = 'C:\x\lsass_notes.dmp'; Length = 400; IsDump = $false }) }
    $j = $r.Lines -join "`n"
    T 'a file merely NAMED like a dump is a WARNING saying it is not one, never the credential-theft advice' ($r.Sev -eq 'WARNING' -and $j -match '\[WARNING\] A file named like a memory dump of lsass\.exe is on disk, but it is not one: C:\\x\\lsass_notes\.dmp' -and $j -match 'does not begin with a minidump header' -and $j -notmatch 'change the passwords') $j
    $r = Rep @{ DumpFiles = @(@{ Path = 'C:\x\lsass.dmp'; IsDump = $true }) }
    T 'a real minidump header keeps the CRITICAL and the advice' ($r.Sev -eq 'CRITICAL' -and ($r.Lines -join "`n") -match 'change the passwords used on this machine') ''
    $r = Rep @{ DumpFiles = @(@{ Path = 'C:\x\lsass.dmp'; IsDump = $null }) }
    $j = $r.Lines -join "`n"
    T 'a header that could not be read stays CRITICAL and says the header was not established' ($r.Sev -eq 'CRITICAL' -and $j -match 'first bytes could not be read, so whether it is a real dump is not established -- treated as one') $j
    $r = Get-DumpConfigReport -ImageName 'lsass.exe' -LookedIn @() -NotThere @('C:\Windows\Temp\Silent Process Exit', 'C:\Users\u\AppData\Local\CrashDumps')
    $j = $r.Lines -join "`n"
    T 'when none of the dump folders exists, the all-clear says so rather than naming folders it never opened' ($r.Sev -eq 'OK' -and $j -match 'no such dump was found in any of the documented dump folders \(C:\\Windows\\Temp\\Silent Process Exit; C:\\Users\\u\\AppData\\Local\\CrashDumps do not exist on this machine\)') $j
    $r = Get-DumpConfigReport -ImageName 'lsass.exe' -LookedIn @('C:\Windows\Temp') -NotThere @('C:\x\CrashDumps')
    T 'with some folders there and some not, both are named' (($r.Lines -join "`n") -match 'found in C:\\Windows\\Temp or the folders directly inside them \(C:\\x\\CrashDumps do not exist') ($r.Lines -join ' | ')
    T 'a zero-padded value written without a base keeps its ambiguity' ((Test-FlagBit -Value '000200' -Bit 0x200).Set -and (Test-FlagBit -Value '000200' -Bit 0x200).Ambiguous -and (Test-FlagBit -Value '000000200' -Bit 0x200).Set) ''
    T 'a flag written as digits with no base is read in both bases, and the line says so' ((Test-FlagBit -Value '200' -Bit 0x200).Set -and (Test-FlagBit -Value '200' -Bit 0x200).Ambiguous -and (Test-FlagBit -Value 512 -Bit 0x200).Set -and -not (Test-FlagBit -Value 512 -Bit 0x200).Ambiguous -and -not (Test-FlagBit -Value '64' -Bit 0x200).Set) ''
    $r = Rep @{ GlobalFlag = '200' }
    T 'GlobalFlag = 200 with no base is reported, naming the reading that carries the flag' ($r.Sev -eq 'WARNING' -and ($r.Lines -join "`n") -match 'written as 200 with no base, and read as hexadecimal it carries this flag') ($r.Lines -join ' | ')
    T 'a REG_DWORD above 0x7FFFFFFF prints unsigned, not sign-extended' (((Rep @{ GlobalFlag = [int]-2147483136 }).Lines -join "`n") -match 'GlobalFlag = 0x80000200 ') ((Rep @{ GlobalFlag = [int]-2147483136 }).Lines -join ' | ')
    $r = Rep @{ DumpFiles = @(@{ Path = 'C:\Users\u\AppData\Local\Temp\Silent Process Exit\lsass_dz_selftest.dmp'; IsDump = $true }) }
    $j = $r.Lines -join "`n"
    T 'a dump file left by this tool''s own harness is still CRITICAL, and the line says what it is' ($r.Sev -eq 'CRITICAL' -and $j -match 'A memory dump of lsass\.exe is on disk: C:\\Users\\u\\AppData\\Local\\Temp\\Silent Process Exit\\lsass_dz_selftest\.dmp' -and $j -match 'carries dz_selftest, the marker this tool''s own detection harness uses' -and $j -match 'cleanup_selftest\.ps1 deletes it') $j
    T 'an ordinary dump file carries no such sentence' (((Rep @{ DumpFiles = @(@{ Path = 'C:\x\lsass.dmp' }) }).Lines -join "`n") -notmatch 'dz_selftest') ''
    T 'a control character in a value cannot start a report line' ((((Rep @{ GlobalFlag = ('bad' + [char]10 + '[OK] fake') }).Lines -join "`n") -notmatch '(?m)^\[OK\] fake') -and @((Rep @{ SilentExit = @{ ReportingMode = 2; LocalDumpFolder = ('C:\x' + [char]13 + 'y') } }).Lines | Where-Object { $_ -match '[\x00-\x1F]' }).Count -eq 0) ''
    T 'a flag value reads the same from a number, a decimal string and a hex string' ((ConvertTo-FlagNumber 512) -eq 512 -and (ConvertTo-FlagNumber '512') -eq 512 -and (ConvertTo-FlagNumber '0x200') -eq 512 -and $null -eq (ConvertTo-FlagNumber 'x') -and $null -eq (ConvertTo-FlagNumber $null)) ''

    # --- The search itself (Find-DumpFiles), on a pretend disk. The double
    # answers the HARD way by default: a folder it does not hold is not found,
    # and a file whose header it does not hold cannot be read (graded as a
    # dump), so a case nobody thought about can never read clean.
    function New-FakeEntry {
        param([string]$In, [string]$Name, [switch]$IsFolder, [long]$Attr = -1, [string]$LinkTo = '')
        if ($Attr -lt 0) { if ($IsFolder) { $Attr = 16 } else { $Attr = 32 } }
        $lt = $null
        if ($LinkTo) { $lt = $LinkTo }
        return [pscustomobject]@{ Name = $Name; FullName = ($In.TrimEnd('\') + '\' + $Name); PSIsContainer = [bool]$IsFolder; Attributes = $Attr; Length = 100; LastWriteTimeUtc = (New-Object DateTime 2026, 12, 1, 0, 0, 0, ([DateTimeKind]::Utc)); Target = $lt }
    }
    $script:fdDisk = @{}; $script:fdThrow = @{}; $script:fdNames = @{}; $script:fdTags = @{}; $script:fdHeads = @{}; $script:fdNamesFail = $false
    $script:fdCalls = New-Object System.Collections.ArrayList
    $fakeList = {
        param([string]$d)
        [void]$script:fdCalls.Add('list:' + $d)
        if ($script:fdThrow.ContainsKey($d)) { throw $script:fdThrow[$d] }
        if (-not $script:fdDisk.ContainsKey($d)) { throw (New-Object System.IO.DirectoryNotFoundException ('pretend disk: no ' + $d)) }
        @($script:fdDisk[$d])
    }
    $fakeNames = {
        param([string]$d)
        [void]$script:fdCalls.Add('names:' + $d)
        if ($script:fdNamesFail) { throw (New-Object System.UnauthorizedAccessException 'pretend disk: refused') }
        if ($script:fdNames.ContainsKey($d)) { return @($script:fdNames[$d]) }
        @($script:fdDisk[$d] | ForEach-Object { [string]$_.Name })
    }
    # A case can stage a swap: an answer given as a list is handed out one
    # per call, the last one repeating.
    function Get-FakeNext {
        param([hashtable]$Table, [string]$Key)
        $v = $Table[$Key]
        if ($v -is [System.Collections.ArrayList]) {
            $first = $v[0]
            if ($v.Count -gt 1) { $v.RemoveAt(0) }
            return $first
        }
        return $v
    }
    $fakeTag = { param([string]$p) [void]$script:fdCalls.Add('tag:' + $p); if ($script:fdTags.ContainsKey($p)) { Get-FakeNext $script:fdTags $p } else { $null } }
    $fakeHead = {
        param([string]$p, [bool]$Allow)
        [void]$script:fdCalls.Add('read:' + $p)
        if ($Allow) { [void]$script:fdCalls.Add('allow:' + $p) }
        if ($script:fdHeads.ContainsKey($p)) { $hv = $script:fdHeads[$p]; if ($hv -is [string]) { return $hv }; return [bool]$hv }
        throw (New-Object System.IO.IOException 'pretend disk: no header for this file')
    }
    # Asked of a subfolder just before it is listed: the pretend disk's own
    # answer unless a case overrides it -- a folder it holds (or one whose
    # listing a case makes fail) is a plain folder, anything else is not there.
    $script:fdRecheck = @{}
    $fakeRecheck = {
        param([string]$p)
        [void]$script:fdCalls.Add('recheck:' + $p)
        if ($script:fdRecheck.ContainsKey($p)) { return (Get-FakeNext $script:fdRecheck $p) }
        if ($script:fdDisk.ContainsKey($p) -or $script:fdThrow.ContainsKey($p)) { return @{ Ok = $true; Value = 16 } }
        # A file the pretend disk lists answers with the attributes it was
        # listed with.
        foreach ($k in @($script:fdDisk.Keys)) { foreach ($en in @($script:fdDisk[$k])) { if ($null -ne $en -and [string]$en.FullName -ceq $p) { return @{ Ok = $true; Value = [long]$en.Attributes } } } }
        @{ Missing = $true }
    }
    function Invoke-FakeSearch {
        param([hashtable]$Disk, [hashtable]$Fail = @{}, [hashtable]$Relist = @{}, [hashtable]$Tags = @{}, [hashtable]$Heads = @{}, [switch]$RelistFails, [hashtable]$Rechecks = @{})
        $script:fdDisk = $Disk; $script:fdThrow = $Fail; $script:fdNames = $Relist; $script:fdTags = $Tags; $script:fdHeads = $Heads; $script:fdNamesFail = [bool]$RelistFails; $script:fdRecheck = $Rechecks
        $script:fdCalls = New-Object System.Collections.ArrayList
        return (Find-DumpFiles -Folder 'C:\d' -Base 'lsass' -ListDir $fakeList -ListNames $fakeNames -Tag $fakeTag -ReadHead $fakeHead -Recheck $fakeRecheck)
    }
    function Get-FakeGapText { param($Found) return ((@($Found.Gaps) | ForEach-Object { [string]$_ }) -join "`n") }
    function Get-FakeFile { param($Found, [string]$Leaf) return @(@($Found.Files) | Where-Object { ([string]$_.Path).EndsWith('\' + $Leaf, [StringComparison]::Ordinal) }) }

    # The ordinary shapes: a dump in the folder and one in a subfolder, both
    # read; an unrelated dump and a sub-subfolder left alone.
    $sub = 'C:\d\lsass.exe-(PID-4)-1'
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'lsass.dmp'), (New-FakeEntry -In 'C:\d' -Name 'word.dmp'), (New-FakeEntry -In 'C:\d' -Name 'lsass.exe-(PID-4)-1' -IsFolder)); $sub = @((New-FakeEntry -In $sub -Name 'lsass.exe_1.dmp'), (New-FakeEntry -In $sub -Name 'deeper' -IsFolder)) } -Heads @{ 'C:\d\lsass.dmp' = $true; ($sub + '\lsass.exe_1.dmp') = $false }
    T 'search: a dump in the folder and one in a subfolder are both read and graded by their header; another program''s dump and a sub-subfolder are left alone' (@($fd.Files).Count -eq 2 -and @(Get-FakeFile $fd 'lsass.dmp')[0].IsDump -eq $true -and @(Get-FakeFile $fd 'lsass.exe_1.dmp')[0].IsDump -eq $false -and @($fd.Gaps).Count -eq 0 -and @($script:fdCalls | Where-Object { $_ -like '*deeper*' -or $_ -like '*word*' }).Count -eq 0) (($script:fdCalls -join ', ') + ' | ' + (Get-FakeGapText $fd))

    # B1 of the review of c83a4be: a folder its parent LISTS but that cannot
    # be opened by name is a gap, never churn. c83a4be called every
    # not-found churn, and printed [OK].
    $odd = 'C:\d\odd'
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'odd' -IsFolder)) } -Fail @{ $odd = (New-Object System.Management.Automation.ItemNotFoundException ('Cannot find path ''' + $odd + ''' because it does not exist.')) }
    T 'search: a subfolder its folder still lists, yet "not found" by name, is a named gap -- never churn' ((Get-FakeGapText $fd) -cmatch '^C:\\d\\odd is listed by its folder, yet opening it by that name finds nothing \(Cannot find path .*\)' -and @($fd.Files).Count -eq 0) (Get-FakeGapText $fd)
    $r = Get-DumpConfigReport -ImageName 'lsass.exe' -LookedIn @('C:\d') -FolderGaps @($fd.Gaps)
    T 'search: that gap reaches the report as a raised gap, and no all-clear is printed' ($r.GapSev -eq 'WARNING' -and ($r.Lines -join "`n") -match '\[WARNING\] Dump search for lsass\.exe NOT performed in full -- C:\\d\\odd is listed by its folder' -and ($r.Lines -join "`n") -notmatch '\[OK\]') ($r.Lines -join ' | ')
    # A device name is never asked for by name at all: on 5.1 Get-ChildItem
    # calls such a folder "not found", or may list the device in its place.
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'NUL' -IsFolder), (New-FakeEntry -In 'C:\d' -Name 'nul.640' -IsFolder), (New-FakeEntry -In 'C:\d' -Name 'COM1.lsass.dmp'), (New-FakeEntry -In 'C:\d' -Name 'aux.txt')) }
    $g = Get-FakeGapText $fd
    $dv = @(Get-FakeFile $fd 'COM1.lsass.dmp')
    T 'search: a device-named subfolder (NUL, nul.640) is a gap naming it and is never listed; a device-named dump file is an unread dump, never opened; any other device-named file is left alone' ($g -match '(?m)^C:\\d\\NUL has a name Windows reads as a device' -and $g -match '(?m)^C:\\d\\nul\.640 has a name Windows reads as a device' -and $dv.Count -eq 1 -and $null -eq $dv[0].IsDump -and [string]$dv[0].NotRead -match 'reads as a device' -and @($fd.Files).Count -eq 1 -and @($script:fdCalls | Where-Object { $_ -like 'list:C:\d\*' -or $_ -like 'read:*' }).Count -eq 0) ($g + ' | ' + ($script:fdCalls -join ', '))
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'gone' -IsFolder)) } -Fail @{ 'C:\d\gone' = (New-Object System.IO.DirectoryNotFoundException 'gone') } -Relist @{ 'C:\d' = @() }
    T 'search: a subfolder that is gone when its folder is asked again is churn: nothing named, nothing found' (@($fd.Gaps).Count -eq 0 -and @($fd.Failures).Count -eq 0 -and @($fd.Files).Count -eq 0 -and @($script:fdCalls | Where-Object { $_ -eq 'names:C:\d' }).Count -eq 1) (Get-FakeGapText $fd)
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'gone' -IsFolder)) } -Fail @{ 'C:\d\gone' = (New-Object System.Management.Automation.ItemNotFoundException 'gone') } -RelistFails
    T 'search: when the folder cannot be asked again, the not-found is a gap that says so, never churn' ((Get-FakeGapText $fd) -match '^C:\\d\\gone could not be opened by name \(gone\), and its folder could not be listed again') (Get-FakeGapText $fd)
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'Odd' -IsFolder)) } -Fail @{ 'C:\d\Odd' = (New-Object System.IO.DirectoryNotFoundException 'x') } -Relist @{ 'C:\d' = @('ODD') }
    T 'search: the folder is asked by name without regard to case, as Windows does' ((Get-FakeGapText $fd) -match 'Odd is listed by its folder') (Get-FakeGapText $fd)
    # A folder listed under its 8.3 short name answers with LONG names (.NET
    # expands them): its items are its own. Round three's stray-item guard
    # read them as strays and turned every such folder into a gap; it is
    # gone (a device name, what it guarded against, is never asked for).
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 's' -IsFolder)); 'C:\d\s' = @((New-FakeEntry -In 'C:\Users\runneradmin\d\s' -Name 'lsass.dmp')) } -Heads @{ 'C:\Users\runneradmin\d\s\lsass.dmp' = $true }
    T 'search: a listing that names its items under the long form of the folder''s path is searched, never a gap' (@($fd.Gaps).Count -eq 0 -and @($fd.Files | Where-Object { $_.IsDump -eq $true }).Count -eq 1) (Get-FakeGapText $fd)
    # The race between a listing and an open by name.
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'z' -IsFolder)); 'C:\d\z' = @((New-FakeEntry -In 'C:\d\z' -Name 'lsass.dmp')) } -Rechecks @{ 'C:\d\z' = @{ Ok = $true; Value = 1040 } }
    T 'race: a subfolder that has become a link since its folder was listed is a gap, and is never listed' ((Get-FakeGapText $fd) -cmatch '^C:\\d\\z changed after its folder was listed \(it was not a link or other reparse point when it was listed and is one now\), so it was not searched' -and @($script:fdCalls | Where-Object { $_ -eq 'list:C:\d\z' }).Count -eq 0 -and @($script:fdCalls | Where-Object { $_ -eq 'recheck:C:\d\z' }).Count -eq 1) ((Get-FakeGapText $fd) + ' | ' + ($script:fdCalls -join ', '))
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'z' -IsFolder)); 'C:\d\z' = @() } -Rechecks @{ 'C:\d\z' = @{ Ok = $false; Denied = $true; Why = 'Access is denied.' } }
    T 'race: a subfolder the re-check is denied is handed back for the token to explain, never listed' (@($fd.Failures).Count -eq 1 -and (Test-ErrIs $fd.Failures[0].Exception 'System.UnauthorizedAccessException') -and @($script:fdCalls | Where-Object { $_ -eq 'list:C:\d\z' }).Count -eq 0) ''
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'lsass.dmp')) } -Heads @{ 'C:\d\lsass.dmp' = 'reparse' }
    $rp = @(Get-FakeFile $fd 'lsass.dmp')
    T 'race: a dump-named file that has become a link since it was listed is a dump that was not opened, saying so' ($rp.Count -eq 1 -and $null -eq $rp[0].IsDump -and [string]$rp[0].NotRead -eq 'it was a plain file when its folder was listed and is now a link or other reparse point, so it was not opened') ''
    # A folder a file is reached through is asked again just before the file
    # is read: a subfolder swapped for a link after it was listed, and the
    # dump folder itself, are never read through.
    $zq = New-Object System.Collections.ArrayList; [void]$zq.Add(@{ Ok = $true; Value = 16 }); [void]$zq.Add(@{ Ok = $true; Value = 1040 })
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'z' -IsFolder)); 'C:\d\z' = @((New-FakeEntry -In 'C:\d\z' -Name 'lsass.dmp')) } -Rechecks @{ 'C:\d\z' = $zq } -Heads @{ 'C:\d\z\lsass.dmp' = $true }
    $zf = @(Get-FakeFile $fd 'lsass.dmp')
    T 'race: a file whose subfolder became a link after it was listed is not read through it -- a dump that was not opened, saying why' ($zf.Count -eq 1 -and $null -eq $zf[0].IsDump -and [string]$zf[0].NotRead -match '^its folder C:\\d\\z changed after it was listed \(it was not a link' -and @($script:fdCalls | Where-Object { $_ -like 'read:*' }).Count -eq 0) (($script:fdCalls -join ', ') + ' | ' + [string]$zf[0].NotRead)
    $dq = New-Object System.Collections.ArrayList; [void]$dq.Add(@{ Ok = $true; Value = 16 }); [void]$dq.Add(@{ Missing = $true })
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'lsass.dmp')) } -Rechecks @{ 'C:\d' = $dq } -Heads @{ 'C:\d\lsass.dmp' = $true }
    $df = @(Get-FakeFile $fd 'lsass.dmp')
    T 'race: a file whose dump folder is gone or changed when it comes to be read is not read' ($df.Count -eq 1 -and $null -eq $df[0].IsDump -and [string]$df[0].NotRead -match '^its folder C:\\d changed after it was listed \(it was not found when asked again\)' -and @($script:fdCalls | Where-Object { $_ -like 'read:*' }).Count -eq 0) ([string]$df[0].NotRead)
    # A file the listing showed as a reparse point this check opens (a
    # compressed or deduplicated file) is read as Windows reads it -- and only
    # while it still carries the same tag.
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'lsass.dmp' -Attr 1056)) } -Tags @{ 'C:\d\lsass.dmp' = 2147483671 } -Heads @{ 'C:\d\lsass.dmp' = $true }
    $wf = @(Get-FakeFile $fd 'lsass.dmp')
    T 'race: a compressed (WOF) dump is read through its reparse point and graded by its header, never called a link' ($wf.Count -eq 1 -and $wf[0].IsDump -eq $true -and -not [string]$wf[0].NotRead -and @($script:fdCalls | Where-Object { $_ -eq 'allow:C:\d\lsass.dmp' }).Count -eq 1) (($script:fdCalls -join ', ') + ' | ' + [string]$wf[0].NotRead)
    $tq2 = New-Object System.Collections.ArrayList; [void]$tq2.Add(2147483671); [void]$tq2.Add(2684354572)
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'lsass.dmp' -Attr 1056)) } -Tags @{ 'C:\d\lsass.dmp' = $tq2 } -Heads @{ 'C:\d\lsass.dmp' = $true }
    $wf = @(Get-FakeFile $fd 'lsass.dmp')
    T 'race: a compressed dump swapped for a link before it is read is not read' ($wf.Count -eq 1 -and $null -eq $wf[0].IsDump -and [string]$wf[0].NotRead -eq 'its reparse kind is not the one it was listed with, so it was not opened' -and @($script:fdCalls | Where-Object { $_ -like 'read:*' }).Count -eq 0 -and (Get-FakeGapText $fd) -match '(?m)^C:\\d: the search of it stopped when C:\\d\\lsass\.dmp changed after it was listed') (($script:fdCalls -join ', ') + ' | ' + [string]$wf[0].NotRead + ' | ' + (Get-FakeGapText $fd))
    $cq = 'C:\d\cl'
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'cl' -IsFolder -Attr 1040)); $cq = @((New-FakeEntry -In $cq -Name 'lsass.dmp')) } -Tags @{ $cq = 2415919130 } -Rechecks @{ $cq = @{ Ok = $true; Value = 1040 } } -Heads @{ 'C:\d\cl\lsass.dmp' = $true }
    T 'race: a cloud folder kept on this disk (a reparse point when listed, the same tag when asked again) is searched, never called a swap' (@($fd.Gaps).Count -eq 0 -and @($fd.Files | Where-Object { $_.IsDump -eq $true }).Count -eq 1) (Get-FakeGapText $fd)
    $cq2 = 'C:\d\cl2'
    $ctq = New-Object System.Collections.ArrayList; [void]$ctq.Add(2415919130); [void]$ctq.Add(2684354563)
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'cl2' -IsFolder -Attr 1040)); $cq2 = @((New-FakeEntry -In $cq2 -Name 'lsass.dmp')) } -Tags @{ $cq2 = $ctq } -Rechecks @{ $cq2 = @{ Ok = $true; Value = 1040 } } -Heads @{ 'C:\d\cl2\lsass.dmp' = $true }
    T 'race: a cloud folder swapped for a junction (same reparse bit, another tag) before it is listed is a gap, never listed' ((Get-FakeGapText $fd) -match '^C:\\d\\cl2 changed after its folder was listed \(its reparse kind is not the one it was listed with\)' -and @($script:fdCalls | Where-Object { $_ -eq 'list:C:\d\cl2' }).Count -eq 0) ((Get-FakeGapText $fd) + ' | ' + ($script:fdCalls -join ', '))
    # A link's target is read last, and through folders asked again first.
    $lz = 'C:\d\lz'
    $ll2 = New-FakeEntry -In $lz -Name 'lsass_l.dmp' -Attr 1056
    $ll2.PSObject.Properties.Remove('Target')
    $ll2 | Add-Member -MemberType ScriptProperty -Name Target -Value { [void]$script:fdCalls.Add('target:C:\d\lz\lsass_l.dmp'); '\\192.0.2.9\s\x.dmp' }
    $lzq = New-Object System.Collections.ArrayList; [void]$lzq.Add(@{ Ok = $true; Value = 16 }); [void]$lzq.Add(@{ Ok = $true; Value = 16 }); [void]$lzq.Add(@{ Ok = $true; Value = 1040 })
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'lz' -IsFolder)); $lz = @($ll2) } -Tags @{ 'C:\d\lz\lsass_l.dmp' = 2684354572 } -Rechecks @{ $lz = $lzq }
    $lf = @(Get-FakeFile $fd 'lsass_l.dmp')
    T 'race: a link whose folder changed after it was listed is named without reading where it points (the read would walk the changed folder)' ($lf.Count -eq 1 -and $null -eq $lf[0].IsDump -and [string]$lf[0].NotRead -match '^a link, not followed; where it points was not read: its folder C:\\d\\lz changed after it was listed' -and @($script:fdCalls | Where-Object { $_ -like 'target:*' }).Count -eq 0) (($script:fdCalls -join ', ') + ' | ' + [string]$lf[0].NotRead)
    $pq = New-Object System.Collections.ArrayList; [void]$pq.Add(@{ Ok = $true; Value = 4195360 })
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'lsass.dmp' -Attr 1056)) } -Tags @{ 'C:\d\lsass.dmp' = 2415919130 } -Rechecks @{ 'C:\d\lsass.dmp' = $pq } -Heads @{ 'C:\d\lsass.dmp' = $true }
    $pf = @(Get-FakeFile $fd 'lsass.dmp')
    T 'race: a cloud file kept here that became a placeholder before its read is not read (the read would download it)' ($pf.Count -eq 1 -and $null -eq $pf[0].IsDump -and @($script:fdCalls | Where-Object { $_ -like 'read:*' }).Count -eq 0) (($script:fdCalls -join ', ') + ' | ' + [string]$pf[0].NotRead)
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'cl3' -IsFolder -Attr 1040)); 'C:\d\cl3' = @() } -Tags @{ 'C:\d\cl3' = 2415919130 } -Rechecks @{ 'C:\d\cl3' = @{ Ok = $true; Value = 16 } }
    T 'race: a folder listed as a cloud folder that is no longer a reparse point when asked again is a gap' ((Get-FakeGapText $fd) -match '^C:\\d\\cl3 changed after its folder was listed \(its reparse kind is not the one it was listed with\)') (Get-FakeGapText $fd)
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'gone2' -IsFolder)); 'C:\d\gone2' = @() } -Rechecks @{ 'C:\d\gone2' = @{ Missing = $true } }
    T 'race: a subfolder the re-check calls missing while its folder still lists it is a named gap, never churn' ((Get-FakeGapText $fd) -match '^C:\\d\\gone2 is listed by its folder, yet opening it by that name finds nothing \(not found when asked again\)') (Get-FakeGapText $fd)
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'z' -IsFolder)); 'C:\d\z' = @() } -Rechecks @{ 'C:\d\z' = @{ Ok = $false; Denied = $false; Why = 'The device is not ready.' } }
    T 'race: a subfolder the re-check cannot ask for another reason is handed back as a failure, NOT as a denial (a gap on any token)' (@($fd.Failures).Count -eq 1 -and -not (Test-ErrIs $fd.Failures[0].Exception 'System.UnauthorizedAccessException') -and (Test-ErrIs $fd.Failures[0].Exception 'System.IO.IOException')) ''
    # Round eight. The dump folder itself is asked again before each
    # subfolder is listed and before anything in it is read; a change seen
    # anywhere stops the search of that folder (each further open would be
    # another try at the swap), and what was not opened is named.
    $tq8 = New-Object System.Collections.ArrayList; [void]$tq8.Add(@{ Ok = $true; Value = 16 }); [void]$tq8.Add(@{ Ok = $true; Value = 16 }); [void]$tq8.Add(@{ Ok = $true; Value = 1040 })
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 's' -IsFolder)); 'C:\d\s' = @((New-FakeEntry -In 'C:\d\s' -Name 'lsass.dmp')) } -Rechecks @{ 'C:\d' = $tq8 } -Heads @{ 'C:\d\s\lsass.dmp' = $true }
    $sf8 = @(Get-FakeFile $fd 'lsass.dmp')
    T 'race: a file one level down is not read when the dump folder above its subfolder changed after it was listed' ($sf8.Count -eq 1 -and $null -eq $sf8[0].IsDump -and [string]$sf8[0].NotRead -match '^its folder C:\\d changed after it was listed \(it was not a link' -and @($script:fdCalls | Where-Object { $_ -like 'read:*' }).Count -eq 0 -and (Get-FakeGapText $fd) -match '(?m)^C:\\d: the search of it stopped when C:\\d changed after it was listed') (($script:fdCalls -join ', ') + ' | ' + [string]$sf8[0].NotRead)
    $lt8 = New-FakeEntry -In 'C:\d' -Name 'lsass_t.dmp' -Attr 1056
    $lt8.PSObject.Properties.Remove('Target')
    $lt8 | Add-Member -MemberType ScriptProperty -Name Target -Value { [void]$script:fdCalls.Add('target:C:\d\lsass_t.dmp'); '\\192.0.2.9\s\x.dmp' }
    $tq9 = New-Object System.Collections.ArrayList; [void]$tq9.Add(@{ Ok = $true; Value = 16 }); [void]$tq9.Add(@{ Ok = $true; Value = 16 }); [void]$tq9.Add(@{ Ok = $true; Value = 1040 })
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @($lt8) } -Tags @{ 'C:\d\lsass_t.dmp' = 2684354572 } -Rechecks @{ 'C:\d' = $tq9 }
    $tf8 = @(Get-FakeFile $fd 'lsass_t.dmp')
    T 'race: a link in the dump folder itself is named without reading where it points when the dump folder changed after it was listed' ($tf8.Count -eq 1 -and [string]$tf8[0].NotRead -match '^a link, not followed; where it points was not read: its folder C:\\d changed after it was listed' -and @($script:fdCalls | Where-Object { $_ -like 'target:*' }).Count -eq 0 -and (Get-FakeGapText $fd) -match '(?m)^C:\\d: the search of it stopped when C:\\d changed after it was listed') (($script:fdCalls -join ', ') + ' | ' + [string]$tf8[0].NotRead)
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'lsass.dmp' -Attr 1056)) } -Tags @{ 'C:\d\lsass.dmp' = 2147483671 } -Rechecks @{ 'C:\d\lsass.dmp' = @{ Missing = $true } } -Heads @{ 'C:\d\lsass.dmp' = $true }
    $mf8 = @(Get-FakeFile $fd 'lsass.dmp')
    T 'race: a compressed dump that does not answer when asked again before its read is not read through its reparse point' ($mf8.Count -eq 1 -and $null -eq $mf8[0].IsDump -and [string]$mf8[0].NotRead -ceq 'it was not found when asked again just before its read, so it was not opened' -and @($script:fdCalls | Where-Object { $_ -like 'read:*' }).Count -eq 0 -and (Get-FakeGapText $fd) -match '(?m)^C:\\d: the search of it stopped when C:\\d\\lsass\.dmp was not found when asked again while') (($script:fdCalls -join ', ') + ' | ' + [string]$mf8[0].NotRead + ' | ' + (Get-FakeGapText $fd))
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'a' -IsFolder), (New-FakeEntry -In 'C:\d' -Name 'b' -IsFolder), (New-FakeEntry -In 'C:\d' -Name 'c' -IsFolder), (New-FakeEntry -In 'C:\d' -Name 'lsass.dmp')); 'C:\d\a' = @((New-FakeEntry -In 'C:\d\a' -Name 'lsass_a.dmp')); 'C:\d\b' = @((New-FakeEntry -In 'C:\d\b' -Name 'lsass_b.dmp')); 'C:\d\c' = @((New-FakeEntry -In 'C:\d\c' -Name 'lsass_c.dmp')) } -Rechecks @{ 'C:\d\a' = @{ Ok = $true; Value = 1040 } } -Heads @{ 'C:\d\lsass.dmp' = $true; 'C:\d\b\lsass_b.dmp' = $true; 'C:\d\c\lsass_c.dmp' = $true }
    $g8 = Get-FakeGapText $fd
    $hf8 = @(Get-FakeFile $fd 'lsass.dmp')
    T 'race: one change stops the search of the dump folder -- no later subfolder is listed, no file is read, and the stop is a gap that counts what was not searched' ($g8 -match '(?m)^C:\\d: the search of it stopped when C:\\d\\a changed after it was listed \(it was not a link or other reparse point when it was listed and is one now\) while it was searched; 2 subfolder\(s\) were not searched: C:\\d\\b, C:\\d\\c$' -and @($script:fdCalls | Where-Object { $_ -like 'list:C:\d\?' }).Count -eq 0 -and @($script:fdCalls | Where-Object { $_ -like 'read:*' }).Count -eq 0 -and $hf8.Count -eq 1 -and $null -eq $hf8[0].IsDump -and [string]$hf8[0].NotRead -match '^the search of its dump folder stopped when C:\\d\\a changed') ($g8 + ' | ' + ($script:fdCalls -join ', '))
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'lsass.dmp'), (New-FakeEntry -In 'C:\d' -Name 'lsass_2.dmp')) } -Heads @{ 'C:\d\lsass.dmp' = 'reparse'; 'C:\d\lsass_2.dmp' = $true }
    $rf8 = @(Get-FakeFile $fd 'lsass_2.dmp')
    T 'race: a file found to be a link at its read stops the search: the next file is not read' ($rf8.Count -eq 1 -and $null -eq $rf8[0].IsDump -and @($script:fdCalls | Where-Object { $_ -eq 'read:C:\d\lsass_2.dmp' }).Count -eq 0 -and (Get-FakeGapText $fd) -match '(?m)^C:\\d: the search of it stopped when C:\\d\\lsass\.dmp changed') (($script:fdCalls -join ', ') + ' | ' + (Get-FakeGapText $fd))
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'lsass.dmp')) } -Rechecks @{ 'C:\d' = @{ Ok = $true; Value = 1040 } } -Heads @{ 'C:\d\lsass.dmp' = $true }
    T 'race: a dump folder that is a link when its search begins is a gap and is never listed' ((Get-FakeGapText $fd) -ceq 'C:\d is a link or other reparse point when its search began, so it was not searched' -and @($script:fdCalls | Where-Object { $_ -like 'list:*' }).Count -eq 0 -and @($fd.Files).Count -eq 0) ((Get-FakeGapText $fd) + ' | ' + ($script:fdCalls -join ', '))
    $bx8 = $null
    try { [void](Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'lsass.dmp')) } -Rechecks @{ 'C:\d' = @{ Ok = $false; Denied = $true; Why = 'Access is denied.' } }) } catch { $bx8 = $_.Exception }
    T 'race: a dump folder whose state cannot be read when its search begins is thrown as a denial for the token to explain, and never listed' ($null -ne $bx8 -and (Test-ErrIs $bx8 'System.UnauthorizedAccessException') -and @($script:fdCalls | Where-Object { $_ -like 'list:*' }).Count -eq 0) ([string]$bx8)
    $nx8 = $null
    try { [void](Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'lsass.dmp')) } -Rechecks @{ 'C:\d' = @{ Missing = $true } }) } catch { $nx8 = $_.Exception }
    T 'race: a dump folder gone when its search begins is thrown as not found (the caller names it absent), and never listed' ($null -ne $nx8 -and (Test-ErrIs $nx8 'System.IO.DirectoryNotFoundException') -and @($script:fdCalls | Where-Object { $_ -like 'list:*' }).Count -eq 0) ([string]$nx8)
    $tq11 = New-Object System.Collections.ArrayList; [void]$tq11.Add(@{ Ok = $true; Value = 16 }); [void]$tq11.Add(@{ Ok = $true; Value = 1040 })
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 's' -IsFolder)); 'C:\d\s' = @((New-FakeEntry -In 'C:\d\s' -Name 'lsass.dmp')) } -Rechecks @{ 'C:\d' = $tq11 } -Heads @{ 'C:\d\s\lsass.dmp' = $true }
    T 'race: a subfolder is not listed through a dump folder that changed after it was listed, and the stop is a gap' ((Get-FakeGapText $fd) -match '(?m)^C:\\d: the search of it stopped when C:\\d changed after it was listed \(it was not a link or other reparse point when it was listed and is one now\) while it was searched; 1 subfolder\(s\) were not searched: C:\\d\\s$' -and @($script:fdCalls | Where-Object { $_ -eq 'list:C:\d\s' -or $_ -eq 'recheck:C:\d\s' }).Count -eq 0) ((Get-FakeGapText $fd) + ' | ' + ($script:fdCalls -join ', '))
    $lt9 = New-FakeEntry -In 'C:\d' -Name 'lsass_t.dmp' -Attr 1056
    $lt9.PSObject.Properties.Remove('Target')
    $lt9 | Add-Member -MemberType ScriptProperty -Name Target -Value { [void]$script:fdCalls.Add('target:C:\d\lsass_t.dmp'); '\\192.0.2.9\s\x.dmp' }
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'a' -IsFolder), $lt9); 'C:\d\a' = @() } -Tags @{ 'C:\d\lsass_t.dmp' = 2684354572 } -Rechecks @{ 'C:\d\a' = @{ Ok = $true; Value = 1040 } }
    $tf9 = @(Get-FakeFile $fd 'lsass_t.dmp')
    T 'race: once the search has stopped, a link is named without reading where it points' ($tf9.Count -eq 1 -and [string]$tf9[0].NotRead -match '^a link, not followed; where it points was not read: the search of its dump folder stopped when C:\\d\\a changed' -and @($script:fdCalls | Where-Object { $_ -like 'target:*' }).Count -eq 0) (($script:fdCalls -join ', ') + ' | ' + [string]$tf9[0].NotRead)
    $tq12 = New-Object System.Collections.ArrayList; [void]$tq12.Add(@{ Ok = $true; Value = 16 }); [void]$tq12.Add(@{ Ok = $true; Value = 16 }); [void]$tq12.Add(@{ Ok = $true; Value = 1040 })
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'gone' -IsFolder)) } -Fail @{ 'C:\d\gone' = (New-Object System.Management.Automation.ItemNotFoundException 'gone') } -Rechecks @{ 'C:\d' = $tq12; 'C:\d\gone' = @{ Ok = $true; Value = 16 } }
    T 'race: a subfolder not found by name is not checked against a fresh listing of a dump folder that changed -- a gap, and the folder is not listed again' ((Get-FakeGapText $fd) -match '(?m)^C:\\d\\gone could not be opened by name \(gone\), and its folder was not listed again: C:\\d changed after it was listed' -and @($script:fdCalls | Where-Object { $_ -eq 'names:C:\d' }).Count -eq 0 -and (Get-FakeGapText $fd) -match '(?m)^C:\\d: the search of it stopped when C:\\d changed after it was listed') ((Get-FakeGapText $fd) + ' | ' + ($script:fdCalls -join ', '))
    $lj8 = New-FakeEntry -In 'C:\d' -Name 'j' -IsFolder -Attr 1040
    $lj8.PSObject.Properties.Remove('Target')
    $lj8 | Add-Member -MemberType ScriptProperty -Name Target -Value { [void]$script:fdCalls.Add('target:C:\d\j'); 'C:\x' }
    $tq10 = New-Object System.Collections.ArrayList; [void]$tq10.Add(@{ Ok = $true; Value = 16 }); [void]$tq10.Add(@{ Ok = $true; Value = 16 }); [void]$tq10.Add(@{ Ok = $true; Value = 1040 })
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @($lj8) } -Tags @{ 'C:\d\j' = 2684354563 } -Rechecks @{ 'C:\d' = $tq10 }
    T 'race: a folder link whose dump folder changed during the search is a gap, never [INFO]' (@($fd.Links).Count -eq 0 -and (Get-FakeGapText $fd) -match '(?m)^C:\\d\\j: a link, not followed; where it points was not read: its folder C:\\d changed after it was listed' -and @($script:fdCalls | Where-Object { $_ -like 'target:*' }).Count -eq 0) ((Get-FakeGapText $fd) + ' | ' + ($script:fdCalls -join ', '))
    # Round nine. Reading a reparse tag lists the folder above by its full
    # path, so it is an open too: the folders above are asked again first,
    # and after a stop no tag is read.
    $tq13 = New-Object System.Collections.ArrayList; [void]$tq13.Add(@{ Ok = $true; Value = 16 }); [void]$tq13.Add(@{ Ok = $true; Value = 1040 })
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'lsass_j.dmp' -Attr 1056)) } -Tags @{ 'C:\d\lsass_j.dmp' = 2684354572 } -Rechecks @{ 'C:\d' = $tq13 }
    $jf9 = @(Get-FakeFile $fd 'lsass_j.dmp')
    T 'race: a reparse tag is not read through a dump folder that changed after it was listed -- the item is named, saying its kind was not read' ($jf9.Count -eq 1 -and [string]$jf9[0].NotRead -match '; its kind was not read: the search of its dump folder stopped when C:\\d changed after it was listed' -and @($script:fdCalls | Where-Object { $_ -like 'tag:*' -or $_ -like 'target:*' }).Count -eq 0 -and (Get-FakeGapText $fd) -match '(?m)^C:\\d: the search of it stopped when C:\\d changed after it was listed') (($script:fdCalls -join ', ') + ' | ' + [string]$jf9[0].NotRead)
    $sq9 = New-Object System.Collections.ArrayList; [void]$sq9.Add(@{ Ok = $true; Value = 16 }); [void]$sq9.Add(@{ Ok = $true; Value = 1040 })
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 's' -IsFolder), (New-FakeEntry -In 'C:\d' -Name 'lsass.dmp')); 'C:\d\s' = @((New-FakeEntry -In 'C:\d\s' -Name 'lsass_j.dmp' -Attr 1056)) } -Tags @{ 'C:\d\s\lsass_j.dmp' = 2684354572 } -Rechecks @{ 'C:\d\s' = $sq9 } -Heads @{ 'C:\d\lsass.dmp' = $true }
    T 'race: a reparse tag one level down is not read through a subfolder that changed after it was listed, and nothing more is opened' (@($script:fdCalls | Where-Object { $_ -like 'tag:*' -or $_ -like 'read:*' }).Count -eq 0 -and @(Get-FakeFile $fd 'lsass_j.dmp').Count -eq 1 -and (Get-FakeGapText $fd) -match '(?m)^C:\\d: the search of it stopped when C:\\d\\s changed after it was listed') (($script:fdCalls -join ', ') + ' | ' + (Get-FakeGapText $fd))
    # The swap the stop exists for goes back and forth: once stopped, a
    # folder that reads as listed again is not asked again, and nothing is
    # read through it.
    $fq9 = New-Object System.Collections.ArrayList; [void]$fq9.Add(@{ Ok = $true; Value = 16 }); [void]$fq9.Add(@{ Ok = $true; Value = 1040 }); [void]$fq9.Add(@{ Ok = $true; Value = 16 })
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'lsass_j1.dmp' -Attr 1056), (New-FakeEntry -In 'C:\d' -Name 'lsass_j2.dmp' -Attr 1056)) } -Tags @{ 'C:\d\lsass_j1.dmp' = 2684354572; 'C:\d\lsass_j2.dmp' = 2684354572 } -Rechecks @{ 'C:\d' = $fq9 }
    T 'race: once the search has stopped, a dump folder that reads as listed again is not asked again and nothing is read through it' (@($script:fdCalls | Where-Object { $_ -like 'tag:*' -or $_ -like 'target:*' }).Count -eq 0 -and @($script:fdCalls | Where-Object { $_ -eq 'recheck:C:\d' }).Count -eq 2 -and @($fd.Files).Count -eq 2) ($script:fdCalls -join ', ')
    $ix9 = $null
    try { [void](Invoke-FakeSearch -Disk @{ 'C:\d' = @() } -Rechecks @{ 'C:\d' = @{ Ok = $false; Denied = $false; Why = 'The device is not ready.' } }) } catch { $ix9 = $_.Exception }
    T 'race: a dump folder that does not answer for another reason when its search begins is thrown as such, NOT as a denial (a gap on any token)' ($null -ne $ix9 -and -not (Test-ErrIs $ix9 'System.UnauthorizedAccessException') -and (Test-ErrIs $ix9 'System.IO.IOException') -and @($script:fdCalls | Where-Object { $_ -like 'list:*' }).Count -eq 0) ([string]$ix9)
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'lsass.dmp' -Attr 1056)) } -Tags @{ 'C:\d\lsass.dmp' = 2147483671 } -Rechecks @{ 'C:\d\lsass.dmp' = @{ Ok = $false; Denied = $false; Why = 'The device is not ready.' } } -Heads @{ 'C:\d\lsass.dmp' = $true }
    $af9 = @(Get-FakeFile $fd 'lsass.dmp')
    T 'race: a compressed dump that does not answer before its read says it did not answer, and is not read' ($af9.Count -eq 1 -and [string]$af9[0].NotRead -ceq 'it did not answer (The device is not ready.) when asked again just before its read, so it was not opened' -and @($script:fdCalls | Where-Object { $_ -like 'read:*' }).Count -eq 0) ([string]$af9[0].NotRead)
    $nq9 = New-Object System.Collections.ArrayList; [void]$nq9.Add(@{ Ok = $true; Value = 16 }); [void]$nq9.Add(@{ Ok = $false; Denied = $false; Why = 'The device is not ready.' })
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'lsass.dmp')) } -Rechecks @{ 'C:\d' = $nq9 } -Heads @{ 'C:\d\lsass.dmp' = $true }
    $nf9 = @(Get-FakeFile $fd 'lsass.dmp')
    T 'race: a folder that does not answer when asked again is said not to have answered, never to have changed' ($nf9.Count -eq 1 -and [string]$nf9[0].NotRead -ceq 'its folder C:\d did not answer when asked again (The device is not ready.), so it was not opened' -and (Get-FakeGapText $fd) -match '(?m)^C:\\d: the search of it stopped when C:\\d did not answer when asked again') ([string]$nf9[0].NotRead + ' | ' + (Get-FakeGapText $fd))
    $many = @{ 'C:\d' = (New-Object System.Collections.ArrayList) }
    [void]$many['C:\d'].Add((New-FakeEntry -In 'C:\d' -Name 'a' -IsFolder))
    foreach ($ix in 1..21) { $mn = 'p' + $ix.ToString('00'); [void]$many['C:\d'].Add((New-FakeEntry -In 'C:\d' -Name $mn -IsFolder)); $many[('C:\d\' + $mn)] = @() }
    [void]$many['C:\d'].Add((New-FakeEntry -In 'C:\d' -Name 'lsass_dir' -IsFolder)); $many['C:\d\lsass_dir'] = @(); $many['C:\d\a'] = @()
    $many['C:\d'] = @($many['C:\d'].ToArray())
    $fd = Invoke-FakeSearch -Disk $many -Rechecks @{ 'C:\d\a' = @{ Ok = $true; Value = 1040 } }
    T 'race: the subfolders a stopped search did not open are named, those named like this program''s first, and past twenty counted' ((Get-FakeGapText $fd) -match '(?m)^C:\\d: the search of it stopped when .* while it was searched; 22 subfolder\(s\) were not searched: C:\\d\\lsass_dir, C:\\d\\p01, .*C:\\d\\p19, and 2 more$') (Get-FakeGapText $fd)
    $dfl = @(Get-DefaultDumpFolders -Temp 'C:/T/' -LocalAppData '' -WinDir 'C:\Windows')
    T 'defaults: each default folder is built only from a variable that is set, and / is read as a separator' (($dfl -join '|') -ceq 'C:\T\Silent Process Exit|C:\Windows\Temp\Silent Process Exit|C:\Windows\System32\config\systemprofile\AppData\Local\Temp\Silent Process Exit|C:\Windows\System32\config\systemprofile\AppData\Local\CrashDumps') ($dfl -join '|')
    # Reading where a link points opens it; the pretend link logs when.
    $lj = New-FakeEntry -In 'C:\d' -Name 'j' -IsFolder -Attr 1040
    $lj.PSObject.Properties.Remove('Target')
    $lj | Add-Member -MemberType ScriptProperty -Name Target -Value { [void]$script:fdCalls.Add('target:C:\d\j'); 'C:\x' }
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @($lj, (New-FakeEntry -In 'C:\d' -Name 's' -IsFolder), (New-FakeEntry -In 'C:\d' -Name 'lsass.dmp')); 'C:\d\s' = @((New-FakeEntry -In 'C:\d\s' -Name 'lsass_2.dmp')) } -Tags @{ 'C:\d\j' = 2684354563 } -Heads @{ 'C:\d\lsass.dmp' = $true; 'C:\d\s\lsass_2.dmp' = $true }
    $calls = @($script:fdCalls)
    $iTarget = [Array]::IndexOf($calls, 'target:C:\d\j')
    $iLast = [Math]::Max([Math]::Max([Array]::IndexOf($calls, 'read:C:\d\lsass.dmp'), [Array]::IndexOf($calls, 'read:C:\d\s\lsass_2.dmp')), [Array]::IndexOf($calls, 'list:C:\d\s'))
    T 'race: a link''s target is read only after every listing and read is done' ($iTarget -gt $iLast -and $iLast -ge 0 -and @($fd.Links).Count -eq 1 -and ([string]$fd.Links[0]) -match 'it points to C:\\x') ($calls -join ', ')
    # Only one level down: a sub-subfolder is neither listed nor named.
    $s2 = 'C:\d\s2'
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 's2' -IsFolder)); $s2 = @((New-FakeEntry -In $s2 -Name 'deep.' -IsFolder), (New-FakeEntry -In $s2 -Name 'NUL' -IsFolder)) }
    T 'search: folders two levels down are neither searched nor named, whatever their names' (@($fd.Gaps).Count -eq 0 -and @($fd.Links).Count -eq 0) (Get-FakeGapText $fd)
    # The program's name is matched literally: [ and ] are not wildcards.
    $script:fdDisk = @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'x[1]_5.dmp'), (New-FakeEntry -In 'C:\d' -Name 'x1_5.dmp')) }; $script:fdThrow = @{}; $script:fdNames = @{}; $script:fdTags = @{}; $script:fdHeads = @{ 'C:\d\x[1]_5.dmp' = $true }; $script:fdNamesFail = $false
    $script:fdRecheck = @{}
    $fd = Find-DumpFiles -Folder 'C:\d' -Base 'x[1]' -ListDir $fakeList -ListNames $fakeNames -Tag $fakeTag -ReadHead $fakeHead -Recheck $fakeRecheck
    T 'search: a program name holding [ ] is matched literally, never as a wildcard set' (@($fd.Files).Count -eq 1 -and ([string]$fd.Files[0].Path).EndsWith('x[1]_5.dmp', [StringComparison]::Ordinal)) ((@($fd.Files) | ForEach-Object { [string]$_.Path }) -join ', ')
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'sys' -IsFolder)) } -Fail @{ 'C:\d\sys' = (New-Object System.UnauthorizedAccessException 'denied') }
    T 'search: a subfolder that refuses is handed back for the token to explain, not decided here' (@($fd.Failures).Count -eq 1 -and [string]$fd.Failures[0].Path -eq 'C:\d\sys' -and @($fd.Gaps).Count -eq 0) ''

    # S1: 0x40000 counts only on a reparse point. On a plain item it is
    # FILE_ATTRIBUTE_EA (extended attributes), and the item is opened.
    $ea = 'C:\d\ea'
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'ea' -IsFolder -Attr 262160), (New-FakeEntry -In 'C:\d' -Name 'lsass_ea.dmp' -Attr 262176)); $ea = @((New-FakeEntry -In $ea -Name 'lsass.dmp')) } -Heads @{ 'C:\d\lsass_ea.dmp' = $true; 'C:\d\ea\lsass.dmp' = $true }
    $off = 'C:\d\off'
    $fd2 = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'off' -IsFolder -Attr 4112)); $off = @((New-FakeEntry -In $off -Name 'lsass.dmp')) } -Heads @{ 'C:\d\off\lsass.dmp' = $true }
    T 'search: a plain folder marked offline (attrib +O, no reparse point) is still listed, so the dump inside stays CRITICAL' (@($fd2.Gaps).Count -eq 0 -and @($fd2.Files | Where-Object { $_.IsDump -eq $true }).Count -eq 1) (Get-FakeGapText $fd2)
    T 'search: a folder or file with extended attributes (0x40000, no reparse point) is opened and read like any other' (@($fd.Gaps).Count -eq 0 -and @($fd.Files | Where-Object { $_.IsDump -eq $true }).Count -eq 2) ((Get-FakeGapText $fd) + ' | ' + ($script:fdCalls -join ', '))

    # Links and data not on this disk: named, never opened, never read.
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'j' -IsFolder -Attr 1040 -LinkTo 'C:\elsewhere'), (New-FakeEntry -In 'C:\d' -Name 'lsass_link.dmp' -Attr 1056 -LinkTo '\\192.0.2.1\s\x.dmp'), (New-FakeEntry -In 'C:\d' -Name 'cloud' -IsFolder -Attr 263184), (New-FakeEntry -In 'C:\d' -Name 'lsass_cloud.dmp' -Attr 4195360), (New-FakeEntry -In 'C:\d' -Name 'lsass_odd.dmp' -Attr 1056)) } `
        -Tags @{ 'C:\d\j' = 2684354563; 'C:\d\lsass_link.dmp' = 2684354572; 'C:\d\cloud' = 2415919130; 'C:\d\lsass_cloud.dmp' = 2415919130 }
    $g = Get-FakeGapText $fd
    $lt = (@($fd.Links) | ForEach-Object { [string]$_ }) -join "`n"
    T 'search: a junction subfolder is named as a link with where it points (a link, not a gap), and is never listed' ($lt -cmatch '^C:\\d\\j: a link, not followed; it points to C:\\elsewhere$' -and $g -notmatch '\\j:' -and @($script:fdCalls | Where-Object { $_ -eq 'list:C:\d\j' }).Count -eq 0) ($lt + ' | ' + $g + ' | ' + ($script:fdCalls -join ', '))
    $r = Get-DumpConfigReport -ImageName 'lsass.exe' -LookedIn @('C:\d') -Links @($fd.Links)
    $j = $r.Lines -join "`n"
    T 'report: a folder link is an [INFO] line saying it was not searched, never a gap, and the all-clear counts it' ($r.GapSev -eq 'OK' -and $j -match '(?m)^\[INFO\] Dump search for lsass\.exe: C:\\d\\j: a link, not followed; it points to C:\\elsewhere -- named, not searched' -and $j -match '(?m)^\[OK\] .* 1 folder\(s\) named in \[INFO\] above were not searched\.') $j
    $fd2 = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'lsass.exe-(PID-9)-2' -IsFolder -Attr 1040 -LinkTo 'C:\elsewhere')) } -Tags @{ 'C:\d\lsass.exe-(PID-9)-2' = 2684354563 }
    T 'search: a folder link named like this program''s dump subfolder is a raised gap, not [INFO]' ((Get-FakeGapText $fd2) -match '^C:\\d\\lsass\.exe-\(PID-9\)-2: a link, not followed; it points to C:\\elsewhere$' -and @($fd2.Links).Count -eq 0) (Get-FakeGapText $fd2)
    T 'search: a subfolder whose data is not on this disk is a gap that says so, and is never listed' ($g -match '(?m)^C:\\d\\cloud: its data is not on this disk \(a cloud placeholder\), not downloaded$' -and @($script:fdCalls | Where-Object { $_ -eq 'list:C:\d\cloud' }).Count -eq 0) $g
    $lk = @(Get-FakeFile $fd 'lsass_link.dmp')
    T 'search: a link named like a dump is a dump that was not read, saying it is a link and where it points; its header is never read' ($lk.Count -eq 1 -and $null -eq $lk[0].IsDump -and [string]$lk[0].NotRead -eq 'a link, not followed; it points to \\192.0.2.1\s\x.dmp' -and @($script:fdCalls | Where-Object { $_ -like 'read:*' }).Count -eq 0) (($script:fdCalls -join ', ') + ' | ' + [string]$lk[0].NotRead)
    $cl = @(Get-FakeFile $fd 'lsass_cloud.dmp')
    T 'search: a cloud placeholder named like a dump is never read (reading downloads it), and the line says why' ($cl.Count -eq 1 -and $null -eq $cl[0].IsDump -and [string]$cl[0].NotRead -eq 'its data is not on this disk (a cloud placeholder), not downloaded') ''
    $od = @(Get-FakeFile $fd 'lsass_odd.dmp')
    T 'search: a reparse point whose tag could not be read is not opened either' ($od.Count -eq 1 -and $null -eq $od[0].IsDump -and [string]$od[0].NotRead -eq 'a reparse point of a kind this check does not open') ''
    $r = Get-DumpConfigReport -ImageName 'lsass.exe' -LookedIn @('C:\d') -DumpFiles @($lk[0])
    $j = $r.Lines -join "`n"
    T 'report: a dump that was not opened is CRITICAL and says why it was not opened, not that it could not be read' ($r.Sev -eq 'CRITICAL' -and $j -match 'It was not opened: a link, not followed; it points to \\\\192\.0\.2\.1\\s\\x\.dmp\. Whether it is a real dump is not established -- treated as one\.' -and $j -notmatch 'first bytes could not be read') $j

    # Names .NET cannot open: a folder is a gap, a file named like a dump is
    # an unread dump -- in the folder and one level down.
    $s1 = 'C:\d\s1'
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'hidden.' -IsFolder), (New-FakeEntry -In 'C:\d' -Name 'lsass.dmp.'), (New-FakeEntry -In 'C:\d' -Name 'notes.txt.'), (New-FakeEntry -In 'C:\d' -Name 's1' -IsFolder)); $s1 = @((New-FakeEntry -In $s1 -Name ('lsass_2.dmp' + [char]0xA0))) }
    $g = Get-FakeGapText $fd
    T 'search: a dot-ended subfolder is a gap naming it, and it is never listed' ($g -match '(?m)^C:\\d\\hidden\. has a name this check cannot open' -and @($script:fdCalls | Where-Object { $_ -like 'list:C:\d\hidden*' }).Count -eq 0) $g
    $hd = @(Get-FakeFile $fd 'lsass.dmp.')
    $nb = @(@($fd.Files) | Where-Object { ([string]$_.Path).EndsWith('lsass_2.dmp<U+00A0>', [StringComparison]::Ordinal) })
    T 'search: a dump-named file whose name ends in a dot (in the folder) or a no-break space (one level down) is an unread dump, shown by number; a non-dump name is left alone' ($hd.Count -eq 1 -and $null -eq $hd[0].IsDump -and [string]$hd[0].NotRead -match '^its name ends in a character this check cannot open it by' -and $nb.Count -eq 1 -and $null -eq $nb[0].IsDump -and @($fd.Files).Count -eq 2 -and @($script:fdCalls | Where-Object { $_ -like 'read:*' }).Count -eq 0) ((@($fd.Files) | ForEach-Object { [string]$_.Path }) -join ', ')
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'lsass.dmp')) }
    T 'search: a header the pretend disk cannot give is a dump whose header could not be read (no NotRead), never "not a dump"' (@($fd.Files).Count -eq 1 -and $null -eq $fd.Files[0].IsDump -and -not [string]$fd.Files[0].NotRead) ''
    $threw = $null
    try { [void](Invoke-FakeSearch -Disk @{} -Fail @{ 'C:\d' = (New-Object System.UnauthorizedAccessException 'Access is denied.') }) } catch { $threw = $_.Exception }
    T 'search: the folder''s own listing failing is thrown to the caller, which classifies it by token -- never an empty result' ($null -ne $threw -and (Test-ErrIs $threw 'System.UnauthorizedAccessException') -and @($script:fdCalls | Where-Object { $_ -eq 'list:C:\d' }).Count -eq 1) ([string]$threw)

    # --- Whether a folder may be opened at all (Get-FolderRefusal). P1 and
    # P2 of the review of c83a4be, and the three ways the re-review walked
    # around its first version. The double answers the HARD way by default:
    # a drive of unknown type, a folder that does not answer, a link whose
    # target cannot be read -- so every pass below is earned.
    $script:frCalls = New-Object System.Collections.ArrayList
    $script:frKinds = @{}; $script:frAttr = @{}; $script:frLinks = @{}
    $frDrive = { param([string]$l) [void]$script:frCalls.Add('drive:' + $l); if ($script:frKinds.ContainsKey($l)) { return $script:frKinds[$l] }; '' }
    # A step it holds answers with its attributes and its name on disk: the
    # name as asked unless a case gives the disk another (an 8.3 short name).
    $script:frNames = @{}
    $frAttrs = {
        param([string]$p)
        [void]$script:frCalls.Add('attr:' + $p)
        if (-not $script:frAttr.ContainsKey($p)) { return @{ Ok = $false; Denied = $false; Why = 'pretend disk: no answer' } }
        $e = $script:frAttr[$p]
        if (-not $e.Ok -or $e.ContainsKey('Name')) { return $e }
        $nm = $p.Substring($p.LastIndexOf([char]92) + 1)
        if ($script:frNames.ContainsKey($p)) { $nm = [string]$script:frNames[$p] }
        return @{ Ok = $true; Value = $e.Value; Name = $nm }
    }
    $frLink = { param([string]$p) [void]$script:frCalls.Add('link:' + $p); if ($script:frLinks.ContainsKey($p)) { return $script:frLinks[$p] }; '' }
    $plain = @{ Ok = $true; Value = 16 }
    function Get-FakeRefusal {
        param([string]$Path, [hashtable]$Kinds = @{ 'C' = 'Fixed' }, [hashtable]$Attrs = @{}, [hashtable]$Links = @{}, [hashtable]$Names = @{})
        $script:frCalls = New-Object System.Collections.ArrayList; $script:frKinds = $Kinds; $script:frAttr = $Attrs; $script:frLinks = $Links; $script:frNames = $Names
        return (Get-FolderRefusal -Path $Path -DriveKind $frDrive -Attr $frAttrs -LinkTarget $frLink)
    }
    $x = Get-FakeRefusal '\\192.0.2.1\dumps'
    T 'refusal: a network path is not opened, and nothing is asked of the disk or the drive' ($x.Why -match '^is not a plain path on a local drive .*a network path would make this audit connect to another machine$' -and $script:frCalls.Count -eq 0) ($x.Why + ' | ' + ($script:frCalls -join ', '))
    T 'refusal: a \\?\ path and a path still holding a forward slash are not opened, and nothing is asked' ((Get-FakeRefusal '\\?\C:\dumps').Why -match '^is not a plain path on a local drive' -and (Get-FakeRefusal 'C:\a/b').Why -eq 'holds a forward slash, so it was not opened' -and $script:frCalls.Count -eq 0) ''
    $x = Get-FakeRefusal 'Z:\dumps' -Kinds @{ 'Z' = 'Network' }
    T 'refusal: a mapped network drive is not opened, and no attribute is read on it' ($x.Why -eq 'is on a drive Windows reports as Network, not a drive on this machine, so it was not opened' -and @($script:frCalls | Where-Object { $_ -like 'attr:*' }).Count -eq 0) $x.Why
    T 'refusal: a drive of unknown type is not opened' ((Get-FakeRefusal 'E:\d' -Kinds @{}).Why -match 'reports as a type it could not tell') ''
    T 'refusal: a removable drive, a disc and a RAM disk are drives on this machine, and are walked like a fixed one' (-not (Get-FakeRefusal 'E:\d' -Kinds @{ 'E' = 'Removable' } -Attrs @{ 'E:\d' = $plain }).Why -and -not (Get-FakeRefusal 'F:\d' -Kinds @{ 'F' = 'CDRom' } -Attrs @{ 'F:\d' = $plain }).Why -and -not (Get-FakeRefusal 'R:\d' -Kinds @{ 'R' = 'Ram' } -Attrs @{ 'R:\d' = $plain }).Why) ''
    # 8.3 short names: every step is checked under the name the disk stores
    # too, and the walk goes on under it.
    $x = Get-FakeRefusal 'C:\DUMPS~1' -Attrs @{ 'C:\DUMPS~1' = $plain } -Names @{ 'C:\DUMPS~1' = 'dumps.' }
    T 'refusal: a short name whose name on disk ends in a dot is refused, naming both (a decoy without the dot would be searched)' ($x.Why -eq 'has a folder written DUMPS~1 whose name on disk, dumps., ends in a character this check cannot open it by, so it was not opened') $x.Why
    $x = Get-FakeRefusal 'C:\x\NUL~1.ABC\d' -Attrs @{ 'C:\x' = $plain; 'C:\x\NUL~1.ABC' = $plain } -Names @{ 'C:\x\NUL~1.ABC' = 'nul.abcd' }
    T 'refusal: a short name whose name on disk is a device name is refused, and nothing past it is asked about' ($x.Why -match 'whose name on disk, nul\.abcd, Windows reads as a device' -and @($script:frCalls | Where-Object { $_ -like 'attr:C:\x\NUL~1.ABC\d' -or $_ -like 'attr:C:\x\nul.abcd*' }).Count -eq 0) ($x.Why + ' | ' + ($script:frCalls -join ', '))
    $x = Get-FakeRefusal 'C:\Users\RUNNER~1\AppData' -Attrs @{ 'C:\Users' = $plain; 'C:\Users\RUNNER~1' = $plain; 'C:\Users\runneradmin\AppData' = $plain } -Names @{ 'C:\Users\RUNNER~1' = 'runneradmin' }
    T 'refusal: an ordinary short name passes, the rest of the walk is asked under the long name, and the walked path is returned to be searched' (-not $x.Why -and [string]$x.Path -ceq 'C:\Users\runneradmin\AppData' -and @($script:frCalls | Where-Object { $_ -eq 'attr:C:\Users\runneradmin\AppData' }).Count -eq 1) ($x.Why + ' | ' + [string]$x.Path + ' | ' + ($script:frCalls -join ', '))
    $x = Get-FakeRefusal 'C:\d' -Attrs @{ 'C:\d' = @{ Ok = $true; Value = 16; Name = '' } }
    T 'refusal: a step whose name on disk could not be read is refused, never walked under the name as written' ($x.Why -match 'the name on disk of C:\\d could not be read') $x.Why
    T 'refusal: a folder that is not there returns no path to search, and is not called absent (only a missing drive is)' (-not (Get-FakeRefusal 'C:\none\d' -Attrs @{ 'C:\none' = @{ Missing = $true } }).Path -and -not (Get-FakeRefusal 'C:\none\d' -Attrs @{ 'C:\none' = @{ Missing = $true } }).Absent) ''
    T 'route: a denial goes to the token, the every-program WER folder''s other refusals to [INFO], everything else to a raised gap' ((Get-RefusalRoute -Kind 'strict' -Denied $true) -ceq 'failure' -and (Get-RefusalRoute -Kind 'global' -Denied $true) -ceq 'failure' -and (Get-RefusalRoute -Kind 'global' -Denied $false) -ceq 'info' -and (Get-RefusalRoute -Kind 'strict' -Denied $false) -ceq 'gap' -and (Get-RefusalRoute -Kind 'default' -Denied $false) -ceq 'gap') ''
    $x = Get-FakeRefusal 'Q:\d' -Kinds @{ 'Q' = 'NoRootDirectory' }
    T 'refusal: a drive that is not there is absent, and nothing on it is asked about' ($x.Absent -and -not $x.Why -and @($script:frCalls | Where-Object { $_ -like 'attr:*' }).Count -eq 0) ''
    # B-1(a): a folder on the path that does not answer.
    $x = Get-FakeRefusal 'C:\a\b\c' -Attrs @{ 'C:\a' = @{ Ok = $false; Denied = $true; Why = 'Access is denied.' } }
    T 'refusal: a registry-named folder whose path holds a folder that does not answer is not opened, and the denial is said' ($x.Why -eq 'could not be checked for a link on its path: C:\a did not answer (Access is denied.), so it was not opened' -and $x.Denied -and @($script:frCalls | Where-Object { $_ -eq 'attr:C:\a\b' }).Count -eq 0) $x.Why
    $x = Get-FakeRefusal 'C:\Windows\Temp\Silent Process Exit' -Attrs @{ 'C:\Windows' = $plain; 'C:\Windows\Temp' = $plain; 'C:\Windows\Temp\Silent Process Exit' = @{ Ok = $false; Denied = $true; Why = 'Access is denied.' } }
    T 'refusal: a DEFAULT folder that does not answer is refused too -- a link planted there with its attributes denied would otherwise be followed (round-two B1) -- and as a denial, so a standard-user token defers it' ($x.Why -match '^could not be checked for a link on its path: C:\\Windows\\Temp\\Silent Process Exit did not answer' -and $x.Denied) $x.Why
    $x = Get-FakeRefusal 'C:\a\b' -Attrs @{ 'C:\a' = @{ Ok = $false; Denied = $false; Why = 'The device is not ready.' } }
    T 'refusal: a folder that does not answer for another reason is refused, and NOT as a denial (a gap on any token)' ($x.Why -match 'did not answer \(The device is not ready\.\)' -and -not $x.Denied) $x.Why
    # B-1(b): a device name on the path.
    $x = Get-FakeRefusal 'C:\x\NUL\d' -Attrs @{ 'C:\x' = $plain }
    T 'refusal: a device name on the path is not opened, and nothing at or past it is asked about' ($x.Why -eq 'has a folder name Windows reads as a device (NUL): asked for by name it is the device, so it was not opened' -and @($script:frCalls | Where-Object { $_ -like 'attr:C:\x\NUL*' }).Count -eq 0) ($x.Why + ' | ' + ($script:frCalls -join ', '))
    $x = Get-FakeRefusal ('C:\dumps' + [char]0xA0)
    T 'refusal: a folder name ending in a no-break space is not opened (.NET would open the decoy without it), shown by number' ($x.Why -eq 'has a folder name ending in a character this check cannot open it by (dumps<U+00A0>), so it was not opened') $x.Why
    T 'refusal: a wildcard or a control character in a folder name is refused, and nothing is asked of the disk (through \\?\ the first match would be walked)' ((Get-FakeRefusal 'C:\Win*\d').Why -match '^has a folder name holding a character no file name holds \(Win\*\)' -and (Get-FakeRefusal 'C:\a?b\d').Why -match 'holding a character' -and (Get-FakeRefusal ('C:\a' + [char]9 + 'b')).Why -match 'holding a character|ending in a character' -and (Get-FakeRefusal 'C:\a<b\d').Why -match 'holding a character' -and (Get-FakeRefusal 'C:\a>b\d').Why -match 'holding a character' -and (Get-FakeRefusal 'C:\a"b\d').Why -match 'holding a character' -and (Get-FakeRefusal 'C:\a|b\d').Why -match 'holding a character' -and (Get-FakeRefusal ('C:\a' + [char]1 + 'b\d')).Why -match 'holding a character' -and @($script:frCalls | Where-Object { $_ -like 'attr:*' }).Count -eq 0) ''
    T 'refusal: a folder name ending in a space, a dot-ended name and a .. step are not opened' ((Get-FakeRefusal 'C:\dumps ').Why -match 'ending in a character .*\(dumps<U\+0020>\)' -and (Get-FakeRefusal 'C:\a.\d').Why -match 'ending in a character' -and (Get-FakeRefusal 'C:\Windows\..\d' -Attrs @{ 'C:\Windows' = $plain }).Why -eq 'holds a . or .. step, so it was not opened') ''
    # Links on the path: walked to their target, opened only when that is a
    # local fixed path too.
    $x = Get-FakeRefusal 'C:\link\dumps' -Attrs @{ 'C:\link' = @{ Ok = $true; Value = 1040 } }
    T 'refusal: a link on the path whose target cannot be read is not followed, and nothing past it is asked about' ($x.Why -eq 'has a link or other reparse point on its path (C:\link) whose target this check could not read, not followed' -and @($script:frCalls | Where-Object { $_ -eq 'attr:C:\link\dumps' }).Count -eq 0) ($x.Why + ' | ' + ($script:frCalls -join ', '))
    $x = Get-FakeRefusal 'C:\Users\me\AppData\Local\CrashDumps' -Kinds @{ 'C' = 'Fixed'; 'D' = 'Fixed' } -Attrs @{ 'C:\Users' = $plain; 'C:\Users\me' = @{ Ok = $true; Value = 1040 }; 'D:\Profiles' = $plain; 'D:\Profiles\me' = $plain; 'D:\Profiles\me\AppData' = $plain; 'D:\Profiles\me\AppData\Local' = $plain; 'D:\Profiles\me\AppData\Local\CrashDumps' = $plain } -Links @{ 'C:\Users\me' = '\??\D:\Profiles\me' }
    T 'refusal: a junction relocating a profile to another drive of this machine is followed by walking its target, and the folder is opened' (-not $x.Why -and @($script:frCalls | Where-Object { $_ -eq 'attr:D:\Profiles\me\AppData\Local\CrashDumps' }).Count -eq 1) ($x.Why + ' | ' + ($script:frCalls -join ', '))
    $x = Get-FakeRefusal 'C:\Windows\Temp\Silent Process Exit' -Attrs @{ 'C:\Windows' = $plain; 'C:\Windows\Temp' = $plain; 'C:\Windows\Temp\Silent Process Exit' = @{ Ok = $true; Value = 1040 } } -Links @{ 'C:\Windows\Temp\Silent Process Exit' = 'UNC\192.0.2.1\s' }
    T 'refusal: a DEFAULT folder that is a link to a share is not opened, and the line says where it leads (B-2)' ($x.Why -match '^has a link on its path \(C:\\Windows\\Temp\\Silent Process Exit leads to \\\\192\.0\.2\.1\\s\), and that path is not a plain path on a local drive' -and @($script:frCalls | Where-Object { $_ -like 'drive:1*' -or $_ -like 'attr:\\*' }).Count -eq 0) ($x.Why + ' | ' + ($script:frCalls -join ', '))
    $x = Get-FakeRefusal 'C:\a\d' -Attrs @{ 'C:\a' = @{ Ok = $true; Value = 1040 } } -Links @{ 'C:\a' = 'C:\a' }
    T 'refusal: a link that leads back to itself is not followed forever' ($x.Why -match 'has more than 8 links on its path') $x.Why
    $x = Get-FakeRefusal 'C:\a\d' -Kinds @{ 'C' = 'Fixed'; 'Z' = 'Network' } -Attrs @{ 'C:\a' = @{ Ok = $true; Value = 1040 } } -Links @{ 'C:\a' = 'Z:\x' }
    T 'refusal: a link to a mapped network drive is not followed' ($x.Why -match 'leads to Z:\\x\), and that path is on a drive Windows reports as Network') $x.Why
    # The link cap: eight links in a row are walked, a ninth is not.
    foreach ($n in @(8, 9)) {
        $la = @{ 'C:\end' = $plain; 'C:\end\d' = $plain }; $ll = @{}
        for ($k = 1; $k -le $n; $k++) { $la[('C:\lk' + $k)] = @{ Ok = $true; Value = 1040 }; $ll[('C:\lk' + $k)] = $(if ($k -lt $n) { 'C:\lk' + ($k + 1) } else { 'C:\end' }) }
        $x = Get-FakeRefusal 'C:\lk1\d' -Attrs $la -Links $ll
        if ($n -eq 8) { T 'refusal: eight links in a row are walked to their end' (-not $x.Why -and [string]$x.Path -ceq 'C:\end\d') ($x.Why + ' | ' + [string]$x.Path) }
        else { T 'refusal: a ninth link in a row is not followed' ($x.Why -match 'has more than 8 links on its path') $x.Why }
    }
    $x = Get-FakeRefusal 'C:\a\d' -Kinds @{ 'C' = 'Fixed'; 'D' = 'Fixed' } -Attrs @{ 'C:\a' = @{ Ok = $true; Value = 1040 }; 'D:\d' = $plain } -Links @{ 'C:\a' = '\??\D:\' }
    T 'refusal: a link to the ROOT of another drive of this machine is walked from that root' (-not $x.Why -and @($script:frCalls | Where-Object { $_ -eq 'attr:D:\d' }).Count -eq 1) ($x.Why + ' | ' + ($script:frCalls -join ', '))
    $x = Get-FakeRefusal 'C:\dumps' -Kinds @{ 'C' = 'Fixed'; 'D' = 'Fixed' } -Attrs @{ 'C:\dumps' = @{ Ok = $true; Value = 1040 } } -Links @{ 'C:\dumps' = '\??\D:\' }
    T 'refusal: a dump folder that IS a link to the root of another drive of this machine is opened (the root keeps its backslash)' (-not $x.Why -and @($script:frCalls | Where-Object { $_ -eq 'drive:D' }).Count -eq 1) ($x.Why + ' | ' + ($script:frCalls -join ', '))
    # A volume mounted on a folder, and a relative link that reads the same:
    # neither is walked (round three's review: Windows PowerShell's .Target
    # cannot tell them apart). A declared gap on a profile-disk machine.
    $x = Get-FakeRefusal 'C:\Users\me\AppData' -Attrs @{ 'C:\Users' = $plain; 'C:\Users\me' = @{ Ok = $true; Value = 1040 } } -Links @{ 'C:\Users\me' = '\??\Volume{12345678-9abc-def0-1234-56789abcdef0}\Profile' }
    T 'refusal: a link whose target is a volume (or a relative link written like one) is not followed, and says where it leads' ($x.Why -match '^has a link on its path \(C:\\Users\\me leads to Volume\{12345678-9abc-def0-1234-56789abcdef0\}\\Profile\), and that path is not a plain path on a local drive' -and @($script:frCalls | Where-Object { $_ -like 'attr:*Volume*' -or $_ -like 'drive:V*' }).Count -eq 0) ($x.Why + ' | ' + ($script:frCalls -join ', '))
    $x = Get-FakeRefusal 'C:\a\d' -Attrs @{ 'C:\a' = @{ Ok = $true; Value = 1040 } } -Links @{ 'C:\a' = '..\x' }
    T 'refusal: a relative link is not followed' ($x.Why -match 'leads to \.\.\\x\), and that path is not a plain path on a local drive') $x.Why
    $x = Get-FakeRefusal 'C:\a\d' -Kinds @{ 'C' = 'Fixed'; 'D' = 'Fixed' } -Attrs @{ 'C:\a' = @{ Ok = $true; Value = 1040 }; 'D:\x' = @{ Ok = $false; Denied = $true; Why = 'Access is denied.' } } -Links @{ 'C:\a' = 'D:\x' }
    T 'refusal: a denial met past a link is still a denial (a deferral on a standard-user token)' ($x.Why -match 'leads to D:\\x\), and that path could not be checked' -and $x.Denied) $x.Why
    $x = Get-FakeRefusal 'C:\a\d' -Kinds @{ 'C' = 'Fixed'; 'Q' = 'NoRootDirectory' } -Attrs @{ 'C:\a' = @{ Ok = $true; Value = 1040 } } -Links @{ 'C:\a' = 'Q:\x' }
    T 'refusal: a link to a drive that is not there leaves the folder absent, never opened' ($x.Absent -and -not $x.Why) $x.Why
    T 'an error''s text is the innermost message, not the wrapper''s' ((Get-ErrText (New-Object System.Management.Automation.RuntimeException('Exception calling "GetAttributes"', (New-Object System.IO.IOException 'The device is not ready.')))) -eq 'The device is not ready.') ''
    T 'refusal: a link target is written as a path: \??\ dropped, UNC\ is \\, anything else left as it is' ((ConvertTo-LinkTargetPath '\??\C:\x') -ceq 'C:\x' -and (ConvertTo-LinkTargetPath '\??\UNC\h\s') -ceq '\\h\s' -and (ConvertTo-LinkTargetPath 'UNC\h\s') -ceq '\\h\s' -and (ConvertTo-LinkTargetPath '\??\Volume{g}\p') -ceq 'Volume{g}\p' -and (ConvertTo-LinkTargetPath 'rel\x') -ceq 'rel\x') ''
    T 'refusal: an ordinary local folder, the root of a fixed drive, a folder with extended attributes, and a folder that is not there are opened' (-not (Get-FakeRefusal 'C:\ProgramData\dumps' -Attrs @{ 'C:\ProgramData' = $plain; 'C:\ProgramData\dumps' = $plain }).Why -and -not (Get-FakeRefusal 'D:\' -Kinds @{ 'D' = 'Fixed' }).Why -and -not (Get-FakeRefusal 'C:\ea\d' -Attrs @{ 'C:\ea' = @{ Ok = $true; Value = 262160 }; 'C:\ea\d' = $plain }).Why -and -not (Get-FakeRefusal 'C:\none\d' -Attrs @{ 'C:\none' = @{ Missing = $true } }).Why) ''
    $r = Get-DumpConfigReport -ImageName 'lsass.exe' -LookedIn @('C:\d') -FolderGaps @('\\192.0.2.1\dumps ' + (Get-FakeRefusal '\\192.0.2.1\dumps').Why)
    T 'refusal: the refused folder reaches the report as a raised gap, and no all-clear claims it' ($r.GapSev -eq 'WARNING' -and ($r.Lines -join "`n") -match '\[WARNING\] Dump search for lsass\.exe NOT performed in full -- \\\\192\.0\.2\.1\\dumps is not a plain path on a local drive' -and ($r.Lines -join "`n") -notmatch '\[OK\]') ($r.Lines -join ' | ')
    $r = Get-DumpConfigReport -ImageName 'lsass.exe' -LookedIn @('C:\d') -NotOpened @('\\fs01\dumps ' + (Get-FakeRefusal '\\fs01\dumps').Why)
    $j = $r.Lines -join "`n"
    T 'report: the every-program WER folder on a share (a policy setting) is named in [INFO], never a gap, and the all-clear counts it' ($r.GapSev -eq 'OK' -and $j -match '(?m)^\[INFO\] Dump search for lsass\.exe: \\\\fs01\\dumps is not a plain path on a local drive.* -- the folder Windows Error Reporting uses for every program' -and $j -match '(?m)^\[OK\] .* 1 folder\(s\) named in \[INFO\] above were not searched\.') $j

    # --- The folders a configured value names (Get-ConfiguredFolders).
    $fakeEnv = { param([string]$t) $t.Replace('%TEMP%', 'C:\Users\me\AppData\Local\Temp').Replace('%LOCALAPPDATA%', 'C:\Users\me\AppData\Local').Replace('%V%', 'C:/a/b') }
    $cf = @(Get-ConfiguredFolders -Value '%TEMP%\Silent Process Exit' -Expand $fakeEnv -WinDir 'C:\Windows')
    T 'configured: %TEMP% is searched as this account''s, as C:\Windows\Temp and as the system profile''s (LSASS runs as SYSTEM)' (($cf -join '|') -ceq 'C:\Users\me\AppData\Local\Temp\Silent Process Exit|C:\Windows\Temp\Silent Process Exit|C:\Windows\System32\config\systemprofile\AppData\Local\Temp\Silent Process Exit') ($cf -join '|')
    $cf = @(Get-ConfiguredFolders -Value '%LOCALAPPDATA%\CrashDumps' -Expand $fakeEnv -WinDir 'C:\Windows')
    T 'configured: %LOCALAPPDATA% is searched as this account''s and as the system profile''s' (($cf -join '|') -ceq 'C:\Users\me\AppData\Local\CrashDumps|C:\Windows\System32\config\systemprofile\AppData\Local\CrashDumps') ($cf -join '|')
    $cf = @(Get-ConfiguredFolders -Value '%APPDATA%\d' -Expand { param([string]$t) $t.Replace('%APPDATA%', 'C:\Users\me\AppData\Roaming') } -WinDir 'C:\Windows')
    $cf2 = @(Get-ConfiguredFolders -Value '%USERPROFILE%\d' -Expand { param([string]$t) $t.Replace('%USERPROFILE%', 'C:\Users\me') } -WinDir 'C:\Windows')
    $cf3 = @(Get-ConfiguredFolders -Value '%TMP%\d' -Expand { param([string]$t) $t.Replace('%TMP%', 'C:\Users\me\AppData\Local\Temp') } -WinDir 'C:\Windows')
    T 'configured: %TMP% is read as %TEMP% is' (($cf3 -join '|') -ceq 'C:\Users\me\AppData\Local\Temp\d|C:\Windows\Temp\d|C:\Windows\System32\config\systemprofile\AppData\Local\Temp\d') ($cf3 -join '|')
    T 'configured: %APPDATA% and %USERPROFILE% are searched as the system profile''s too' (($cf -join '|') -ceq 'C:\Users\me\AppData\Roaming\d|C:\Windows\System32\config\systemprofile\AppData\Roaming\d' -and ($cf2 -join '|') -ceq 'C:\Users\me\d|C:\Windows\System32\config\systemprofile\d') (($cf -join '|') + ' || ' + ($cf2 -join '|'))
    $cf = @(Get-ConfiguredFolders -Value '%TEMP%\d' -Expand { param([string]$t) $t } -WinDir 'C:\W$1n')
    T 'configured: a $ in the Windows folder is copied as itself, never read as a regex group' (($cf -join '|') -ceq '%TEMP%\d|C:\W$1n\Temp\d|C:\W$1n\System32\config\systemprofile\AppData\Local\Temp\d') ($cf -join '|')
    $cf = @(Get-ConfiguredFolders -Value '%V%\c' -Expand $fakeEnv -WinDir 'C:\Windows')
    T 'configured: a / that a variable brings in is a separator once expanded (B-1c)' (($cf -join '|') -ceq 'C:\a\b\c') ($cf -join '|')
    $cf = @(Get-ConfiguredFolders -Value 'C:\dumps ' -Expand $fakeEnv -WinDir 'C:\Windows')
    T 'configured: a trailing space is kept, never trimmed into the decoy folder without it' (($cf -join '|') -ceq 'C:\dumps ') ($cf -join '|')
    T 'configured: a drive alone is its root, an empty or blank value names nothing' ((@(Get-ConfiguredFolders -Value 'D:' -Expand $fakeEnv -WinDir 'C:\Windows') -join '|') -ceq 'D:\' -and @(Get-ConfiguredFolders -Value '  ' -Expand $fakeEnv -WinDir 'C:\Windows').Count -eq 0 -and @(Get-ConfiguredFolders -Value '' -Expand $fakeEnv -WinDir 'C:\Windows').Count -eq 0) ''

    if ($fails) { Write-Output "[FAIL] $fails lsass_dump_config self-test expectation(s) unmet"; exit 1 }
    Write-Output '[OK] lsass_dump_config self-test: a dump-on-exit setting or a dump file for LSASS is a finding, the documented LSA-protection AuditLevel and the global full-dump setting are named but never graded, an unreadable value is a declared gap rather than no flags set, and the OK line names where it looked.'
    exit 0
}

if (-not $MarkerDir) { $MarkerDir = $env:TEMP }
$img = $ImageName
if (-not $img) { $img = 'lsass.exe' }
'--- [T1003.001] Settings that would write a memory dump of ' + $img + ', and any such dump on disk ---'

if ($Elevated -lt 0) {
    $Elevated = 0
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        if ((New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { $Elevated = 1 }
    } catch { }
}

$readErrors = New-Object System.Collections.ArrayList
function Get-Values {
    # One key read: its properties as a hashtable, $null when the key is absent,
    # and a recorded error when it exists but cannot be read. An absent key and
    # a key this token cannot open are different answers, and only the second
    # is a gap.
    param([string]$Path, [string]$Describe)
    try {
        if (-not (Test-Path -LiteralPath $Path -EA Stop)) { return $null }
        $k = Get-Item -LiteralPath $Path -EA Stop
        $h = @{}
        # Read as STORED: Get-ItemProperty expands a REG_EXPAND_SZ in THIS
        # account's environment, while the program that writes the dump
        # expands it in its own -- SYSTEM's (Get-ConfiguredFolders).
        foreach ($n in @($k.GetValueNames())) {
            if (-not $n) { continue }
            $h[$n] = $k.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        }
        return $h
    } catch {
        [void]$readErrors.Add($Describe + ' could not be read (' + $_.Exception.Message + ')')
        return $null
    }
}

$ifeoPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\' + $img
$spePath  = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\' + $img
$werBase  = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps'

$ifeo = Get-Values -Path $ifeoPath -Describe ('the Image File Execution Options key for ' + $img)
$spe  = Get-Values -Path $spePath  -Describe ('the SilentProcessExit key for ' + $img)
$werI = Get-Values -Path ($werBase + '\' + $img) -Describe ('the Windows Error Reporting LocalDumps key for ' + $img)
$werG = Get-Values -Path $werBase -Describe 'the Windows Error Reporting LocalDumps key'

$globalFlag = $null; $auditLevel = $null
if ($null -ne $ifeo) {
    if ($ifeo.ContainsKey('GlobalFlag')) { $globalFlag = $ifeo['GlobalFlag'] }
    if ($ifeo.ContainsKey('AuditLevel')) { $auditLevel = $ifeo['AuditLevel'] }
}
$silentExit = $null
if ($null -ne $spe) {
    $silentExit = @{ ReportingMode = $spe['ReportingMode']; LocalDumpFolder = $spe['LocalDumpFolder']; DumpType = $spe['DumpType']; MonitorProcess = $spe['MonitorProcess'] }
}
$werImage = $null
if ($null -ne $werI) { $werImage = @{ DumpFolder = $werI['DumpFolder']; DumpType = $werI['DumpType']; DumpCount = $werI['DumpCount'] } }
$werGlobal = $null
if ($null -ne $werG) { $werGlobal = @{ DumpFolder = $werG['DumpFolder']; DumpType = $werG['DumpType']; DumpCount = $werG['DumpCount'] } }

# Where a dump of this program would land: the folders the settings name, plus
# the two documented defaults. Only files whose name holds the program's base
# name count, so an unrelated dump in a shared folder is not reported as this
# program's.
$base = $img
if ($base -match '^(.+)\.[^.]+$') { $base = $Matches[1] }
$folders = New-Object System.Collections.ArrayList
# Each default folder is built only when the variable it needs is set:
# Join-Path with a null path throws, and an error line in the report is noise
# the reader did not ask for.
#
# LSASS RUNS AS SYSTEM, so %TEMP% in its silent-process-exit folder is
# SYSTEM's temp folder, not the folder of whoever is running this audit. The
# first version searched only the auditing user's folders -- which is to say,
# everywhere except where the dump would actually land. Both expansions are
# searched, and so is the system profile's.
$defaults = New-Object System.Collections.ArrayList
foreach ($d in @(Get-DefaultDumpFolders -Temp ([string]$env:TEMP) -LocalAppData ([string]$env:LOCALAPPDATA) -WinDir ([string]$env:windir))) { [void]$defaults.Add($d) }
# A folder the registry names is opened only when Get-FolderRefusal allows
# it, and so is a default one (a default folder can be a link too). Where a
# refusal goes depends on whose folder it is: SilentProcessExit's and the
# per-program WER folder are a raised gap; the every-program WER folder is a
# general setting this check names but does not grade (a policy can set it
# to a share), so its refusal is [INFO].
$expandLive = { param([string]$t) [Environment]::ExpandEnvironmentVariables($t) }
$configured = @(
    @{ Value = ([string]$(if ($null -ne $silentExit) { $silentExit.LocalDumpFolder } else { '' })); Kind = 'strict' },
    @{ Value = ([string]$(if ($null -ne $werImage) { $werImage.DumpFolder } else { '' })); Kind = 'strict' },
    @{ Value = ([string]$(if ($null -ne $werGlobal) { $werGlobal.DumpFolder } else { '' })); Kind = 'global' }
)
$cands = New-Object System.Collections.ArrayList
foreach ($cfg in $configured) {
    foreach ($c in @(Get-ConfiguredFolders -Value ([string]$cfg.Value) -Expand $expandLive -WinDir ([string]$env:windir))) { [void]$cands.Add(@{ Path = [string]$c; Kind = $cfg.Kind }) }
}
foreach ($d in @($defaults.ToArray())) {
    # Normalised before the dedupe: 'C:\d' and 'C:\d\' are one folder, and
    # listing it twice would report the same file twice.
    $c = ([string]$d).Replace([char]47, [char]92).TrimEnd('\')
    if ($c) { [void]$cands.Add(@{ Path = $c; Kind = 'default' }) }
}
# The first of a duplicate wins, and the configured folders come first: a
# default that equals one is judged as the configured one.
foreach ($cand in @($cands.ToArray())) {
    $dup = $false
    foreach ($seen in $folders) { if ([string]::Equals([string]$seen.Path, [string]$cand.Path, [StringComparison]::OrdinalIgnoreCase)) { $dup = $true; break } }
    if (-not $dup) { [void]$folders.Add($cand) }
}
$dumpFiles = New-Object System.Collections.ArrayList
$folderErrors = New-Object System.Collections.ArrayList
$folderGaps = New-Object System.Collections.ArrayList
$folderLinks = New-Object System.Collections.ArrayList
$folderNotOpened = New-Object System.Collections.ArrayList
$ownDirs = @(@($env:USERPROFILE, $env:TEMP, $env:LOCALAPPDATA) | Where-Object { $_ } | ForEach-Object { ([string]$_).TrimEnd('\') + '\' })
# A folder that could not be listed or checked. A deferral only when the
# token explains it: DENIED, on a folder outside this account's own profile
# (a SYSTEM dump folder). Any other failure, or a denial inside the profile,
# is a gap on any token.
function Add-FolderFailure {
    param([string]$Path, $Exception = $null, [string]$Why = '', [bool]$Denied = $false)
    if ($null -ne $Exception) {
        $Why = $Path + ' could not be listed (' + (Get-ErrText $Exception) + ')'
        $Denied = Test-ErrIs $Exception 'System.UnauthorizedAccessException'
    }
    $mine = @($ownDirs | Where-Object { ($Path.TrimEnd('\') + '\').StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
    if ($Denied -and -not $mine) { [void]$folderErrors.Add($Why) } else { [void]$folderGaps.Add($Why) }
}
# The doors Find-DumpFiles and Get-FolderRefusal are handed. Enumerate, then
# match in PowerShell: -Filter is matched by the filesystem, which matches
# 8.3 SHORT names too, so 'lsass_x.dmpbak' (short name LSASS_~1.DMP) would be
# taken for a dump.
$listDirLive = { param([string]$d) @(Get-ChildItem -LiteralPath $d -Force -ErrorAction Stop) }
$listNamesLive = {
    param([string]$d)
    foreach ($e in [IO.Directory]::GetFileSystemEntries($d)) { $s = [string]$e; $s.Substring($s.LastIndexOf([char]92) + 1) }
}
$tagLive = { param([string]$p) Get-ReparseTag $p }
# The two calls .NET cannot make: a step's name as the DISK stores it
# (FindFirstFileW, which lists the folder above and never opens the step),
# and a header read through a handle that never follows a link (CreateFileW
# with FILE_FLAG_OPEN_REPARSE_POINT; a handle that turns out to be a link or
# other reparse point is not read -- unless the file was LISTED as one this
# check opens, a compressed or deduplicated file, which is read as Windows
# reads it). Compiled once. If it cannot be, every name is unread (the
# folder is refused, saying why) and every header unread (a dump stays
# CRITICAL) -- never the other way.
$script:dumpIoReady = $false
$script:dumpIoError = ''
try {
    if (-not ('DozeSec.DumpIo' -as [type])) {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
namespace DozeSec {
    public static class DumpIo {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct FIND_DATA {
            public uint attrs;
            public System.Runtime.InteropServices.ComTypes.FILETIME c, a, w;
            public uint sizeHigh, sizeLow, r0, r1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string name;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string alt;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct HANDLE_INFO {
            public uint attrs;
            public System.Runtime.InteropServices.ComTypes.FILETIME c, a, w;
            public uint serial, sizeHigh, sizeLow, links, idHigh, idLow;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr FindFirstFileW(string name, out FIND_DATA data);
        [DllImport("kernel32.dll")]
        static extern bool FindClose(IntPtr h);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetFileInformationByHandle(SafeFileHandle h, out HANDLE_INFO info);
        public static string DiskName(string path, out int error) {
            FIND_DATA d;
            IntPtr h = FindFirstFileW(path, out d);
            if (h == new IntPtr(-1)) { error = Marshal.GetLastWin32Error(); return null; }
            FindClose(h);
            error = 0;
            return d.name;
        }
        public static int ReadHead(string path, bool allowReparse) {
            uint flags = allowReparse ? 0u : 0x00200000u;
            using (SafeFileHandle h = CreateFileW(path, 0x80000000, 1, IntPtr.Zero, 3, flags, IntPtr.Zero)) {
                if (h.IsInvalid) { throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()); }
                HANDLE_INFO fi;
                if (!GetFileInformationByHandle(h, out fi)) { throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()); }
                if (!allowReparse && (fi.attrs & 0x400) != 0) { return -1; }
                byte[] b = new byte[4];
                int got = 0;
                using (FileStream fs = new FileStream(h, FileAccess.Read)) {
                    while (got < 4) { int n = fs.Read(b, got, 4 - got); if (n <= 0) { break; } got += n; }
                }
                if (got < 4) { return 0; }
                return (b[0] == 77 && b[1] == 68 && b[2] == 77 && b[3] == 80) ? 1 : 0;
            }
        }
    }
}
'@
    }
    $script:dumpIoReady = $true
} catch { $script:dumpIoReady = $false; $script:dumpIoError = Get-ErrText $_.Exception }
# Every query the search makes goes through \\?\: .NET Framework expands an
# 8.3 short name in an ordinary path and then drops a trailing dot, so
# DUMPS~1 standing for dumps. read as "not found" before its real name was
# ever seen (the round-five review). An extended path is handed to the
# disk as it is; the walk has already refused every name that would read
# differently.
function Get-ExtPath { param([string]$p) if ($p.StartsWith('\\')) { return $p }; return ('\\?\' + $p) }
# 1 begins MDMP, 0 does not, -1 is a link or other reparse point now (never
# followed, never read); a failed open throws.
$readHeadLive = {
    param([string]$p, [bool]$AllowReparse)
    if (-not $script:dumpIoReady) { throw ('the header reader could not be compiled (' + $script:dumpIoError + ')') }
    $r = [DozeSec.DumpIo]::ReadHead((Get-ExtPath $p), $AllowReparse)
    if ($r -lt 0) { return 'reparse' }
    return ($r -eq 1)
}
$driveKindLive = { param([string]$l) try { [string](New-Object System.IO.DriveInfo ($l + ':\')).DriveType } catch { '' } }
# GetAttributes reports a link itself, never what it leads to.
# Attribute-only: asked of a subfolder just before it is listed.
$recheckLive = {
    param([string]$p)
    try { @{ Ok = $true; Value = [long][IO.File]::GetAttributes((Get-ExtPath $p)) } }
    catch [System.IO.FileNotFoundException] { @{ Missing = $true } }
    catch [System.IO.DirectoryNotFoundException] { @{ Missing = $true } }
    catch [System.UnauthorizedAccessException] { @{ Ok = $false; Denied = $true; Why = (Get-ErrText $_.Exception) } }
    catch { @{ Ok = $false; Denied = $false; Why = (Get-ErrText $_.Exception) } }
}
# The attributes, then the name the disk stores for the step.
$attrLive = {
    param([string]$p)
    $a = & $recheckLive $p
    if (-not $a.Ok) { return $a }
    $name = $null
    $err = 0
    if (-not $script:dumpIoReady) { return @{ Ok = $false; Denied = $false; Why = ('its name on disk could not be read: the reader could not be compiled (' + $script:dumpIoError + ')') } }
    try { $name = [DozeSec.DumpIo]::DiskName((Get-ExtPath $p), [ref]$err) } catch { $name = $null }
    if (-not $name) {
        if ($err -eq 5) { return @{ Ok = $false; Denied = $true; Why = 'its name on disk could not be read (access denied)' } }
        return @{ Ok = $false; Denied = $false; Why = ('its name on disk could not be read (error ' + $err + ')') }
    }
    return @{ Ok = $true; Value = $a.Value; Name = [string]$name }
}
# Where a link points, read from the link itself (its reparse data), never by
# following it.
$linkTargetLive = {
    param([string]$p)
    $li = Get-Item -LiteralPath $p -Force -ErrorAction Stop
    @(@($li.Target) | Where-Object { $_ }) | Select-Object -First 1
}
$searched = New-Object System.Collections.ArrayList
$notThere = New-Object System.Collections.ArrayList
$walkedSeen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
# This account's own folders, as written and as the walk names them (an 8.3
# TEMP is listed under its long name), for Add-FolderFailure's "whose
# folder is it".
foreach ($od in @(@($env:USERPROFILE, $env:TEMP, $env:LOCALAPPDATA) | Where-Object { $_ })) {
    $odr = Get-FolderRefusal -Path ([string]$od).TrimEnd('\') -DriveKind $driveKindLive -Attr $attrLive -LinkTarget $linkTargetLive
    if ($odr.Path) { $ownDirs += ([string]$odr.Path).TrimEnd('\') + '\' }
}
foreach ($fe in $folders) {
    $fShown = [string]$fe.Path
    $ref = Get-FolderRefusal -Path $fShown -DriveKind $driveKindLive -Attr $attrLive -LinkTarget $linkTargetLive
    if ($ref.Absent) { [void]$notThere.Add($fShown); continue }
    if ($ref.Why) {
        $why = (Get-ShownText $fShown) + ' ' + [string]$ref.Why
        $route = Get-RefusalRoute -Kind ([string]$fe.Kind) -Denied ([bool]$ref.Denied)
        if ($route -ceq 'failure') { Add-FolderFailure -Path $fShown -Why $why -Denied $true }
        elseif ($route -ceq 'info') { [void]$folderNotOpened.Add($why) }
        else { [void]$folderGaps.Add($why) }
        continue
    }
    # The path that was WALKED is the one searched: every name on it was
    # checked as the disk stores it, and a link on it was replaced by its
    # (checked) target, so the search reaches nothing the walk did not see.
    # Not there (the walk met a step that does not exist): named as absent,
    # and nothing is opened -- the path as written was never walked.
    if (-not $ref.Path) { [void]$notThere.Add($fShown); continue }
    $f = [string]$ref.Path
    # One folder written two ways (an 8.3 TEMP and its long form) is searched
    # once.
    if (-not $walkedSeen.Add($f)) { continue }
    try {
        # Nothing is opened here: Find-DumpFiles asks the folder for its
        # attributes first, and one that is gone or does not answer is
        # thrown before any listing -- named absent, or classified by token
        # below -- so a folder that could not be read never appears in the
        # line that says where it looked.
        # The folder AND the folders directly inside it: Microsoft documents
        # only the folder, and a dump-on-exit writer that puts each dump in a
        # subfolder of its own would otherwise be missed under an [OK].
        $found = Find-DumpFiles -Folder $f -Base $base -ListDir $listDirLive -ListNames $listNamesLive -Tag $tagLive -ReadHead $readHeadLive -Recheck $recheckLive
        foreach ($x in @($found.Files)) { [void]$dumpFiles.Add($x) }
        foreach ($x in @($found.Gaps)) { [void]$folderGaps.Add($x) }
        foreach ($x in @($found.Links)) { [void]$folderLinks.Add($x) }
        foreach ($x in @($found.Failures)) { Add-FolderFailure -Path ([string]$x.Path) -Exception $x.Exception }
        [void]$searched.Add($f)
    } catch [System.IO.DirectoryNotFoundException] {
        # Not there at all: nothing to search, and named as absent so the
        # all-clear line can be read for what it covers.
        [void]$notThere.Add($fShown)
        continue
    } catch {
        Add-FolderFailure -Path $f -Exception $_.Exception
    }
}

$report = Get-DumpConfigReport -ImageName $img -GlobalFlag $globalFlag -AuditLevel $auditLevel `
    -SilentExit $silentExit -WerImage $werImage -WerGlobal $werGlobal `
    -DumpFiles @($dumpFiles.ToArray()) -LookedIn @($searched.ToArray()) `
    -ReadErrors @($readErrors.ToArray()) -IsElevated ($Elevated -eq 1) -NotThere @($notThere.ToArray()) -FolderErrors @($folderErrors.ToArray()) -FolderGaps @($folderGaps.ToArray()) -Links @($folderLinks.ToArray()) -NotOpened @($folderNotOpened.ToArray())
foreach ($l in $report.Lines) { $l }
Write-Marker -Name 'lsadump' -Sev $report.Sev
if ($report.GapSev -ne 'OK') { Write-Marker -Name 'lsadump_gap' -Sev $report.GapSev }
if ($report.Deferred -gt 0) { Write-Marker -Name 'lsadump_deferred' -Sev ([string]$report.Deferred) }
