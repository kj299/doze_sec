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
# or a default one -- that is not on a local fixed drive, or has on its path
# a folder that does not answer or a link that does not lead to one (a
# network path would make this elevated audit connect to that machine); and,
# inside a dump
# folder, a link, an item whose data is not on this disk, and a name .NET
# cannot open (a trailing dot or space, or a reserved device name such as
# NUL). Each is NAMED -- a folder link in [INFO], any other folder as a gap,
# a file named like a dump as a dump that was not read, saying why. Find-DumpFiles and Get-FolderRefusal hold
# those rules, pure, with their self-tests.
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
# when it is on a local fixed drive and every folder on its path is a plain
# folder, or a link whose target is itself such a path, written with a drive
# letter (followed by walking the target, at most 8 links deep): a junction
# relocating a profile to D:\ is fine; a link to \\host\share, a relative
# link and a volume mounted on a folder are not (the last is a declared gap
# on a profile-disk machine; docs\design\backlog.md). No name on the path may
# end in a character .NET drops or be a device name. A folder on the path
# that does not answer refuses the whole path, default or not: a link past
# it could not be seen (a standard user cannot list C:\Windows\Temp, so a
# link planted there with its attributes denied would otherwise be
# followed). NOT closed: a folder turned into a link between this walk and
# the listing that follows it.
#   $DriveKind  { param($letter) } the drive's type: Fixed, Network,
#                                  NoRootDirectory ...
#   $Attr       { param($path) }  @{ Ok; Value } | @{ Missing } |
#                                 @{ Ok = $false; Denied; Why }
#   $LinkTarget { param($path) }  where a link points, as Windows stores it
# Returns @{ Why; Denied; Absent }: Why is '' when the folder may be opened;
# Denied says a refusal was this token being denied (a deferral on a
# standard-user token, outside this account's profile); Absent says the
# drive is not there at all.
function Get-FolderRefusal {
    param([string]$Path, [scriptblock]$DriveKind, [scriptblock]$Attr, [scriptblock]$LinkTarget, [int]$Hops = 0)
    $pass = @{ Why = ''; Denied = $false; Absent = $false }
    if ($Path.IndexOf([char]47) -ge 0) { return @{ Why = 'holds a forward slash, so it was not opened'; Denied = $false; Absent = $false } }
    if ($Path -cnotmatch '^[A-Za-z]:\\') { return @{ Why = 'is not a plain path on a local drive (it does not begin with a drive letter), so it was not opened: a network path would make this audit connect to another machine'; Denied = $false; Absent = $false } }
    $root = $Path.Substring(0, 3)
    $kind = [string](& $DriveKind $Path.Substring(0, 1))
    if ($kind -ceq 'NoRootDirectory') { return @{ Why = ''; Denied = $false; Absent = $true } }
    if ($kind -cne 'Fixed') {
        $shownKind = 'a type it could not tell'
        if ($kind) { $shownKind = $kind }
        return @{ Why = ('is on a drive Windows reports as ' + $shownKind + ', not a local fixed disk, so it was not opened'); Denied = $false; Absent = $false }
    }
    $parts = $Path.Substring($root.Length).Split([char]92)
    $cur = $root
    for ($i = 0; $i -lt $parts.Length; $i++) {
        $part = [string]$parts[$i]
        if ($part.Length -eq 0) { continue }
        if ($part -ceq '.' -or $part -ceq '..') { return @{ Why = 'holds a . or .. step, so it was not opened'; Denied = $false; Absent = $false } }
        if (Test-TrailingDropped $part) { return @{ Why = ('has a folder name ending in a character this check cannot open it by (' + (Get-ShownText $part) + '), so it was not opened'); Denied = $false; Absent = $false } }
        if (Test-DeviceName $part) { return @{ Why = ('has a folder name Windows reads as a device (' + (Get-ShownText $part) + '): asked for by name it is the device, so it was not opened'); Denied = $false; Absent = $false } }
        $cur = $cur.TrimEnd('\') + '\' + $part
        $a = & $Attr $cur
        # Missing: nothing past here exists, so nothing past here can be a
        # link either -- the search names the folder as absent.
        if ($a.Missing) { return $pass }
        if (-not $a.Ok) { return @{ Why = ('could not be checked for a link on its path: ' + (Get-ShownText $cur) + ' did not answer (' + [string]$a.Why + '), so it was not opened'); Denied = [bool]$a.Denied; Absent = $false } }
        if ((([long]$a.Value) -band 0x400) -eq 0) { continue }
        # A link or other reparse point: followed only by walking its target.
        $link = Get-ShownText $cur
        $t = ''
        try { $t = ConvertTo-LinkTargetPath ([string](& $LinkTarget $cur)) } catch { $t = '' }
        if (-not $t) { return @{ Why = ('has a link or other reparse point on its path (' + $link + ') whose target this check could not read, not followed'); Denied = $false; Absent = $false } }
        if ($Hops -ge 8) { return @{ Why = ('has more than 8 links on its path (the last at ' + $link + '), not followed'); Denied = $false; Absent = $false } }
        $next = $t.TrimEnd('\')
        if ($i + 1 -lt $parts.Length) { $next = $next + '\' + [string]::Join('\', $parts, $i + 1, $parts.Length - $i - 1) }
        if ($next -cmatch '^[A-Za-z]:$') { $next = $next + '\' }
        $sub = Get-FolderRefusal -Path $next -DriveKind $DriveKind -Attr $Attr -LinkTarget $LinkTarget -Hops ($Hops + 1)
        if ($sub.Why) { return @{ Why = ('has a link on its path (' + $link + ' leads to ' + (Get-ShownText $t) + '), and that path ' + $sub.Why); Denied = [bool]$sub.Denied; Absent = $false } }
        return $sub
    }
    return $pass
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
#   $ReadHead  { param($path) } $true when the file begins with the minidump
#                               signature, $false when it does not, or throws
# Returns @{ Files; Gaps; Links; Failures }. Files: @{ Path; Length;
# Modified; IsDump; NotRead }, NotRead saying why a file was not opened.
# Gaps: raised on any token -- the token explains none of them. Links: folder
# links, named in [INFO] and not followed. Failures: @{ Path; Exception }
# for a subfolder that refused, which the caller classifies by token. The
# folder's own listing failing throws, for the caller to classify the same way.
function Find-DumpFiles {
    param([string]$Folder, [string]$Base, [scriptblock]$ListDir, [scriptblock]$ListNames, [scriptblock]$Tag, [scriptblock]$ReadHead)
    $res = @{ Files = (New-Object System.Collections.ArrayList); Gaps = (New-Object System.Collections.ArrayList); Links = (New-Object System.Collections.ArrayList); Failures = (New-Object System.Collections.ArrayList) }
    # The base name is matched literally: a [ or ] in it is not a wildcard.
    $baseLit = [System.Management.Automation.WildcardPattern]::Escape($Base)
    $pattern = '*' + $baseLit + '*.dmp'
    $dirPattern = '*' + $baseLit + '*'
    $devWhy = 'its name is one Windows reads as a device (NUL, CON, COM1 ...), so opening it by that name would open the device'
    $hideWhy = 'its name ends in a character this check cannot open it by (a trailing dot, space or similar), a way to hide a file'
    $toRead = New-Object System.Collections.ArrayList
    $subs = New-Object System.Collections.ArrayList
    # One listing's items: files to read, files named without opening, and
    # (at the top level only) folders to look inside.
    $sort = {
        param($items, [bool]$Top)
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
            if (($attr -band 0x400) -ne 0) { $tg = & $Tag ([string]$it.FullName) }
            $kind = Get-OpenKind -Attributes $attr -Tag $tg
            if ($kind -ne 'open') {
                $why = Get-NotOpenedWhy $kind
                if ($kind -eq 'link') {
                    $to = ''
                    try { $to = (@($it.Target) | Where-Object { $_ } | ForEach-Object { Get-ShownText (ConvertTo-LinkTargetPath ([string]$_)) }) -join '; ' } catch { $to = '' }
                    if ($to) { $why = $why + '; it points to ' + $to }
                }
                # A folder link is named in [INFO], not raised, unless it is
                # named like a dump subfolder of this program: Windows Error
                # Reporting writes into the folder itself, a dump-on-exit
                # writer makes a fresh subfolder named for the program, and a
                # dump folder set to a broad folder holds Windows' own
                # compatibility junctions (18k names links the same way). Any
                # other reparse point, or a folder whose data is not on this
                # disk, is a gap.
                if ($isDir -and $kind -eq 'link' -and -not ($nm -like $dirPattern)) { [void]$res.Links.Add($shown + ': ' + $why) }
                elseif ($isDir) { [void]$res.Gaps.Add($shown + ': ' + $why) }
                elseif ($nm -like $pattern) { [void]$res.Files.Add(@{ Path = $shown; Length = $it.Length; Modified = $it.LastWriteTimeUtc; IsDump = $null; NotRead = $why }) }
                continue
            }
            if ($isDir) { [void]$subs.Add($it) } elseif ($nm -like $pattern) { [void]$toRead.Add($it) }
        }
    }
    & $sort (@(& $ListDir $Folder)) $true
    foreach ($sd in @($subs.ToArray())) {
        $sp = [string]$sd.FullName
        $items = $null
        try { $items = @(& $ListDir $sp) }
        catch {
            $ex = $_.Exception
            if ((Test-ErrIs $ex 'System.IO.DirectoryNotFoundException') -or (Test-ErrIs $ex 'System.Management.Automation.ItemNotFoundException')) {
                # Gone since it was listed, or never openable by that name?
                # The folder that listed it is asked again.
                $nm = [string]$sd.Name
                $still = $null
                try { $still = (@(& $ListNames $Folder | Where-Object { [string]::Equals([string]$_, $nm, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0) } catch { $still = $null }
                $shown = Get-ShownText $sp
                if ($null -eq $still) { [void]$res.Gaps.Add($shown + ' could not be opened by name (' + (Get-ErrText $ex) + '), and its folder could not be listed again to tell whether it was removed') }
                elseif ($still) { [void]$res.Gaps.Add($shown + ' is listed by its folder, yet opening it by that name finds nothing (' + (Get-ErrText $ex) + '), so what is inside was not searched') }
                # Otherwise it is gone: churn, nothing to name.
            } else {
                [void]$res.Failures.Add(@{ Path = $sp; Exception = $ex })
            }
            continue
        }
        & $sort $items $false
    }
    foreach ($file in @($toRead.ToArray())) {
        # The first four bytes of a minidump are MDMP. A file merely NAMED
        # like one is reported as that, not as credentials on disk; a header
        # that cannot be read is treated as a dump.
        $isDump = $null
        try { $isDump = [bool](& $ReadHead ([string]$file.FullName)) } catch { $isDump = $null }
        [void]$res.Files.Add(@{ Path = [string]$file.FullName; Length = $file.Length; Modified = $file.LastWriteTimeUtc; IsDump = $isDump; NotRead = '' })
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
#                on a local fixed drive, a link on its path, a link, data not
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
    $fakeTag = { param([string]$p) if ($script:fdTags.ContainsKey($p)) { $script:fdTags[$p] } else { $null } }
    $fakeHead = {
        param([string]$p)
        [void]$script:fdCalls.Add('read:' + $p)
        if ($script:fdHeads.ContainsKey($p)) { return [bool]$script:fdHeads[$p] }
        throw (New-Object System.IO.IOException 'pretend disk: no header for this file')
    }
    function Invoke-FakeSearch {
        param([hashtable]$Disk, [hashtable]$Fail = @{}, [hashtable]$Relist = @{}, [hashtable]$Tags = @{}, [hashtable]$Heads = @{}, [switch]$RelistFails)
        $script:fdDisk = $Disk; $script:fdThrow = $Fail; $script:fdNames = $Relist; $script:fdTags = $Tags; $script:fdHeads = $Heads; $script:fdNamesFail = [bool]$RelistFails
        $script:fdCalls = New-Object System.Collections.ArrayList
        return (Find-DumpFiles -Folder 'C:\d' -Base 'lsass' -ListDir $fakeList -ListNames $fakeNames -Tag $fakeTag -ReadHead $fakeHead)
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
    # Only one level down: a sub-subfolder is neither listed nor named.
    $s2 = 'C:\d\s2'
    $fd = Invoke-FakeSearch -Disk @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 's2' -IsFolder)); $s2 = @((New-FakeEntry -In $s2 -Name 'deep.' -IsFolder), (New-FakeEntry -In $s2 -Name 'NUL' -IsFolder)) }
    T 'search: folders two levels down are neither searched nor named, whatever their names' (@($fd.Gaps).Count -eq 0 -and @($fd.Links).Count -eq 0) (Get-FakeGapText $fd)
    # The program's name is matched literally: [ and ] are not wildcards.
    $script:fdDisk = @{ 'C:\d' = @((New-FakeEntry -In 'C:\d' -Name 'x[1]_5.dmp'), (New-FakeEntry -In 'C:\d' -Name 'x1_5.dmp')) }; $script:fdThrow = @{}; $script:fdNames = @{}; $script:fdTags = @{}; $script:fdHeads = @{ 'C:\d\x[1]_5.dmp' = $true }; $script:fdNamesFail = $false
    $fd = Find-DumpFiles -Folder 'C:\d' -Base 'x[1]' -ListDir $fakeList -ListNames $fakeNames -Tag $fakeTag -ReadHead $fakeHead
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
    $threw = $false
    try { [void](Invoke-FakeSearch -Disk @{}) } catch { $threw = $true }
    T 'search: the folder''s own listing failing is thrown to the caller, which classifies it by token -- never an empty result' $threw ''

    # --- Whether a folder may be opened at all (Get-FolderRefusal). P1 and
    # P2 of the review of c83a4be, and the three ways the re-review walked
    # around its first version. The double answers the HARD way by default:
    # a drive of unknown type, a folder that does not answer, a link whose
    # target cannot be read -- so every pass below is earned.
    $script:frCalls = New-Object System.Collections.ArrayList
    $script:frKinds = @{}; $script:frAttr = @{}; $script:frLinks = @{}
    $frDrive = { param([string]$l) [void]$script:frCalls.Add('drive:' + $l); if ($script:frKinds.ContainsKey($l)) { return $script:frKinds[$l] }; '' }
    $frAttrs = { param([string]$p) [void]$script:frCalls.Add('attr:' + $p); if ($script:frAttr.ContainsKey($p)) { return $script:frAttr[$p] }; @{ Ok = $false; Denied = $false; Why = 'pretend disk: no answer' } }
    $frLink = { param([string]$p) [void]$script:frCalls.Add('link:' + $p); if ($script:frLinks.ContainsKey($p)) { return $script:frLinks[$p] }; '' }
    $plain = @{ Ok = $true; Value = 16 }
    function Get-FakeRefusal {
        param([string]$Path, [hashtable]$Kinds = @{ 'C' = 'Fixed' }, [hashtable]$Attrs = @{}, [hashtable]$Links = @{})
        $script:frCalls = New-Object System.Collections.ArrayList; $script:frKinds = $Kinds; $script:frAttr = $Attrs; $script:frLinks = $Links
        return (Get-FolderRefusal -Path $Path -DriveKind $frDrive -Attr $frAttrs -LinkTarget $frLink)
    }
    $x = Get-FakeRefusal '\\192.0.2.1\dumps'
    T 'refusal: a network path is not opened, and nothing is asked of the disk or the drive' ($x.Why -match '^is not a plain path on a local drive .*a network path would make this audit connect to another machine$' -and $script:frCalls.Count -eq 0) ($x.Why + ' | ' + ($script:frCalls -join ', '))
    T 'refusal: a \\?\ path and a path still holding a forward slash are not opened, and nothing is asked' ((Get-FakeRefusal '\\?\C:\dumps').Why -match '^is not a plain path on a local drive' -and (Get-FakeRefusal 'C:\a/b').Why -eq 'holds a forward slash, so it was not opened' -and $script:frCalls.Count -eq 0) ''
    $x = Get-FakeRefusal 'Z:\dumps' -Kinds @{ 'Z' = 'Network' }
    T 'refusal: a mapped network drive is not opened, and no attribute is read on it' ($x.Why -eq 'is on a drive Windows reports as Network, not a local fixed disk, so it was not opened' -and @($script:frCalls | Where-Object { $_ -like 'attr:*' }).Count -eq 0) $x.Why
    T 'refusal: a removable drive and a drive of unknown type are not opened' ((Get-FakeRefusal 'E:\d' -Kinds @{ 'E' = 'Removable' }).Why -match 'reports as Removable' -and (Get-FakeRefusal 'E:\d' -Kinds @{}).Why -match 'reports as a type it could not tell') ''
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
    T 'refusal: a folder name ending in a space, a dot-ended name and a .. step are not opened' ((Get-FakeRefusal 'C:\dumps ').Why -match 'ending in a character .*\(dumps<U\+0020>\)' -and (Get-FakeRefusal 'C:\a.\d').Why -match 'ending in a character' -and (Get-FakeRefusal 'C:\Windows\..\d' -Attrs @{ 'C:\Windows' = $plain }).Why -eq 'holds a . or .. step, so it was not opened') ''
    # Links on the path: walked to their target, opened only when that is a
    # local fixed path too.
    $x = Get-FakeRefusal 'C:\link\dumps' -Attrs @{ 'C:\link' = @{ Ok = $true; Value = 1040 } }
    T 'refusal: a link on the path whose target cannot be read is not followed, and nothing past it is asked about' ($x.Why -eq 'has a link or other reparse point on its path (C:\link) whose target this check could not read, not followed' -and @($script:frCalls | Where-Object { $_ -eq 'attr:C:\link\dumps' }).Count -eq 0) ($x.Why + ' | ' + ($script:frCalls -join ', '))
    $x = Get-FakeRefusal 'C:\Users\me\AppData\Local\CrashDumps' -Kinds @{ 'C' = 'Fixed'; 'D' = 'Fixed' } -Attrs @{ 'C:\Users' = $plain; 'C:\Users\me' = @{ Ok = $true; Value = 1040 }; 'D:\Profiles' = $plain; 'D:\Profiles\me' = $plain; 'D:\Profiles\me\AppData' = $plain; 'D:\Profiles\me\AppData\Local' = $plain; 'D:\Profiles\me\AppData\Local\CrashDumps' = $plain } -Links @{ 'C:\Users\me' = '\??\D:\Profiles\me' }
    T 'refusal: a junction relocating a profile to another local fixed drive is followed by walking its target, and the folder is opened' (-not $x.Why -and @($script:frCalls | Where-Object { $_ -eq 'attr:D:\Profiles\me\AppData\Local\CrashDumps' }).Count -eq 1) ($x.Why + ' | ' + ($script:frCalls -join ', '))
    $x = Get-FakeRefusal 'C:\Windows\Temp\Silent Process Exit' -Attrs @{ 'C:\Windows' = $plain; 'C:\Windows\Temp' = $plain; 'C:\Windows\Temp\Silent Process Exit' = @{ Ok = $true; Value = 1040 } } -Links @{ 'C:\Windows\Temp\Silent Process Exit' = 'UNC\192.0.2.1\s' }
    T 'refusal: a DEFAULT folder that is a link to a share is not opened, and the line says where it leads (B-2)' ($x.Why -match '^has a link on its path \(C:\\Windows\\Temp\\Silent Process Exit leads to \\\\192\.0\.2\.1\\s\), and that path is not a plain path on a local drive' -and @($script:frCalls | Where-Object { $_ -like 'drive:1*' -or $_ -like 'attr:\\*' }).Count -eq 0) ($x.Why + ' | ' + ($script:frCalls -join ', '))
    $x = Get-FakeRefusal 'C:\a\d' -Attrs @{ 'C:\a' = @{ Ok = $true; Value = 1040 } } -Links @{ 'C:\a' = 'C:\a' }
    T 'refusal: a link that leads back to itself is not followed forever' ($x.Why -match 'has more than 8 links on its path') $x.Why
    $x = Get-FakeRefusal 'C:\a\d' -Kinds @{ 'C' = 'Fixed'; 'E' = 'Removable' } -Attrs @{ 'C:\a' = @{ Ok = $true; Value = 1040 } } -Links @{ 'C:\a' = 'E:\x' }
    T 'refusal: a link to a removable drive is not followed' ($x.Why -match 'leads to E:\\x\), and that path is on a drive Windows reports as Removable') $x.Why
    $x = Get-FakeRefusal 'C:\a\d' -Kinds @{ 'C' = 'Fixed'; 'D' = 'Fixed' } -Attrs @{ 'C:\a' = @{ Ok = $true; Value = 1040 }; 'D:\d' = $plain } -Links @{ 'C:\a' = '\??\D:\' }
    T 'refusal: a link to the ROOT of a local fixed drive is walked from that root' (-not $x.Why -and @($script:frCalls | Where-Object { $_ -eq 'attr:D:\d' }).Count -eq 1) ($x.Why + ' | ' + ($script:frCalls -join ', '))
    $x = Get-FakeRefusal 'C:\dumps' -Kinds @{ 'C' = 'Fixed'; 'D' = 'Fixed' } -Attrs @{ 'C:\dumps' = @{ Ok = $true; Value = 1040 } } -Links @{ 'C:\dumps' = '\??\D:\' }
    T 'refusal: a dump folder that IS a link to the root of a local fixed drive is opened (the root keeps its backslash)' (-not $x.Why -and @($script:frCalls | Where-Object { $_ -eq 'drive:D' }).Count -eq 1) ($x.Why + ' | ' + ($script:frCalls -join ', '))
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
if ($env:TEMP) { [void]$defaults.Add((Join-Path $env:TEMP 'Silent Process Exit')) }
if ($env:LOCALAPPDATA) { [void]$defaults.Add((Join-Path $env:LOCALAPPDATA 'CrashDumps')) }
if ($env:windir) {
    [void]$defaults.Add((Join-Path $env:windir 'Temp\Silent Process Exit'))
    [void]$defaults.Add((Join-Path $env:windir 'System32\config\systemprofile\AppData\Local\Temp\Silent Process Exit'))
    [void]$defaults.Add((Join-Path $env:windir 'System32\config\systemprofile\AppData\Local\CrashDumps'))
}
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
    $c = ([string]$d).TrimEnd('\')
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
$readHeadLive = {
    param([string]$p)
    $fs = [System.IO.File]::OpenRead($p)
    try {
        # Read() may legally return fewer bytes than asked for on a longer
        # file, so it is called until it has four or the file ends: a short
        # read graded as "not a dump" is the unsafe direction.
        $buf = New-Object byte[] 4
        $got = 0
        while ($got -lt 4) {
            $n = $fs.Read($buf, $got, 4 - $got)
            if ($n -le 0) { break }
            $got += $n
        }
        if ($got -lt 4) { return $false }
        return ([System.Text.Encoding]::ASCII.GetString($buf) -eq 'MDMP')
    } finally { $fs.Dispose() }
}
$driveKindLive = { param([string]$l) try { [string](New-Object System.IO.DriveInfo ($l + ':\')).DriveType } catch { '' } }
# GetAttributes reports a link itself, never what it leads to.
$attrLive = {
    param([string]$p)
    try { @{ Ok = $true; Value = [long][IO.File]::GetAttributes($p) } }
    catch [System.IO.FileNotFoundException] { @{ Missing = $true } }
    catch [System.IO.DirectoryNotFoundException] { @{ Missing = $true } }
    catch [System.UnauthorizedAccessException] { @{ Ok = $false; Denied = $true; Why = (Get-ErrText $_.Exception) } }
    catch { @{ Ok = $false; Denied = $false; Why = (Get-ErrText $_.Exception) } }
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
foreach ($fe in $folders) {
    $f = [string]$fe.Path
    $ref = Get-FolderRefusal -Path $f -DriveKind $driveKindLive -Attr $attrLive -LinkTarget $linkTargetLive
    if ($ref.Absent) { [void]$notThere.Add($f); continue }
    if ($ref.Why) {
        $why = (Get-ShownText $f) + ' ' + [string]$ref.Why
        if ($ref.Denied) { Add-FolderFailure -Path $f -Why $why -Denied $true }
        elseif ($fe.Kind -eq 'global') { [void]$folderNotOpened.Add($why) }
        else { [void]$folderGaps.Add($why) }
        continue
    }
    try {
        if (-not (Test-Path -LiteralPath $f -EA Stop)) {
            # Absent, or not listable by this token -- Test-Path answers $false
            # for both. Enumerating says which, and a folder that could not be
            # read must not appear in the line that says where it looked. One
            # that answers after all is searched like any other, never dropped.
            [void][System.IO.Directory]::GetFileSystemEntries($f)
        }
        # The folder AND the folders directly inside it: Microsoft documents
        # only the folder, and a dump-on-exit writer that puts each dump in a
        # subfolder of its own would otherwise be missed under an [OK].
        $found = Find-DumpFiles -Folder $f -Base $base -ListDir $listDirLive -ListNames $listNamesLive -Tag $tagLive -ReadHead $readHeadLive
        foreach ($x in @($found.Files)) { [void]$dumpFiles.Add($x) }
        foreach ($x in @($found.Gaps)) { [void]$folderGaps.Add($x) }
        foreach ($x in @($found.Links)) { [void]$folderLinks.Add($x) }
        foreach ($x in @($found.Failures)) { Add-FolderFailure -Path ([string]$x.Path) -Exception $x.Exception }
        [void]$searched.Add($f)
    } catch [System.IO.DirectoryNotFoundException] {
        # Not there at all: nothing to search, and named as absent so the
        # all-clear line can be read for what it covers.
        [void]$notThere.Add($f)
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
