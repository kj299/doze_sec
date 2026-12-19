# ioc_hash_check.ps1 -- Local SHA256 hash matching against ioc_hashes.txt
#
# Invoked from doze_sec.bat / doze_sec_noAdmin.bat as Section 18k. Reads
# the SENTINEL-X malware hash list from ThreatLists/ioc_hashes.txt, hashes
# a priority candidate set on disk, and emits [CRITICAL] for any match.
# This is the offline-only complement to Section 18j (-vt VirusTotal
# network lookup): no API key required, no rate limit, no network.
#
# IMPORTANT: This script computes SHA256 hashes of files ALREADY on disk.
# It does NOT download any payloads, does NOT submit anything over the
# network, and does NOT touch the files themselves.
#
# Format of ioc_hashes.txt: pipe-delimited rows, one per line:
#   SHA256|Family|Source
# Lines starting with # are comments and ignored.
#
# Usage:
#   pwsh -NoProfile -ExecutionPolicy Bypass -File ioc_hash_check.ps1 -IocFile <path> [-MaxFiles N]
#
# Writes "$env:TEMP\dz_iochit_18k.txt" if any file is flagged so the .bat
# can increment IOC_HITS via the same marker-file pattern as 18b/c/d/e/h/j.
# A list that is missing or holds no valid row means the match did NOT run:
# it prints a [WARNING] ... NOT performed line and writes
# "$env:TEMP\dz_iochit_18k_gap.txt", which the .bat raises as its own
# gap-worded ledger row. It used to print "[INFO] ... skipped", which raised
# nothing and which Section 18's summary did not count as a gap, so the
# summary could call the sweep an all-clear.
#
# WHAT IT COULD NOT SEE IS SAID (2026-11-24). The walks ran with
# -EA SilentlyContinue and a file whose hash failed was skipped with
# `catch { continue }`, so a folder that refused to list, or a locked file,
# printed "[OK] ... no matches" over files nobody hashed. Get-HashCoverage
# holds the rule (-SelfTest pins it): a priority folder that could not be
# listed, or a file that could not be hashed, is "[WARNING] ... NOT performed
# in full" and the 18k gap marker -- on a standard-user token a folder outside
# the profile (C:\Windows\Temp) is a counted deferral instead
# (dz_iochit_18k_deferred.txt); a subfolder that refused is counted context;
# and the candidate cap is declared when it cut files off.
#
# A FILE BEING WRITTEN IS NOT A FILE THAT REFUSED (2026-12-16). A real audit
# on a CI runner raised this gap once, on a tree whose earlier runs had not:
# something in TEMP or C:\Windows\Temp was being written while it was
# hashed (installers extract there, and Windows PowerShell writes and deletes
# a __PSScriptPolicyTest_*.ps1 there at every start). Two causes, both fixed:
#   * Get-FileHash opens with FileShare.Read, which conflicts with a writer
#     that already holds write access even when that writer lets others
#     read. The file is now read with ReadWrite and Delete sharing, which
#     fails only when its holder allows no reading at all;
#   * a file that still refuses is tried again (Get-HashTry: 3 tries over
#     about a second). Gone by then is churn, readable by then is hashed,
#     and still refusing is the gap, with the reason beside its name
#     ("in use by another process", "access denied"). A file held shut on
#     purpose is still named and raised; only one that settles is not.
# A file is "gone" only when the nearest folder that answers lists no such
# name: a deleted folder takes its files with it, and a folder that refuses
# to answer counts as still holding them. Only "in use" is retried, out of
# a 10-second budget the whole walk shares. A link (a reparse tag with the
# name-surrogate bit, read from the listing) or a file whose data is not on
# this disk is never opened -- a link can lead to a server -- and is named,
# not hashed; a compressed or deduplicated file is an ordinary local file and
# is hashed. A subfolder Windows lists but will not open by name (a trailing
# dot, a space, or another character .NET drops from the end of a path;
# it can be used to hide what is inside) was a raised gap, not churn; since
# the walk by file ID (below) it is entered and hashed like any other.
#
# THE WALK, FOLDER BY FOLDER (2026-12-17, #328). Get-ChildItem -Recurse
# stopped with a Win32Exception at a trailing-dot folder on 5.1 (measured),
# so Invoke-HashWalk lists one folder at a time with its listers injected.
# A subfolder that refuses to list is NAMED: a raised gap inside this
# account's own folders (the token does not explain it, and a deny there is
# how a payload hides), named context elsewhere. The walk has a declared
# budget (-WalkBudgetSeconds, 300); spent, it is a raised gap that counts
# what was not listed. Candidates are de-duplicated by character code, never
# by language rules (a soft hyphen made two files one). Names in the gap
# lines print every character outside printable ASCII by its number. A file
# denied outside the profile on a standard-user token is a deferral.
#
# BY FILE ID, NEVER BY PATH (2026-12-19). Every open above was by path, and
# a path open walks every folder above the item and follows a link: a
# subfolder or file swapped for a link to \\host\share after its listing
# made this elevated audit connect to that host. Each priority folder is now
# walked from its drive root first (Get-FolderRefusal, pinned from the dump
# search: on a drive of this machine, no link on the way that does not lead
# to such a path), opened once, and from there every folder is LISTED
# THROUGH ITS HANDLE and every subfolder and file OPENED BY THE FILE ID its
# listing gave, never following a reparse point (Invoke-HashWalk,
# Get-ItemHash; the compiled DozeSec.IdWalk is the one door to the disk, and
# the self-test proves from the syntax tree that the walk has no other). A
# swap after the listing leads nowhere. Names no longer matter to opening,
# so a folder named with a trailing dot or a device name is entered and
# hashed rather than being a gap. "Gone" is decided by the folder that
# listed the item, asked again through its handle, never by an error's
# wording. Not closed, and said: the root's own path is opened once after
# the walk, and a CompactOS or deduplicated file is read by a second open
# that follows its reparse point (the file it reaches must be the one
# listed, by ID). Without the compiler the check is NOT performed: there is
# no safe fallback.

param(
    [string]$IocFile = '',
    [int]$MaxFiles = 500,
    [int]$RecentDriverDays = 90,
    [int]$RecentUserDays = 14,
    [string[]]$ScanDir = @(),
    # The whole walk's time budget, declared when spent (a gap, never silence).
    [int]$WalkBudgetSeconds = 300,
    [int]$Elevated = -1,
    # CI only: take the path a machine whose compiler is blocked takes.
    [switch]$NoReaderTest,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Continue'

function ConvertTo-LineText {
    param([string]$s, [int]$Max = 200)
    $t = (([string]$s) -replace '[\x00-\x1F\x7F]+', ' ').Trim()
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) + '...' }
    return $t
}

# PURE. $Unlisted: @{ Dir; Error; Own; Denied } for priority folders that
# could not be walked to, opened or listed. A standard-user token explains
# only a DENIAL outside this account's own folders (a deferral); anything
# else -- a network path, a link, a folder that stopped answering -- is a
# gap on any token. Returns @{ Lines; Gap; Deferred }.
function Get-HashCoverage {
    param($Unlisted = @(), [int]$SubErrors = 0, [string[]]$HashFailed = @(), [int]$Capped = 0, [bool]$IsElevated = $true, [string[]]$Changed = @(), [string[]]$Links = @(), [string[]]$NotEntered = @(),
          [string[]]$RefusedOwn = @(), [string[]]$RefusedOther = @(), [string[]]$OutOfTime = @(), [string[]]$DeniedFiles = @())
    $out = New-Object System.Collections.ArrayList
    $gapDirs = @(); $defDirs = @()
    foreach ($u in @($Unlisted)) { if ($null -eq $u) { continue }; if ((-not $IsElevated) -and (-not $u.Own) -and [bool]$u.Denied) { $defDirs += $u } else { $gapDirs += $u } }
    $hf = @($HashFailed | Where-Object { $_ })
    $parts = @()
    if ($gapDirs.Count) { $parts += ([string]$gapDirs.Count + ' folder(s) could not be listed: ' + ((@($gapDirs | ForEach-Object { (Get-ShortPath ([string]$_.Dir)) + ' (' + (ConvertTo-LineText ([string]$_.Error) 160) + ')' })) -join '; ')) }
    if ($hf.Count) { $parts += ([string]$hf.Count + ' file(s) could not be hashed: ' + ((@($hf | Select-Object -First 5 | ForEach-Object { ConvertTo-LineText $_ })) -join '; ') + $(if ($hf.Count -gt 5) { '; and ' + ($hf.Count - 5) + ' more' } else { '' })) }
    $ch = @($Changed | Where-Object { $_ })
    if ($ch.Count) { $parts += ([string]$ch.Count + ' item(s) changed between being listed and being opened, so they were not opened (a change made in that moment is how a payload is swapped past a check): ' + ((@($ch | Select-Object -First 5 | ForEach-Object { ConvertTo-LineText $_ })) -join '; ')) }
    $ne = @($NotEntered | Where-Object { $_ })
    if ($ne.Count) { $parts += ([string]$ne.Count + ' folder(s) not entered (its data is not on this disk, or it is a reparse point of a kind this check does not open or could not read): ' + ((@($ne | Select-Object -First 5 | ForEach-Object { Get-ShortPath $_ })) -join '; ')) }
    $ro = @($RefusedOwn | Where-Object { $_ })
    if ($ro.Count) { $parts += ([string]$ro.Count + ' subfolder(s) of this account''s own folders refused to list (the token does not explain that, and a deny there is how a payload hides): ' + ((@($ro | Select-Object -First 5 | ForEach-Object { Get-ShortPath $_ })) -join '; ')) }
    $oot = @($OutOfTime | Where-Object { $_ })
    if ($oot.Count) { $parts += ('the walk stopped at its time budget before it finished: ' + ((@($oot | Select-Object -First 5 | ForEach-Object { ConvertTo-LineText $_ })) -join '; ')) }
    $gap = ($parts.Count -gt 0)
    if ($gap) { [void]$out.Add(('[WARNING] File hash IOC match NOT performed in full -- ' + ($parts -join '; ') + ', so a known-bad file there would go unseen (T1105).')) }
    $def = 0
    $dfl = @($DeniedFiles | Where-Object { $_ })
    if ($dfl.Count) {
        [void]$out.Add(('[DEFERRED - ADMIN REQUIRED] ' + $dfl.Count + ' file(s) outside this account''s profile cannot be read from a standard-user token: ' + ((@($dfl | Select-Object -First 5 | ForEach-Object { Get-ShortPath $_ })) -join '; ') + ' -- re-run as administrator to hash them.'))
        $def = 1
    }
    if ($defDirs.Count) {
        [void]$out.Add(('[DEFERRED - ADMIN REQUIRED] ' + $defDirs.Count + ' priority folder(s) cannot be listed from a standard-user token: ' + ((@($defDirs | ForEach-Object { Get-ShortPath ([string]$_.Dir) })) -join '; ') + ' -- re-run as administrator to hash them.'))
        $def = 1
    }
    if ($SubErrors -gt 0) { [void]$out.Add(('[INFO] ' + $SubErrors + ' item(s) inside the priority folders could not be read as a file or folder; the rest were hashed.')) }
    $rx = @($RefusedOther | Where-Object { $_ })
    if ($rx.Count) { [void]$out.Add(('[INFO] ' + $rx.Count + ' subfolder(s) outside this account''s own folders could not be listed (Windows or another account protects them): ' + ((@($rx | Select-Object -First 5 | ForEach-Object { Get-ShortPath $_ })) -join '; '))) }
    $lk = @($Links | Where-Object { $_ })
    if ($lk.Count) { [void]$out.Add(('[INFO] ' + $lk.Count + ' folder link(s) inside the priority folders were NOT followed (a link can lead to another drive or to a server): ' + ((@($lk | Select-Object -First 5 | ForEach-Object { Get-ShortPath $_ })) -join '; '))) }
    if ($Capped -gt 0) { [void]$out.Add(('[INFO] ' + $Capped + ' more candidate file(s) were not hashed: the check stops at ' + $script:MaxFilesShown + ' files (-MaxFiles).')) }
    return @{ Lines = @($out.ToArray()); Gap = $gap; Deferred = $def }
}

$script:MaxFilesShown = $MaxFiles

# PURE. Is an exception of the named .NET type anywhere in the chain?
# (PowerShell wraps a .NET method's failure in MethodInvocationException.)
function Test-InChain {
    param($Exception, [string]$TypeName)
    $x = $Exception
    $depth = 0
    while ($null -ne $x -and $depth -lt 8) {
        if ($x.GetType().FullName -eq $TypeName) { return $true }
        $x = $x.InnerException
        $depth++
    }
    return $false
}

# PURE. Why a file could not be read: a sharing or lock violation (Win32
# 32/33 as an HRESULT) anywhere in the chain, a denial, or else the kind of
# the INNERMOST exception -- the wrapper PowerShell puts around every .NET
# method's failure names nothing.
function Get-HashFailWhy {
    param($Exception)
    $x = $Exception
    $last = $Exception
    $depth = 0
    while ($null -ne $x -and $depth -lt 8) {
        if ($x -is [System.UnauthorizedAccessException]) { return 'access denied' }
        $hr = 0
        try { $hr = [int]$x.HResult } catch {}
        if ($hr -eq -2147024864 -or $hr -eq -2147024863) { return 'in use by another process' }
        $last = $x
        $x = $x.InnerException
        $depth++
    }
    if ($null -ne $last) { return (ConvertTo-LineText ($last.GetType().Name) 60) }
    return 'unknown error'
}

# PURE. Text as the reader can see it: every character outside printable
# ASCII by its number, and trailing spaces too -- the line's own Trim() and
# the console's code page would otherwise drop or redraw exactly the
# character that hides a name (a trailing U+00A0 printed as nothing named
# the decoy, measured on #328's run).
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

# PURE. Each string once, compared by character code. Sort-Object -Unique
# compares by language rules, where a soft hyphen or a zero-width space
# weighs nothing: 'update.exe' and 'up<U+00AD>date.exe' collapsed into one and
# the other was never hashed. Order is kept.
function Get-UniqueOrdinal {
    param([string[]]$Items, [switch]$IgnoreCase)
    $cmp = [StringComparer]::Ordinal
    if ($IgnoreCase) { $cmp = [StringComparer]::OrdinalIgnoreCase }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ($cmp)
    foreach ($i in @($Items)) { if ($null -ne $i -and $seen.Add([string]$i)) { [string]$i } }
}

# PURE. Is the path inside one of the roots (each ending in a backslash)?
function Test-UnderRoots {
    param([string]$Path, [string[]]$Roots)
    $t = ([string]$Path).TrimEnd('\') + '\'
    foreach ($r in @($Roots)) { if ($r -and $t.StartsWith([string]$r, [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    return $false
}

# PURE. A path short enough for the gap line, keeping its file name: the
# reader needs to know WHICH file, and cutting from the end lost it.
function Get-ShortPath {
    param([string]$Path, [int]$Max = 130)
    $p = Get-ShownText $Path
    if ($p.Length -le $Max) { return $p }
    $leaf = $p.Substring($p.LastIndexOf('\', [StringComparison]::Ordinal) + 1)
    if ($leaf.Length -ge ($Max - 8)) { return ('...' + $leaf.Substring($leaf.Length - ($Max - 3))) }
    return ($p.Substring(0, $Max - $leaf.Length - 4) + '...\' + $leaf)
}

# PURE. One entry of the gap line: the file and, whole, why it was not hashed.
function Get-FailedEntry {
    param([string]$Path, [string]$Why)
    return ((Get-ShortPath $Path) + ' (' + (ConvertTo-LineText $Why 60) + ')')
}

# PURE. Whether a candidate is opened, decided from the listing, never by
# opening it. Default-deny: a reparse point is opened only when its tag is
# one of the few that are just a way of storing a LOCAL file -- CompactOS
# (WOF, 0x80000017), deduplication (0x80000013), and a cloud file kept on
# this device (0x9000x01A, with none of the recall bits). Refusing every
# reparse point would raise a false gap on every compressed driver; opening
# every tag but links would open a ProjFS placeholder (0x9000001C) or a
# storage-tiering tag that fetches its data over the network.
#   'link'    a symbolic link or a mount point (the name-surrogate bit): one
#             in TEMP can lead to a server, and the elevated audit would
#             offer it this account's credentials and break -readonly's
#             "no network connections";
#   'remote'  its data is not on this disk (offline, recall on open, recall
#             on data access: a cloud placeholder downloads when read);
#   'unknown' any other reparse point, or one whose tag could not be read;
#   'open'    a plain file, or one of the local storage tags above.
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

# PURE. Why a candidate was not opened, in the reader's words.
function Get-NotOpenedWhy {
    param([string]$Kind)
    if ($Kind -eq 'link') { return 'a link, not followed' }
    if ($Kind -eq 'remote') { return 'its data is not on this disk (a cloud placeholder), not downloaded' }
    return 'a reparse point of a kind this check does not open'
}

# The characters .NET Framework drops from the end of a path it is handed
# (its Path.TrimEndChars: tab and the other controls 0x09-0x0D, space,
# U+0085, U+00A0 no-break space) and the dot Windows drops. A folder whose
# name ends in one is listed by Windows but cannot be opened by that name
# from .NET -- and a no-break space needs no \\?\ to make. Built from code
# points: this source stays ASCII. A function, so lint_shared_copies pins the
# list itself in every tool that carries a copy (it pins functions only).
function Get-DroppedAtEnd {
    return [char[]]@([char]0x2E, [char]0x09, [char]0x0A, [char]0x0B, [char]0x0C, [char]0x0D, [char]0x20, [char]0x85, [char]0xA0)
}
$script:DroppedAtEnd = [char[]](Get-DroppedAtEnd)

# PURE. Does a name end in one of those characters?
function Test-TrailingDropped {
    param([string]$Name)
    if ($Name.Length -eq 0) { return $false }
    return ([Array]::IndexOf($script:DroppedAtEnd, $Name[$Name.Length - 1]) -ge 0)
}

# PURE. Is a name one Windows reads as a device?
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

# PURE. One file's hash, tried again where waiting can help. $Hash returns
# the lower-case SHA256, or @{ Changed = why } for an item that is not what
# its listing showed (never retried: the change is the finding), or throws;
# $Exists says whether the folder that listed the item still lists it;
# $Wait pauses (injected, so the self-test does not sleep). "In use" is
# tried again, and so is a first "access denied": Microsoft documents that
# answer for a file pending deletion (on build 26100, measured on #331's
# run, such a file opened and its folder no longer listed it -- POSIX delete
# semantics -- so there it is plain churn). Gone by then is churn. Every pause
# comes out of $Budget.Ms, which the whole walk shares, so files held open
# on purpose cannot stretch the audit. Returns @{ State = hashed | gone |
# changed | failed; Hash; Why; Tries }.
function Get-HashTry {
    param($Path, [scriptblock]$Hash, [scriptblock]$Exists, [scriptblock]$Wait, [hashtable]$Budget, [int]$Tries = 3, [int]$DelayMs = 400)
    $why = ''
    for ($i = 1; $i -le $Tries; $i++) {
        $got = $null
        try { $got = & $Hash $Path } catch { $why = Get-HashFailWhy $_.Exception }
        if ($null -ne $got) {
            if ($got -is [hashtable]) { return @{ State = 'changed'; Hash = ''; Why = [string]$got.Changed; Tries = $i } }
            return @{ State = 'hashed'; Hash = [string]$got; Why = ''; Tries = $i }
        }
        if (-not (& $Exists $Path)) { return @{ State = 'gone'; Hash = ''; Why = ''; Tries = $i } }
        $again = ($why -eq 'in use by another process') -or ($why -eq 'access denied' -and $i -eq 1)
        if (-not $again -or $i -ge $Tries -or $null -eq $Budget -or [int]$Budget.Ms -lt $DelayMs) {
            return @{ State = 'failed'; Hash = ''; Why = $why; Tries = $i }
        }
        $Budget.Ms = [int]$Budget.Ms - $DelayMs
        & $Wait $DelayMs
    }
    return @{ State = 'failed'; Hash = ''; Why = $why; Tries = $Tries }
}

# THE WALK BY FILE ID (2026-12-19). Every open 18k made was BY PATH -- the
# listing of each folder, each reparse-tag read, each hash read and the
# "still there?" probe -- and a path open re-walks every folder above the
# item and follows a link. A subfolder or file swapped for a link to
# \\host\share after its listing made this elevated audit connect to that
# host and offer it the auditor's credentials, and a lock held on what 18k
# opened told the attacker when to swap. Now a folder is listed through its
# own handle (FileIdExtdDirectoryInfo: each entry's attributes, reparse tag
# and 128-bit file ID come with its name), and every subfolder and file is
# opened BY THAT ID (OpenFileById, never following a reparse point): no path
# is looked up again below the root, so a swap after the listing leads
# nowhere. A name no longer matters to opening, so a folder named with a
# trailing dot or a device name (stash., NUL) is entered and its files
# hashed instead of being a gap. What it opens is checked against the
# handle it got: a folder or file that is a link, or not the kind of item it
# was listed as, is named (a gap) and never listed or hashed.

# PURE. An item's file ID as a comparable key: a 16-byte ID by its bytes, a
# pretend one as itself.
function Get-IdKey {
    param($Id)
    if ($Id -is [byte[]]) { return [BitConverter]::ToString($Id) }
    return [string]$Id
}

# PURE. A file's extension as Windows would run it, lower case by A-Z only:
# the characters .NET drops from the end of a name are dropped first, so
# 'payload.exe.' (made, and run, through \\?\) is still an .exe. Never
# [IO.Path]::GetExtension, which throws on characters a listing can return.
function Get-NameExt {
    param([string]$Name)
    $n = ([string]$Name).TrimEnd($script:DroppedAtEnd)
    $i = $n.LastIndexOf([char]46)
    if ($i -lt 0) { return '' }
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $n.Substring($i).ToCharArray()) {
        $c = [int]$ch
        if ($c -ge 65 -and $c -le 90) { [void]$sb.Append([char]($c + 32)) } else { [void]$sb.Append($ch) }
    }
    return $sb.ToString()
}

# PURE. Is the extension one of the list, by character code?
function Test-ExtIn {
    param([string]$Ext, [string[]]$List)
    foreach ($x in @($List)) { if ([string]::Equals([string]$x, $Ext, [StringComparison]::Ordinal)) { return $true } }
    return $false
}

# PURE. What a failed open says: @{ Missing; Denied; Why }. Missing only from
# the exception kinds that mean "not found"; a denial only from
# UnauthorizedAccessException; anything else is neither and says what it
# was (the innermost message).
function Get-OpenFailure {
    param($Exception)
    $x = $Exception
    $d = 0
    while ($null -ne $x -and $null -ne $x.InnerException -and $d -lt 8) { $x = $x.InnerException; $d++ }
    $why = ''
    if ($null -ne $x) { $why = ConvertTo-LineText ([string]$x.Message) 160 }
    if ((Test-InChain $Exception 'System.IO.FileNotFoundException') -or (Test-InChain $Exception 'System.IO.DirectoryNotFoundException')) { return @{ Missing = $true; Denied = $false; Why = $why } }
    if (Test-InChain $Exception 'System.UnauthorizedAccessException') { return @{ Missing = $false; Denied = $true; Why = $why } }
    return @{ Missing = $false; Denied = $false; Why = $why }
}

# PURE. Is the handle that was opened the kind of item the walk wanted, of a
# kind this check opens? '' when it is, otherwise why not. Decided on what
# the HANDLE says, never on the listing alone: CompactOS hides its reparse
# point from a listing (measured, #328), so a storage tag appearing on the
# handle is not a change -- a link, a remote file or another kind is.
function Get-HandleChange {
    param([long]$NowAttr, $NowTag, [bool]$WantDir)
    $isDir = (($NowAttr -band 0x10) -ne 0)
    if ($isDir -ne $WantDir) { return 'it is not the kind of item it was listed as' }
    $tg = $null
    if (($NowAttr -band 0x400) -ne 0) { $tg = $NowTag }
    $k = Get-OpenKind -Attributes $NowAttr -Tag $tg
    if ($k -eq 'link') { return 'it is a link now' }
    if ($k -ne 'open') { return 'it is a reparse point this check does not open now' }
    return ''
}

# PURE. Is the item with this ID still in the folder that listed it? Asked
# through a handle -- the root's own, or the folder opened by its ID --
# never by path. $true when it is, $false when the folder answers without
# it, $null when the folder cannot be asked (counts as still there: a gap,
# never churn).
function Test-IdListed {
    param($Hint, $RootH, $ParentId, $Id, [scriptblock]$OpenDir, [scriptblock]$List, [scriptblock]$Close)
    $h = $RootH
    $opened = $false
    if ($null -ne $ParentId) {
        try { $od = & $OpenDir $Hint $ParentId } catch { return $null }
        $h = $od.H
        $opened = $true
        if (Get-HandleChange -NowAttr ([long]$od.Attr) -NowTag $od.Tag -WantDir $true) { & $Close $h; return $null }
    }
    try {
        $want = Get-IdKey $Id
        foreach ($e in @(& $List $h)) { if ([string]::Equals((Get-IdKey $e.Id), $want, [StringComparison]::Ordinal)) { return $true } }
        return $false
    } catch { return $null }
    finally { if ($opened) { & $Close $h } }
}

# PURE. The walk. Its doors:
#   $OpenRoot { param($path) }       @{ H; Attr; Tag; Serial }, or throws
#   $List     { param($h) }          entries @{ Name; Attr; Tag; Id; Size;
#                                    WriteUtc }, or throws
#   $OpenDir  { param($hint, $id) }  @{ H; Attr; Tag; Id } (never following a
#                                    reparse point), or throws
#   $Close    { param($h) }
#   $Keep     { param($entry) }      is this file a candidate
# Returns @{ Files; Unopened; Links; NotEntered; Refused; Changed;
# SubErrors; RootFailed; RootWhy; RootDenied; RootMissing; OutOfTime;
# Pending; Hint; Serial }. The ROOT handle stays open (it is the volume hint
# every later open goes through): the caller closes $Result.Hint.
function Invoke-HashWalk {
    param([string]$Root, [scriptblock]$OpenRoot, [scriptblock]$List, [scriptblock]$OpenDir, [scriptblock]$Close, [scriptblock]$Keep,
          [scriptblock]$OutOfTime = $null, [switch]$NoDescent, [scriptblock]$Wait = $null, [hashtable]$Budget = $null, [scriptblock]$WorthRetry = $null)
    $r = @{ Files = (New-Object System.Collections.ArrayList); Unopened = (New-Object System.Collections.ArrayList); Links = (New-Object System.Collections.ArrayList)
            NotEntered = (New-Object System.Collections.ArrayList); Refused = (New-Object System.Collections.ArrayList); Changed = (New-Object System.Collections.ArrayList)
            SubErrors = 0; RootFailed = $false; RootWhy = ''; RootDenied = $false; RootMissing = $false; OutOfTime = $false; Pending = 0; Hint = $null; Serial = 0 }
    $ro = $null
    try { $ro = & $OpenRoot $Root }
    catch {
        $f = Get-OpenFailure $_.Exception
        $r.RootFailed = $true; $r.RootMissing = [bool]$f.Missing; $r.RootDenied = [bool]$f.Denied; $r.RootWhy = [string]$f.Why
        return $r
    }
    # The walk saw a plain folder a moment ago; a root handle that is a link
    # now is never listed.
    if (Get-HandleChange -NowAttr ([long]$ro.Attr) -NowTag $ro.Tag -WantDir $true) {
        & $Close $ro.H
        $r.RootFailed = $true
        $r.RootWhy = 'it was a plain folder when its path was walked and is not one now (' + (Get-HandleChange -NowAttr ([long]$ro.Attr) -NowTag $ro.Tag -WantDir $true) + ')'
        return $r
    }
    $r.Hint = $ro.H
    $r.Serial = $ro.Serial
    $stack = New-Object System.Collections.Stack
    $stack.Push(@{ Path = $Root; Id = $null; ParentId = $null; IsRoot = $true })
    while ($stack.Count -gt 0) {
        # The budget is checked before each folder: what is left is counted.
        if ($null -ne $OutOfTime -and (& $OutOfTime)) { $r.OutOfTime = $true; $r.Pending = $stack.Count; break }
        $f = $stack.Pop()
        $h = $ro.H
        if (-not $f.IsRoot) {
            $od = $null
            $fail = $null
            try { $od = & $OpenDir $r.Hint $f.Id } catch { $fail = Get-OpenFailure $_.Exception }
            if ($null -ne $fail) {
                # Gone since it was listed is churn -- decided by the folder
                # that listed it, asked again by its handle, never by the
                # error's wording.
                $still = Test-IdListed -Hint $r.Hint -RootH $ro.H -ParentId $f.ParentId -Id $f.Id -OpenDir $OpenDir -List $List -Close $Close
                if ($still -eq $false) { continue }
                # A folder pending deletion answers "access denied" while its
                # folder still lists it: one more try after a pause, then the
                # folder is asked again. Still denied and still listed is
                # named. Only where the refusal would be a gap ($WorthRetry:
                # this account's own folders; elsewhere it is named context
                # either way), and out of the WALK's own budget -- never the
                # one the hashing needs for a file being written.
                if ($fail.Denied -and $null -ne $Wait -and $null -ne $Budget -and [int]$Budget.Ms -ge 400 -and ($null -eq $WorthRetry -or (& $WorthRetry ([string]$f.Path)))) {
                    $Budget.Ms = [int]$Budget.Ms - 400
                    & $Wait 400
                    $fail = $null
                    try { $od = & $OpenDir $r.Hint $f.Id } catch { $fail = Get-OpenFailure $_.Exception }
                    if ($null -ne $fail -and (Test-IdListed -Hint $r.Hint -RootH $ro.H -ParentId $f.ParentId -Id $f.Id -OpenDir $OpenDir -List $List -Close $Close) -eq $false) { continue }
                }
                if ($null -ne $fail) { [void]$r.Refused.Add($f.Path); continue }
            }
            $chg = Get-HandleChange -NowAttr ([long]$od.Attr) -NowTag $od.Tag -WantDir $true
            if ($chg) { & $Close $od.H; [void]$r.Changed.Add(((Get-ShortPath $f.Path) + ' (' + $chg + ')')); continue }
            $h = $od.H
        }
        try {
            $entries = $null
            try { $entries = @(& $List $h) }
            catch {
                $lf = Get-OpenFailure $_.Exception
                if ($f.IsRoot) {
                    # The caller keeps no walk whose root failed: its handle is
                    # closed here. A FAT or exFAT drive has no file IDs and
                    # cannot be listed this way; nothing is opened by path.
                    & $Close $ro.H
                    $r.Hint = $null
                    $r.RootFailed = $true; $r.RootDenied = [bool]$lf.Denied
                    $r.RootWhy = 'it could not be listed through its handle (' + [string]$lf.Why + ')'
                    if ([string]$lf.Why -match '\(error (1|50|87)\)\z') { $r.RootWhy = $r.RootWhy + '; a FAT or exFAT drive has no file IDs, and this check opens nothing by path' }
                }
                else { [void]$r.Refused.Add($f.Path) }
                continue
            }
            foreach ($e in $entries) {
                if ($null -eq $e) { continue }
                try {
                    $fp = ([string]$f.Path).TrimEnd('\') + '\' + [string]$e.Name
                    $attr = [long]$e.Attr
                    $tg = $null
                    if (($attr -band 0x400) -ne 0 -and $null -ne $e.Tag -and [long]$e.Tag -ge 0) { $tg = $e.Tag }
                    $k = Get-OpenKind -Attributes $attr -Tag $tg
                    if (($attr -band 0x10) -ne 0) {
                        if ($NoDescent) { continue }
                        # Decided like a file: a link is not followed, and a
                        # reparse folder whose data is not here, or of a kind
                        # this check does not open, is not entered.
                        if ($k -eq 'link') { [void]$r.Links.Add($fp); continue }
                        if ($k -ne 'open') { [void]$r.NotEntered.Add($fp); continue }
                        $stack.Push(@{ Path = $fp; Id = $e.Id; ParentId = $f.Id; IsRoot = $false })
                    } elseif (& $Keep $e) {
                        if ($k -ne 'open') { [void]$r.Unopened.Add(@{ Path = $fp; Why = (Get-NotOpenedWhy $k) }); continue }
                        [void]$r.Files.Add(@{ Path = $fp; Id = $e.Id; ParentId = $f.Id })
                    }
                } catch { $r.SubErrors++ }
            }
        } finally { if (-not $f.IsRoot) { & $Close $h } }
    }
    return $r
}

# PURE. One candidate's hash, by its file ID. Opened without following a
# reparse point (full sharing: a file another process is writing, letting
# others read, is still hashed), and checked on the HANDLE: a folder, a link
# or a kind this check does not open now is @{ Changed = why }, never read.
# A plain file is hashed through that handle.
# A file whose handle shows a storage reparse point (deduplication, a cloud
# file kept here) holds its data behind it, and an open that follows a
# reparse point follows a symbolic link to a share too (measured on #331's
# run). So the window is held shut as far as a share mode can: the file is
# opened again, not following, sharing READ only -- while that handle is
# held nobody can open it to WRITE (measured on #332's run: refused; a
# rename was allowed on build 26100, which changes neither the file's ID
# nor its data, and every open here is by ID) -- and only then
# opened following its reparse point. That second handle must be the same
# file on the same volume, and after the hash the held handle must still
# show the reparse point that was checked, or the hash is not used. Not
# closed, and said: a reparse point set through a handle holding only
# FILE_WRITE_ATTRIBUTES, which no share mode stops (making a FILE a symbolic
# link also needs symlink rights).
#   $OpenFile  { param($hint, $id, $follow, $shareReadOnly) } @{ H; Attr; Tag;
#              Id; Serial }, or throws
#   $HashOpen  { param($h) }  the lower-case SHA256 (closes the handle)
#   $HandleNow { param($h) }  @{ Attr; Tag } a held handle shows now
#   $Close     { param($h) }
function Get-ItemHash {
    param($Item, $Hint, [scriptblock]$OpenFile, [scriptblock]$HashOpen, [scriptblock]$Close, [scriptblock]$HandleNow)
    $o = & $OpenFile $Hint $Item.Id $false $false
    $why = Get-HandleChange -NowAttr ([long]$o.Attr) -NowTag $o.Tag -WantDir $false
    if ($why) { & $Close $o.H; return @{ Changed = $why } }
    if ((([long]$o.Attr) -band 0x400) -eq 0) { return [string](& $HashOpen $o.H) }
    & $Close $o.H
    $held = & $OpenFile $Hint $Item.Id $false $true
    try {
        $whyH = Get-HandleChange -NowAttr ([long]$held.Attr) -NowTag $held.Tag -WantDir $false
        if ($whyH -or (([long]$held.Attr) -band 0x400) -eq 0) { return @{ Changed = $(if ($whyH) { $whyH } else { 'its reparse point is gone since it was opened' }) } }
        $o2 = & $OpenFile $Hint $Item.Id $true $false
        if (-not [string]::Equals((Get-IdKey $o2.Id), (Get-IdKey $Item.Id), [StringComparison]::Ordinal) -or [long]$o2.Serial -ne [long]$held.Serial) { & $Close $o2.H; return @{ Changed = 'opening it through its reparse point led to another file' } }
        $why2 = Get-HandleChange -NowAttr ([long]$o2.Attr) -NowTag $o2.Tag -WantDir $false
        if ($why2) { & $Close $o2.H; return @{ Changed = $why2 } }
        $hx = [string](& $HashOpen $o2.H)
        $now = & $HandleNow $held.H
        if ((Get-HandleChange -NowAttr ([long]$now.Attr) -NowTag $now.Tag -WantDir $false) -or $null -eq $now.Tag -or $null -eq $held.Tag -or ((([long]$now.Tag) -band 4294967295) -ne (([long]$held.Tag) -band 4294967295))) { return @{ Changed = 'its reparse point changed while it was read' } }
        return $hx
    } finally { & $Close $held.H }
}

# PURE. This account's own folders, as written AND as the walk names them
# ($WalkTo: the walked path of a folder, or ''): every path the walk
# reports is a walked one -- a profile a junction relocates to D:\ is walked
# under D:\ -- and "whose folder is it" decides whether a refusal is a gap or
# context, and a denied file a gap or a deferral. Each ends in a backslash.
function Get-OwnRoots {
    param([string[]]$Dirs, [scriptblock]$WalkTo)
    $out = New-Object System.Collections.ArrayList
    foreach ($d in @($Dirs)) {
        if (-not $d) { continue }
        [void]$out.Add(([string]$d).TrimEnd('\') + '\')
        $wp = ''
        try { $wp = [string](& $WalkTo ([string]$d).TrimEnd('\')) } catch { $wp = '' }
        if ($wp) { [void]$out.Add($wp.TrimEnd('\') + '\') }
    }
    return $out.ToArray()
}

# PURE. The candidates of one walk not already taken, each once by its
# volume and file ID (TEMP and its 8.3 form, or a hard link, are one file),
# in the order the walk found them. $Seen is shared across walks.
function Get-NewCandidates {
    param($Walk, $Seen)
    foreach ($fi in @($Walk.Files)) {
        if ($Seen.Add(([string]$Walk.Serial + ':' + (Get-IdKey $fi.Id)))) { @{ Path = $fi.Path; Id = $fi.Id; ParentId = $fi.ParentId; Hint = $Walk.Hint } }
    }
}


# The walk's one door to the disk, compiled once. Win32 on Windows 8 and
# later, every call documented (Microsoft Learn): a folder is listed through
# its own handle (GetFileInformationByHandleEx, FileIdExtdDirectoryInfo),
# and every item is opened by the file ID its listing gave (OpenFileById,
# FILE_FLAG_OPEN_REPARSE_POINT unless told to follow), so no path below a
# root is ever looked up again. Failures come back as the exception kinds
# Get-HashFailWhy and Get-OpenFailure read: not found, access denied, and an
# IOException carrying the Win32 code as its HRESULT (32 and 33 are "in
# use"). If it cannot be compiled, 18k is NOT performed and says so: it never
# falls back to opening by path.
$script:idWalkReady = $false
$script:idWalkError = ''
function Initialize-IdWalk {
    if ($script:idWalkReady) { return $true }
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { $script:idWalkError = 'not Windows'; return $false }
    try {
        if (-not ('DozeSec.IdWalk' -as [type])) {
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.IO;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
namespace DozeSec {
    public sealed class IdEntry {
        public string Name; public long Attr; public long Tag; public byte[] Id; public long Size; public DateTime WriteUtc;
    }
    public sealed class IdOpen : IDisposable {
        public SafeFileHandle Handle; public long Attr; public long Tag; public long Serial; public byte[] Id;
        public void Dispose() { if (Handle != null) { Handle.Dispose(); } }
    }
    public static class IdWalk {
        [StructLayout(LayoutKind.Sequential)]
        struct HANDLE_INFO { public uint attrs; public System.Runtime.InteropServices.ComTypes.FILETIME c, a, w; public uint serial, sizeHigh, sizeLow, links, idHigh, idLow; }
        [StructLayout(LayoutKind.Sequential)]
        struct ID_DESC { public uint size; public int type; public ulong lo; public ulong hi; }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct FIND_DATA {
            public uint attrs;
            public System.Runtime.InteropServices.ComTypes.FILETIME c, a, w;
            public uint sizeHigh, sizeLow, r0, r1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string name;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string alt;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern SafeFileHandle OpenFileById(SafeFileHandle hint, ref ID_DESC id, uint access, uint share, IntPtr sa, uint flags);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetFileInformationByHandle(SafeFileHandle h, out HANDLE_INFO info);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetFileInformationByHandleEx(SafeFileHandle h, int cls, IntPtr buf, uint size);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr FindFirstFileW(string name, out FIND_DATA data);
        [DllImport("kernel32.dll")]
        static extern bool FindClose(IntPtr h);
        const uint LIST_DIR = 0x1, READ_ATTR = 0x80, SYNC = 0x100000, GENERIC_READ = 0x80000000, SHARE_ALL = 7;
        const uint BACKUP = 0x02000000, OPEN_RP = 0x00200000, SEQ = 0x08000000, NO_RECALL = 0x00100000;
        static Exception Fail(int code, string what) {
            string msg = what + ": " + new System.ComponentModel.Win32Exception(code).Message + " (error " + code + ")";
            if (code == 5) { return new UnauthorizedAccessException(msg); }
            if (code == 2 || code == 3) { return new FileNotFoundException(msg); }
            return new IOException(msg, unchecked((int)0x80070000) | code);
        }
        static DateTime When(long ft) {
            if (ft <= 0) { return DateTime.MinValue; }
            try { return DateTime.FromFileTimeUtc(ft); } catch (ArgumentOutOfRangeException) { return DateTime.MaxValue; }
        }
        static IdOpen Describe(SafeFileHandle h, string what) {
            HANDLE_INFO fi;
            if (!GetFileInformationByHandle(h, out fi)) { int e = Marshal.GetLastWin32Error(); h.Dispose(); throw Fail(e, what + ": its attributes could not be read"); }
            IdOpen o = new IdOpen();
            o.Handle = h; o.Attr = fi.attrs; o.Serial = fi.serial; o.Tag = 0;
            IntPtr b = Marshal.AllocHGlobal(24);
            try {
                if ((fi.attrs & 0x400) != 0) { o.Tag = GetFileInformationByHandleEx(h, 9, b, 8) ? (long)(uint)Marshal.ReadInt32(b, 4) : -1; }
                if (GetFileInformationByHandleEx(h, 0x12, b, 24)) { o.Id = new byte[16]; Marshal.Copy(new IntPtr(b.ToInt64() + 8), o.Id, 0, 16); }
            } finally { Marshal.FreeHGlobal(b); }
            return o;
        }
        static ID_DESC Desc(byte[] id) {
            if (id == null || id.Length != 16) { throw new ArgumentException("a file ID is 16 bytes"); }
            ID_DESC d = new ID_DESC(); d.size = 24; d.type = 2; d.lo = BitConverter.ToUInt64(id, 0); d.hi = BitConverter.ToUInt64(id, 8);
            return d;
        }
        public static IdOpen OpenRoot(string path) {
            SafeFileHandle h = CreateFileW(path, LIST_DIR | READ_ATTR | SYNC, SHARE_ALL, IntPtr.Zero, 3, BACKUP | OPEN_RP, IntPtr.Zero);
            if (h.IsInvalid) { throw Fail(Marshal.GetLastWin32Error(), "it could not be opened"); }
            return Describe(h, "it");
        }
        public static IdOpen OpenDir(SafeFileHandle hint, byte[] id) {
            ID_DESC d = Desc(id);
            SafeFileHandle h = OpenFileById(hint, ref d, LIST_DIR | READ_ATTR | SYNC, SHARE_ALL, IntPtr.Zero, BACKUP | OPEN_RP);
            if (h.IsInvalid) { throw Fail(Marshal.GetLastWin32Error(), "it could not be opened by its file ID"); }
            return Describe(h, "it");
        }
        // shareReadOnly: while this handle is held nobody can open the file
        // to write it (measured: refused; a rename was allowed on 26100),
        // and an open writer makes this open fail (in use).
        public static IdOpen OpenFile(SafeFileHandle hint, byte[] id, bool follow, bool shareReadOnly) {
            ID_DESC d = Desc(id);
            SafeFileHandle h = OpenFileById(hint, ref d, GENERIC_READ | READ_ATTR | SYNC, shareReadOnly ? 1u : SHARE_ALL, IntPtr.Zero, follow ? (SEQ | NO_RECALL) : (SEQ | OPEN_RP));
            if (h.IsInvalid) { throw Fail(Marshal.GetLastWin32Error(), "it could not be opened by its file ID"); }
            return Describe(h, "it");
        }
        // What a held handle says NOW: its attributes and reparse tag.
        public static IdOpen Now(IdOpen o) {
            HANDLE_INFO fi;
            if (!GetFileInformationByHandle(o.Handle, out fi)) { throw Fail(Marshal.GetLastWin32Error(), "its attributes could not be read again"); }
            IdOpen n = new IdOpen();
            n.Attr = fi.attrs; n.Serial = fi.serial; n.Tag = 0;
            IntPtr b = Marshal.AllocHGlobal(8);
            try { if ((fi.attrs & 0x400) != 0) { n.Tag = GetFileInformationByHandleEx(o.Handle, 9, b, 8) ? (long)(uint)Marshal.ReadInt32(b, 4) : -1; } }
            finally { Marshal.FreeHGlobal(b); }
            return n;
        }
        public static List<IdEntry> List(SafeFileHandle dir) {
            List<IdEntry> all = new List<IdEntry>();
            const int size = 65536;
            IntPtr buf = Marshal.AllocHGlobal(size);
            try {
                bool first = true;
                while (true) {
                    if (!GetFileInformationByHandleEx(dir, first ? 0x14 : 0x13, buf, (uint)size)) {
                        int e = Marshal.GetLastWin32Error();
                        if (e == 18) { break; }
                        throw Fail(e, "it could not be listed through its handle");
                    }
                    first = false;
                    long off = 0;
                    while (true) {
                        IntPtr p = new IntPtr(buf.ToInt64() + off);
                        int next = Marshal.ReadInt32(p, 0);
                        int nameLen = Marshal.ReadInt32(p, 60);
                        string name = Marshal.PtrToStringUni(new IntPtr(p.ToInt64() + 88), nameLen / 2);
                        if (name != "." && name != "..") {
                            IdEntry x = new IdEntry();
                            x.Name = name;
                            x.Attr = (long)(uint)Marshal.ReadInt32(p, 56);
                            x.Tag = ((x.Attr & 0x400) != 0) ? (long)(uint)Marshal.ReadInt32(p, 68) : 0;
                            x.Id = new byte[16];
                            Marshal.Copy(new IntPtr(p.ToInt64() + 72), x.Id, 0, 16);
                            x.Size = Marshal.ReadInt64(p, 40);
                            x.WriteUtc = When(Marshal.ReadInt64(p, 24));
                            all.Add(x);
                        }
                        if (next == 0) { break; }
                        off += next;
                    }
                }
            } finally { Marshal.FreeHGlobal(buf); }
            return all;
        }
        // The hash of what the handle reads, unchanged while it was read
        // (size and write time asked of the handle before and after): a file
        // being written is no file that exists, and counts as in use. The
        // algorithm is handed in (HashAlgorithm is in mscorlib; the FIPS-safe
        // SHA256CryptoServiceProvider is in System.Core, which Add-Type on
        // Windows PowerShell 5.1 is documented not to reference by default).
        // Closes the handle.
        public static string Hash(IdOpen o, HashAlgorithm alg) {
            HANDLE_INFO before, after;
            if (!GetFileInformationByHandle(o.Handle, out before)) { int e = Marshal.GetLastWin32Error(); o.Dispose(); throw Fail(e, "its size could not be read"); }
            byte[] d;
            bool same;
            using (FileStream fs = new FileStream(o.Handle, FileAccess.Read, 65536, false)) {
                d = alg.ComputeHash(fs);
                same = GetFileInformationByHandle(o.Handle, out after) && before.sizeHigh == after.sizeHigh && before.sizeLow == after.sizeLow && before.w.dwLowDateTime == after.w.dwLowDateTime && before.w.dwHighDateTime == after.w.dwHighDateTime;
            }
            o.Dispose();
            if (!same) { throw new IOException("the file changed while it was read", unchecked((int)0x80070020)); }
            return BitConverter.ToString(d).Replace("-", "").ToLowerInvariant();
        }
        // A step's name as the disk stores it (FindFirstFileW lists the
        // folder above and never opens the step), for the root walk.
        public static string DiskName(string path, out int error) {
            FIND_DATA d;
            IntPtr h = FindFirstFileW(path, out d);
            if (h == new IntPtr(-1)) { error = Marshal.GetLastWin32Error(); return null; }
            FindClose(h);
            error = 0;
            return d.name;
        }
    }
}
'@
        }
        $script:idWalkReady = $true
    } catch {
        $x = $_.Exception
        while ($null -ne $x.InnerException) { $x = $x.InnerException }
        $script:idWalkError = ConvertTo-LineText ([string]$x.Message) 200
    }
    return $script:idWalkReady
}

# The doors. A handle travels as the compiled IdOpen (its .Handle is what
# Win32 takes); a tag Windows could not give is $null (a kind this check
# does not open).
function Get-ExtPath { param([string]$p) if ($p.StartsWith('\\')) { return $p }; return ('\\?\' + $p) }
function ConvertTo-OpenAnswer {
    param($o)
    $tg = $null
    if ((([long]$o.Attr) -band 0x400) -ne 0 -and [long]$o.Tag -ge 0) { $tg = [long]$o.Tag }
    return @{ H = $o; Attr = [long]$o.Attr; Tag = $tg; Serial = [long]$o.Serial; Id = $o.Id }
}
$script:OpenRootLive = { param([string]$p) ConvertTo-OpenAnswer ([DozeSec.IdWalk]::OpenRoot((Get-ExtPath $p))) }
$script:ListLive = { param($h) [DozeSec.IdWalk]::List($h.Handle) }
$script:OpenDirLive = { param($hint, $id) ConvertTo-OpenAnswer ([DozeSec.IdWalk]::OpenDir($hint.Handle, [byte[]]$id)) }
$script:OpenFileLive = { param($hint, $id, [bool]$follow, [bool]$shareReadOnly) ConvertTo-OpenAnswer ([DozeSec.IdWalk]::OpenFile($hint.Handle, [byte[]]$id, $follow, $shareReadOnly)) }
$script:HandleNowLive = { param($h) $n = [DozeSec.IdWalk]::Now($h); $tg = $null; if ((([long]$n.Attr) -band 0x400) -ne 0 -and [long]$n.Tag -ge 0) { $tg = [long]$n.Tag }; @{ Attr = [long]$n.Attr; Tag = $tg } }
# SHA256CryptoServiceProvider works where a FIPS policy refuses the managed
# class; PowerShell has System.Core loaded, so it is made here.
$script:HashOpenLive = {
    param($h)
    try { $alg = New-Object System.Security.Cryptography.SHA256CryptoServiceProvider } catch { & $script:CloseLive $h; throw }
    try { [DozeSec.IdWalk]::Hash($h, $alg) } finally { $alg.Dispose() }
}
$script:CloseLive = { param($h) if ($null -ne $h) { try { $h.Dispose() } catch { } } }
# The root walk's doors (Get-FolderRefusal), as the dump search has them.
# GetAttributes reports a link itself, never what it leads to.
$script:DriveKindLive = { param([string]$l) try { [string](New-Object System.IO.DriveInfo ($l + ':\')).DriveType } catch { '' } }
$script:AttrLive = {
    param([string]$p)
    $v = 0
    try { $v = [long][IO.File]::GetAttributes((Get-ExtPath $p)) }
    catch {
        $f = Get-OpenFailure $_.Exception
        if ($f.Missing) { return @{ Missing = $true } }
        return @{ Ok = $false; Denied = [bool]$f.Denied; Why = [string]$f.Why }
    }
    $err = 0
    $name = $null
    try { $name = [DozeSec.IdWalk]::DiskName((Get-ExtPath $p), [ref]$err) } catch { $name = $null }
    if (-not $name) {
        if ($err -eq 5) { return @{ Ok = $false; Denied = $true; Why = 'its name on disk could not be read (access denied)' } }
        return @{ Ok = $false; Denied = $false; Why = ('its name on disk could not be read (error ' + $err + ')') }
    }
    return @{ Ok = $true; Value = $v; Name = [string]$name }
}
$script:LinkTargetLive = {
    param([string]$p)
    $li = Get-Item -LiteralPath $p -Force -ErrorAction Stop
    @(@($li.Target) | Where-Object { $_ }) | Select-Object -First 1
}

if ($SelfTest) {
    $fails = 0
    function T { param([string]$N, [bool]$Ok, [string]$Got)
        if ($Ok) { Write-Output "[OK]   $N" } else { Write-Output "[FAIL] $N$(if ($Got) { ": $Got" })"; $script:fails++ }
    }
    $c = Get-HashCoverage
    T 'every folder listed and every file hashed: nothing to say' ((-not $c.Gap) -and $c.Lines.Count -eq 0) ($c.Lines -join ' | ')
    $c = Get-HashCoverage -HashFailed @('C:\Users\me\Downloads\a.exe')
    T 'a file that could not be hashed is named and raised (the defect: catch { continue })' ($c.Gap -and ($c.Lines -join ' ') -match '^\[WARNING\] File hash IOC match NOT performed in full -- 1 file\(s\) could not be hashed: C:\\Users') ($c.Lines -join ' | ')
    $c = Get-HashCoverage -Unlisted @(@{ Dir = 'C:\Users\me\Downloads'; Error = 'UnauthorizedAccessException'; Own = $true; Denied = $true }) -IsElevated $false
    T 'the user''s own Downloads refusing to list is a gap on any token' ($c.Gap -and $c.Deferred -eq 0) ($c.Lines -join ' | ')
    $c = Get-HashCoverage -Unlisted @(@{ Dir = 'C:\Windows\Temp'; Error = 'UnauthorizedAccessException'; Own = $false; Denied = $true }) -IsElevated $false
    T 'a standard user refused C:\Windows\Temp: a counted deferral, never a row' ((-not $c.Gap) -and $c.Deferred -eq 1) ($c.Lines -join ' | ')
    $c = Get-HashCoverage -Unlisted @(@{ Dir = 'C:\Windows\Temp'; Error = 'denied'; Own = $false; Denied = $true }) -IsElevated $true
    T 'an administrator refused a priority folder: a gap' ($c.Gap) ($c.Lines -join ' | ')
    $c = Get-HashCoverage -Unlisted @(@{ Dir = 'C:\Windows\Temp'; Error = 'it has a link on its path (C:\Windows\Temp leads to \\192.0.2.1\s)'; Own = $false; Denied = $false }) -IsElevated $false
    T 'a priority folder refused for anything but a denial is a gap on a standard-user token too: the token does not explain a link to a share' ($c.Gap -and $c.Deferred -eq 0 -and ($c.Lines -join ' ') -match 'could not be listed: C:\\Windows\\Temp \(it has a link on its path') ($c.Lines -join ' | ')
    $c = Get-HashCoverage -SubErrors 4 -Capped 12
    T 'unreadable items and the cap are declared as context, not raised' ((-not $c.Gap) -and ($c.Lines -join ' ') -match '4 item\(s\)' -and ($c.Lines -join ' ') -match '12 more candidate file') ($c.Lines -join ' | ')

    # A file being written while it is hashed (Get-HashTry). The doubles count
    # their calls; a sharing violation is an IOException carrying HRESULT
    # 0x80070020, as Windows raises it, and a .NET failure reaches PowerShell
    # wrapped, as the real reader's would.
    $script:hCalls = 0; $script:waits = 0
    $inUse = { throw (New-Object System.IO.IOException('The process cannot access the file because it is being used by another process.', -2147024864)) }
    $noWait = { param($ms) $script:waits++ }
    $there = { param($p) $true }
    $b = @{ Ms = 10000 }
    $r = Get-HashTry -Path 'C:\T\a.ps1' -Hash { param($p) $script:hCalls++; if ($script:hCalls -lt 2) { & $inUse }; 'abc' } -Exists $there -Wait $noWait -Budget $b
    T 'a file in use on the first try and readable on the second is hashed, not a gap' ($r.State -eq 'hashed' -and $r.Hash -eq 'abc' -and $script:hCalls -eq 2 -and $script:waits -eq 1 -and $b.Ms -eq 9600) ("$($r.State) calls=$($script:hCalls) waits=$($script:waits) budget=$($b.Ms)")
    $script:hCalls = 0; $script:waits = 0
    $r = Get-HashTry -Path 'C:\T\b.ps1' -Hash { param($p) $script:hCalls++; & $inUse } -Exists { param($p) $false } -Wait $noWait -Budget @{ Ms = 10000 }
    T 'a file in use and then gone is churn, not a gap' ($r.State -eq 'gone' -and $script:hCalls -eq 1 -and $script:waits -eq 0) ("$($r.State) calls=$($script:hCalls)")
    $script:hCalls = 0; $script:waits = 0
    $r = Get-HashTry -Path 'C:\T\c.dll' -Hash { param($p) $script:hCalls++; & $inUse } -Exists $there -Wait $noWait -Budget @{ Ms = 10000 }
    T 'a file still in use after three tries is a gap that says so' ($r.State -eq 'failed' -and $r.Why -eq 'in use by another process' -and $script:hCalls -eq 3 -and $script:waits -eq 2) ("$($r.State) why=$($r.Why) calls=$($script:hCalls) waits=$($script:waits)")
    $script:hCalls = 0; $script:waits = 0
    $r = Get-HashTry -Path 'C:\T\c2.dll' -Hash { param($p) $script:hCalls++; & $inUse } -Exists $there -Wait $noWait -Budget @{ Ms = 300 }
    T 'once the shared retry budget is spent, a file in use is raised at once' ($r.State -eq 'failed' -and $script:hCalls -eq 1 -and $script:waits -eq 0) ("$($r.State) calls=$($script:hCalls) waits=$($script:waits)")
    $script:hCalls = 0; $script:waits = 0
    $r = Get-HashTry -Path 'C:\T\d.exe' -Hash { param($p) $script:hCalls++; throw (New-Object System.Management.Automation.RuntimeException('wrapped', (New-Object System.UnauthorizedAccessException('denied')))) } -Exists $there -Wait $noWait -Budget @{ Ms = 10000 }
    T 'a file this account may not read is tried once more (Microsoft documents that answer for a file pending deletion), then a gap that says access denied' ($r.State -eq 'failed' -and $r.Why -eq 'access denied' -and $script:hCalls -eq 2 -and $script:waits -eq 1) ("$($r.State) why=$($r.Why) calls=$($script:hCalls) waits=$($script:waits)")
    $script:hCalls = 0; $script:waits = 0; $script:listedAsks = 0
    $r = Get-HashTry -Path 'C:\T\d2.exe' -Hash { param($p) $script:hCalls++; throw (New-Object System.UnauthorizedAccessException('denied')) } -Exists { param($p) $script:listedAsks++; $script:listedAsks -lt 2 } -Wait $noWait -Budget @{ Ms = 10000 }
    T 'a file denied and then gone from its folder (it was pending deletion) is churn, not a gap' ($r.State -eq 'gone' -and $script:hCalls -eq 2 -and $script:waits -eq 1) ("$($r.State) calls=$($script:hCalls) waits=$($script:waits)")
    $r = Get-HashTry -Path 'C:\T\e.exe' -Hash { param($p) throw (New-Object System.Management.Automation.RuntimeException('wrapped', (New-Object System.IO.IOException('locked region', -2147024863)))) } -Exists $there -Wait $noWait -Budget @{ Ms = 10000 }
    T 'a lock violation found one exception down is still named' ($r.Why -eq 'in use by another process') ("why=$($r.Why)")
    $r = Get-HashTry -Path 'C:\T\f.exe' -Hash { param($p) throw (New-Object System.Management.Automation.RuntimeException('wrapped', (New-Object System.IO.PathTooLongException('long')))) } -Exists $there -Wait $noWait -Budget @{ Ms = 10000 }
    T 'any other failure is named by its innermost kind, not by the wrapper' ($r.State -eq 'failed' -and $r.Why -eq 'PathTooLongException') ("$($r.State) why=$($r.Why)")
    $c = Get-HashCoverage -HashFailed @((Get-FailedEntry 'C:\Windows\Temp\x.dll' 'in use by another process'))
    T 'the gap line carries the reason beside the file' ($c.Gap -and ($c.Lines -join ' ') -match 'could not be hashed: C:\\Windows\\Temp\\x\.dll \(in use by another process\)') ($c.Lines -join ' | ')
    $long = 'C:\Users\me\AppData\Local\Temp\' + ('d' * 180) + '\payload_named_here.exe'
    $c = Get-HashCoverage -HashFailed @((Get-FailedEntry $long 'in use by another process'))
    T 'a long path keeps its file name and its reason' ($c.Gap -and ($c.Lines -join ' ') -match '\.\.\.\\payload_named_here\.exe \(in use by another process\)') ($c.Lines -join ' | ')
    # Opened or not, from the listing (Get-OpenKind). Tags: symlink
    # 0xA000000C, mount point 0xA0000003, WOF (CompactOS) 0x80000017, dedup
    # 0x80000013, cloud 0x9000001A.
    T 'a plain file is opened' ((Get-OpenKind 0x20 $null) -eq 'open' -and (Get-OpenKind 0x80 $null) -eq 'open') ''
    T 'a symbolic link and a mount point are links, never opened' ((Get-OpenKind 0x420 0xA000000C) -eq 'link' -and (Get-OpenKind 0x410 0xA0000003) -eq 'link') ''
    T 'a CompactOS-compressed or deduplicated file is opened: a reparse point is not a link' ((Get-OpenKind 0x420 0x80000017) -eq 'open' -and (Get-OpenKind 0x420 0x80000013) -eq 'open') ''
    T 'a cloud file kept on this device is opened; one whose data is not here is not downloaded' ((Get-OpenKind 0x420 0x9000001A) -eq 'open' -and (Get-OpenKind 0x400420 0x9000001A) -eq 'remote' -and (Get-OpenKind 0x1420 0x9000001A) -eq 'remote') ''
    T 'an ordinary file or folder with the offline bits set (attrib +O, no reparse point) is opened: those bits recall nothing there, and a payload must not turn its hash hit into a gap with them' ((Get-OpenKind 0x41020 $null) -eq 'open' -and (Get-OpenKind 0x1020 $null) -eq 'open' -and (Get-OpenKind 0x401010 $null) -eq 'open') ''
    T 'device names are recognised in every form Win32 reads, and ordinary names are not' ((Test-DeviceName 'NUL') -and (Test-DeviceName 'nul.640') -and (Test-DeviceName 'Con .txt') -and (Test-DeviceName 'COM1') -and (Test-DeviceName ('LPT' + [char]0xB9)) -and (Test-DeviceName 'conout$') -and -not (Test-DeviceName 'NULL') -and -not (Test-DeviceName 'COM10') -and -not (Test-DeviceName 'console') -and -not (Test-DeviceName 'x.nul') -and -not (Test-DeviceName '')) ''
    T 'a reparse point whose tag could not be read is named, not opened' ((Get-OpenKind 0x420 $null) -eq 'unknown') ''
    T 'bit 0x40000 is extended attributes on an ordinary item (opened) and recall-on-open only on a placeholder (not downloaded)' ((Get-OpenKind 0x40020 $null) -eq 'open' -and (Get-OpenKind 0x40010 $null) -eq 'open' -and (Get-OpenKind 0x40420 0x9000001A) -eq 'remote') ''
    T 'a reparse tag this check does not know (a ProjFS placeholder, an app alias) is named, not opened: default-deny' ((Get-OpenKind 0x420 0x9000001C) -eq 'unknown' -and (Get-OpenKind 0x420 0x8000001B) -eq 'unknown') ''
    T 'every OneDrive-style cloud tag kept on this device is opened' ((Get-OpenKind 0x420 0x9000101A) -eq 'open' -and (Get-OpenKind 0x420 0x9000F01A) -eq 'open') ''
    # The live reader returns [uint32]; a hex literal such as 0x80000017 is a
    # NEGATIVE Int32 in PowerShell. Both forms must decide the same way.
    T 'a tag given as [uint32], as Windows returns it, decides like the literal' ((Get-OpenKind 0x420 ([uint32]2147483671)) -eq 'open' -and (Get-OpenKind 0x420 ([uint32]2684354572)) -eq 'link' -and (Get-OpenKind 0x420 ([uint32]2415923226)) -eq 'open' -and (Get-OpenKind 0x420 ([uint32]2415919132)) -eq 'unknown') ''
    # The walk by file ID (Invoke-HashWalk), on a pretend volume. Handles
    # are tokens ('h:R', 'h:id:sub'), IDs are strings, and every door logs
    # its call. The double answers the HARD way: a folder ID it does not
    # hold, or a handle it cannot list, fails with an error that is neither
    # "not found" nor a denial -- named, never churn.
    function New-FE { param([string]$Name, [long]$Attr = 32, $Tag = $null, [string]$Id = '') [pscustomobject]@{ Name = $Name; Attr = $Attr; Tag = $Tag; Id = $(if ($Id) { $Id } else { 'id:' + $Name }); Size = 10; WriteUtc = [DateTime]::UtcNow } }
    function Get-FakeNext {
        param([hashtable]$Table, [string]$Key)
        $v = $Table[$Key]
        if ($v -is [System.Collections.ArrayList]) { $first = $v[0]; if ($v.Count -gt 1) { $v.RemoveAt(0) }; return $first }
        return $v
    }
    $script:fvc = New-Object System.Collections.ArrayList
    $script:fvRoot = @{ Attr = 16; Tag = $null; Fail = $null }
    $script:fvLists = @{}; $script:fvDirs = @{}; $script:fvFiles = @{}
    $fOpenRoot = { param($p) [void]$script:fvc.Add('root:' + $p); if ($script:fvRoot.Fail) { throw $script:fvRoot.Fail }; @{ H = 'h:' + $p; Attr = $script:fvRoot.Attr; Tag = $script:fvRoot.Tag; Serial = 7; Id = 'id:root' } }
    $fList = {
        param($h)
        [void]$script:fvc.Add('list:' + $h)
        $k = [string]$h
        if ($script:fvLists.ContainsKey($k)) { $v = Get-FakeNext $script:fvLists $k; if ($v -is [Exception]) { throw $v }; return @($v) }
        throw (New-Object System.IO.IOException 'pretend volume: this handle cannot be listed')
    }
    $fOpenDir = {
        param($hint, $id)
        [void]$script:fvc.Add('opendir:' + $id)
        if ($script:fvDirs.ContainsKey([string]$id)) { $d = Get-FakeNext $script:fvDirs ([string]$id); if ($d -is [Exception]) { throw $d }; return @{ H = 'h:' + $id; Attr = [long]$d.Attr; Tag = $d.Tag; Id = $id } }
        throw (New-Object System.IO.IOException 'pretend volume: no such folder ID')
    }
    $fClose = { param($h) [void]$script:fvc.Add('close:' + [string]$h) }
    $fKeep = { param($e) Test-ExtIn (Get-NameExt $e.Name) @('.exe', '.dll') }
    function Invoke-FakeWalk {
        param([switch]$NoDescent, [scriptblock]$OutOfTime = $null, [switch]$CanWait, [scriptblock]$Worth = $null)
        $script:fvc = New-Object System.Collections.ArrayList
        $fw = $null; $fb = $null
        if ($CanWait) { $fw = { param($ms) [void]$script:fvc.Add('wait:' + $ms) }; $fb = @{ Ms = 10000 } }
        return (Invoke-HashWalk -Root 'R' -OpenRoot $fOpenRoot -List $fList -OpenDir $fOpenDir -Close $fClose -Keep $fKeep -OutOfTime $OutOfTime -NoDescent:$NoDescent -Wait $fw -Budget $fb -WorthRetry $Worth)
    }
    function Show-Walk { param($W) ('files=' + ((@($W.Files | ForEach-Object { [string]$_.Path }) | Sort-Object) -join ',') + ' unopened=' + ((@($W.Unopened | ForEach-Object { [string]$_.Path }) | Sort-Object) -join ',') + ' links=' + (@($W.Links) -join ',') + ' notentered=' + (@($W.NotEntered) -join ',') + ' refused=' + (@($W.Refused) -join ',') + ' changed=' + (@($W.Changed) -join ',') + ' suberrors=' + $W.SubErrors) }
    function Test-Called { param([string]$Like) @($script:fvc | Where-Object { $_ -like $Like }).Count -gt 0 }
    # R holds a.exe; stash. and NUL (names .NET cannot open), entered by ID;
    # sub (b.exe); a folder link lnk; a cloud folder kept here (e.exe); a
    # folder of a reparse kind this check does not open (weird); a file link
    # l.exe; and notes.txt, not a candidate.
    $script:fvLists = @{
        'h:R' = @((New-FE 'a.exe'), (New-FE 'stash.' 16), (New-FE 'NUL' 16), (New-FE 'sub' 16), (New-FE 'lnk' 1040 2684354563), (New-FE 'cloud' 1040 2415919130), (New-FE 'weird' 1040 2415919132), (New-FE 'l.exe' 1056 2684354572), (New-FE 'notes.txt'))
        'h:id:stash.' = @((New-FE 'p.exe' -Id 'id:p1'))
        'h:id:NUL' = @((New-FE 'q.dll' -Id 'id:q1'))
        'h:id:sub' = @((New-FE 'b.exe'))
        'h:id:cloud' = @((New-FE 'e.exe'))
    }
    $script:fvDirs = @{ 'id:stash.' = @{ Attr = 16 }; 'id:NUL' = @{ Attr = 16 }; 'id:sub' = @{ Attr = 16 }; 'id:cloud' = @{ Attr = 1040; Tag = 2415919130 } }
    $w = Invoke-FakeWalk
    T 'by ID: every candidate found -- inside folders named with a trailing dot or a device name too -- the folder link not followed, an unknown reparse folder not entered, a file link named' ((Show-Walk $w) -ceq 'files=R\a.exe,R\cloud\e.exe,R\NUL\q.dll,R\stash.\p.exe,R\sub\b.exe unopened=R\l.exe links=R\lnk notentered=R\weird refused= changed= suberrors=0') (Show-Walk $w)
    T 'by ID: the link and the unknown folder are never opened, every subfolder handle is closed, the root handle is kept for the hashing' (-not (Test-Called 'opendir:id:lnk') -and -not (Test-Called 'opendir:id:weird') -and (Test-Called 'close:h:id:sub') -and (Test-Called 'close:h:id:stash.') -and -not (Test-Called 'close:h:R') -and $w.Hint -ceq 'h:R' -and $w.Serial -eq 7) ($script:fvc -join ', ')
    # A folder listed plain whose handle is a link now: never listed.
    $script:fvLists = @{ 'h:R' = @((New-FE 'sub' 16)); 'h:id:sub' = @((New-FE 'b.exe')) }
    $script:fvDirs = @{ 'id:sub' = @{ Attr = 1040; Tag = 2684354563 } }
    $w = Invoke-FakeWalk
    T 'by ID: a folder listed plain whose handle is a link now is named as changed, never listed, and its handle is closed' ((Show-Walk $w) -ceq 'files= unopened= links= notentered= refused= changed=R\sub (it is a link now) suberrors=0' -and -not (Test-Called 'list:h:id:sub') -and (Test-Called 'close:h:id:sub')) ((Show-Walk $w) + ' | ' + ($script:fvc -join ', '))
    $script:fvDirs = @{ 'id:sub' = @{ Attr = 32 } }
    $w = Invoke-FakeWalk
    T 'by ID: an ID that opens a file where a folder was listed is named as changed' ((Show-Walk $w) -match 'changed=R\\sub \(it is not the kind of item it was listed as\)') (Show-Walk $w)
    # A subfolder that fails to open: churn only when the folder that listed
    # it, asked again by its handle, no longer lists its ID.
    $gone = New-Object System.Collections.ArrayList; [void]$gone.Add(@((New-FE 'sub' 16))); [void]$gone.Add(@())
    $script:fvLists = @{ 'h:R' = $gone }
    $script:fvDirs = @{ 'id:sub' = (New-Object System.IO.IOException 'The parameter is incorrect. (error 87)') }
    $w = Invoke-FakeWalk
    T 'by ID: a subfolder that fails to open and is no longer listed by its folder is churn' ((Show-Walk $w) -ceq 'files= unopened= links= notentered= refused= changed= suberrors=0' -and @($script:fvc | Where-Object { $_ -eq 'list:h:R' }).Count -eq 2) ((Show-Walk $w) + ' | ' + ($script:fvc -join ', '))
    $script:fvLists = @{ 'h:R' = @((New-FE 'sub' 16)) }
    $w = Invoke-FakeWalk
    T 'by ID: a subfolder that fails to open while its folder still lists it is named, never churn' ((Show-Walk $w) -ceq 'files= unopened= links= notentered= refused=R\sub changed= suberrors=0') (Show-Walk $w)
    $script:fvDirs = @{ 'id:sub' = (New-Object System.UnauthorizedAccessException 'Access is denied. (error 5)') }
    $w = Invoke-FakeWalk -CanWait
    T 'by ID: a subfolder this account is denied, tried once more after a pause and still listed by its folder, is named' ((Show-Walk $w) -ceq 'files= unopened= links= notentered= refused=R\sub changed= suberrors=0' -and @($script:fvc | Where-Object { $_ -eq 'opendir:id:sub' }).Count -eq 2 -and (Test-Called 'wait:400')) ((Show-Walk $w) + ' | ' + ($script:fvc -join ', '))
    # A folder pending deletion answers "access denied" while it is still
    # listed, then goes; one that was busy opens on the second try.
    $pg = New-Object System.Collections.ArrayList; [void]$pg.Add(@((New-FE 'sub' 16))); [void]$pg.Add(@((New-FE 'sub' 16))); [void]$pg.Add(@())
    $script:fvLists = @{ 'h:R' = $pg }
    $w = Invoke-FakeWalk -CanWait
    T 'by ID: a subfolder denied while pending deletion, and gone from its folder after the pause, is churn' ((Show-Walk $w) -ceq 'files= unopened= links= notentered= refused= changed= suberrors=0') ((Show-Walk $w) + ' | ' + ($script:fvc -join ', '))
    $dq = New-Object System.Collections.ArrayList; [void]$dq.Add((New-Object System.UnauthorizedAccessException 'Access is denied. (error 5)')); [void]$dq.Add(@{ Attr = 16 })
    $script:fvLists = @{ 'h:R' = @((New-FE 'sub' 16)); 'h:id:sub' = @((New-FE 'b.exe')) }
    $script:fvDirs = @{ 'id:sub' = $dq }
    $w = Invoke-FakeWalk -CanWait
    T 'by ID: a subfolder denied once and opened after the pause is entered' ((Show-Walk $w) -ceq 'files=R\sub\b.exe unopened= links= notentered= refused= changed= suberrors=0') ((Show-Walk $w) + ' | ' + ($script:fvc -join ', '))
    # Where a refusal is only named context (not this account's own folder),
    # the walk does not spend a pause on it.
    $script:fvLists = @{ 'h:R' = @((New-FE 'sub' 16)) }
    $script:fvDirs = @{ 'id:sub' = (New-Object System.UnauthorizedAccessException 'Access is denied. (error 5)') }
    $w = Invoke-FakeWalk -CanWait -Worth { param($p) $false }
    T 'by ID: a denied subfolder whose refusal would only be context is named at once, with no pause spent on it' ((Show-Walk $w) -ceq 'files= unopened= links= notentered= refused=R\sub changed= suberrors=0' -and -not (Test-Called 'wait:*') -and @($script:fvc | Where-Object { $_ -eq 'opendir:id:sub' }).Count -eq 1) ((Show-Walk $w) + ' | ' + ($script:fvc -join ', '))
    $script:fvLists = @{ 'h:R' = @((New-FE 'sub' 16)) }
    $script:fvDirs = @{}
    $w = Invoke-FakeWalk
    T 'by ID: a folder ID the pretend volume does not hold is named (the hard answer), never churn' ((Show-Walk $w) -match 'refused=R\\sub ') (Show-Walk $w)
    # One level down: the parent is opened by ITS ID to be asked again.
    $script:fvLists = @{ 'h:R' = @((New-FE 'sub' 16)); 'h:id:sub' = @((New-FE 'deep' 16)) }
    $script:fvDirs = @{ 'id:sub' = @{ Attr = 16 }; 'id:deep' = (New-Object System.IO.IOException 'gone (error 87)') }
    $w = Invoke-FakeWalk
    T 'by ID: a sub-subfolder that fails to open is checked against its own folder, opened by that folder''s ID' ((Show-Walk $w) -ceq 'files= unopened= links= notentered= refused=R\sub\deep changed= suberrors=0' -and @($script:fvc | Where-Object { $_ -eq 'opendir:id:sub' }).Count -eq 2) ((Show-Walk $w) + ' | ' + ($script:fvc -join ', '))
    # The root.
    $script:fvLists = @{ 'h:R' = @((New-FE 'a.exe')) }
    $script:fvRoot = @{ Attr = 1040; Tag = 2684354563; Fail = $null }
    $w = Invoke-FakeWalk
    T 'by ID: a root whose handle is a link now (its path was walked a moment before) is never listed, its handle is closed, and it is said' ($w.RootFailed -and [string]$w.RootWhy -match '^it was a plain folder when its path was walked and is not one now \(it is a link now\)' -and -not (Test-Called 'list:*') -and (Test-Called 'close:h:R')) ([string]$w.RootWhy + ' | ' + ($script:fvc -join ', '))
    $script:fvRoot = @{ Attr = 16; Tag = $null; Fail = (New-Object System.UnauthorizedAccessException 'Access is denied. (error 5)') }
    $w = Invoke-FakeWalk
    T 'by ID: a root this account is denied says so (the token may explain it), and nothing is listed' ($w.RootFailed -and $w.RootDenied -and -not $w.RootMissing -and -not (Test-Called 'list:*')) ''
    $script:fvRoot = @{ Attr = 16; Tag = $null; Fail = (New-Object System.IO.FileNotFoundException 'not there (error 2)') }
    $w = Invoke-FakeWalk
    T 'by ID: a root gone since it was walked is said to be missing (named absent by the caller), not denied' ($w.RootFailed -and $w.RootMissing -and -not $w.RootDenied) ''
    $script:fvRoot = @{ Attr = 16; Tag = $null; Fail = $null }
    $script:fvLists = @{ 'h:R' = (New-Object System.IO.IOException 'The device is not ready. (error 21)') }
    $w = Invoke-FakeWalk
    T 'by ID: a root that cannot be listed through its handle is said, never an empty folder, and its handle is closed (the caller keeps no failed walk)' ($w.RootFailed -and [string]$w.RootWhy -match '^it could not be listed through its handle \(The device is not ready' -and (Test-Called 'close:h:R') -and $null -eq $w.Hint) ([string]$w.RootWhy + ' | ' + ($script:fvc -join ', '))
    $script:fvLists = @{ 'h:R' = (New-Object System.IO.IOException 'The parameter is incorrect. (error 87)') }
    $w = Invoke-FakeWalk
    T 'by ID: a root that cannot be listed by file ID at all says a FAT or exFAT drive has none, and nothing is opened by path' ($w.RootFailed -and [string]$w.RootWhy -match 'a FAT or exFAT drive has no file IDs, and this check opens nothing by path$') ([string]$w.RootWhy)
    # The drivers folder: its own files only.
    $script:fvLists = @{ 'h:R' = @((New-FE 'x.dll'), (New-FE 'sub' 16), (New-FE 'lnk' 1040 2684354563)) }
    $script:fvDirs = @{ 'id:sub' = @{ Attr = 16 } }
    $w = Invoke-FakeWalk -NoDescent
    T 'by ID: with no descent, subfolders are neither entered nor named' ((Show-Walk $w) -ceq 'files=R\x.dll unopened= links= notentered= refused= changed= suberrors=0' -and -not (Test-Called 'opendir:*')) (Show-Walk $w)
    # The time budget: what is left is counted, never silently dropped.
    $script:fvLists = @{ 'h:R' = @((New-FE 'a.exe'), (New-FE 's1' 16), (New-FE 's2' 16)); 'h:id:s1' = @(); 'h:id:s2' = @() }
    $script:fvDirs = @{ 'id:s1' = @{ Attr = 16 }; 'id:s2' = @{ Attr = 16 } }
    $script:ootCalls = 0
    $w = Invoke-FakeWalk -OutOfTime { $script:ootCalls++; $script:ootCalls -gt 1 }
    T 'a walk out of time stops, says so, and counts the folders it did not list' ($w.OutOfTime -and $w.Pending -eq 2 -and @($w.Files).Count -eq 1) ("outoftime=$($w.OutOfTime) pending=$($w.Pending) files=$(@($w.Files).Count)")
    # A dot-ended or upper-case name keeps its extension.
    T 'an extension is read as Windows runs it: a trailing dot or space dropped, A-Z lowered and nothing else' ((Get-NameExt 'x.exe.') -ceq '.exe' -and (Get-NameExt 'X.EXE') -ceq '.exe' -and (Get-NameExt ('y.dll' + [char]0xA0)) -ceq '.dll' -and (Get-NameExt 'noext') -ceq '' -and (Get-NameExt ('z.ex' + [char]0x212A)) -cne '.exk' -and -not (Test-ExtIn (Get-NameExt ('k.' + [char]0x212A + 'xe')) @('.kxe'))) ''
    # Each file once, by volume and ID.
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $c1 = @(Get-NewCandidates -Walk @{ Serial = 7; Hint = 'h:R'; Files = @(@{ Path = 'R\a.exe'; Id = 'id:a'; ParentId = $null }, @{ Path = 'R\b.exe'; Id = 'id:b'; ParentId = $null }) } -Seen $seen)
    $c2 = @(Get-NewCandidates -Walk @{ Serial = 7; Hint = 'h:T'; Files = @(@{ Path = 'T\a.exe'; Id = 'id:a'; ParentId = $null }, @{ Path = 'T\c.exe'; Id = 'id:c'; ParentId = $null }) } -Seen $seen)
    $c3 = @(Get-NewCandidates -Walk @{ Serial = 9; Hint = 'h:D'; Files = @(@{ Path = 'D\a.exe'; Id = 'id:a'; ParentId = $null }) } -Seen $seen)
    T 'each file once by its volume and ID (TEMP and its 8.3 form, a hard link), in the order found; the same ID on another volume is another file' ($c1.Count -eq 2 -and $c2.Count -eq 1 -and [string]$c2[0].Path -ceq 'T\c.exe' -and $c3.Count -eq 1 -and [string]$c2[0].Hint -ceq 'h:T') ''
    # Whose folder is it: the walked form of the profile counts as this
    # account's own (a profile relocated to D:\ by a junction).
    $orr = @(Get-OwnRoots -Dirs @('C:\Users\me', 'C:\Users\me\AppData\Local\Temp', '') -WalkTo { param($p) if ($p -ceq 'C:\Users\me') { 'D:\Profiles\me' } elseif ($p -ceq 'C:\Users\me\AppData\Local\Temp') { 'D:\Profiles\me\AppData\Local\Temp' } else { '' } })
    T 'this account''s own folders count under their walked form too: a refusal in a junction-relocated TEMP is a gap, never another account''s context' ((Test-UnderRoots 'D:\Profiles\me\AppData\Local\Temp\stage' $orr) -and (Test-UnderRoots 'C:\Users\me\Downloads\x.exe' $orr) -and -not (Test-UnderRoots 'D:\Profiles\meX\a' $orr) -and $orr.Count -eq 4) ($orr -join ' | ')
    # Hashing by ID (Get-ItemHash), each open logged with whether it
    # followed a reparse point.
    $fOpenFile = {
        param($hint, $id, [bool]$follow, [bool]$shareRO)
        [void]$script:fvc.Add(('openfile:' + $id + ':' + $follow))
        if ($shareRO) { [void]$script:fvc.Add(('held:' + $id)) }
        $k = [string]$id + ':' + $follow
        # The held open (sharing read only) may answer differently.
        if ($shareRO -and $script:fvFiles.ContainsKey($k + ':ro')) { $k = $k + ':ro'; $shareRO = $false }
        # Following a reparse point, the pretend volume answers the HARD way:
        # another file, unless a case says it is the same one.
        if ($script:fvFiles.ContainsKey($k)) { $d = $script:fvFiles[$k]; if ($d -is [Exception]) { throw $d }; $fid = $id; if ($follow) { $fid = 'id:somewhere-else' }; if ($d.ContainsKey('Id')) { $fid = $d.Id }; $ser = 7; if ($d.ContainsKey('Serial')) { $ser = $d.Serial }; $hn = 'f:' + $k; if ($shareRO) { $hn = $hn + ':ro' }; return @{ H = $hn; Attr = [long]$d.Attr; Tag = $d.Tag; Id = $fid; Serial = $ser } }
        throw (New-Object System.IO.IOException 'pretend volume: no such file ID')
    }
    $fHashOpen = { param($h) [void]$script:fvc.Add('hash:' + $h); 'hashof-' + $h }
    # What a held handle shows now: the HARD answer (no reparse point: it
    # changed) unless a case says otherwise.
    $script:fvNow = @{}
    $fHandleNow = { param($h) [void]$script:fvc.Add('now:' + $h); if ($script:fvNow.ContainsKey([string]$h)) { return $script:fvNow[[string]$h] }; @{ Attr = 32; Tag = $null } }
    function Invoke-FakeHash { param($Id) $script:fvc = New-Object System.Collections.ArrayList; return (Get-ItemHash -Item @{ Id = $Id } -Hint 'h:R' -OpenFile $fOpenFile -HashOpen $fHashOpen -Close $fClose -HandleNow $fHandleNow) }
    $script:fvFiles = @{ 'id:a:False' = @{ Attr = 32 } }
    $g = Invoke-FakeHash 'id:a'
    T 'by ID: a plain file is hashed through the handle that did not follow a reparse point, and is never opened following one' ($g -ceq 'hashof-f:id:a:False' -and -not (Test-Called 'openfile:id:a:True') -and -not (Test-Called 'held:*')) ([string]$g + ' | ' + ($script:fvc -join ', '))
    $script:fvFiles = @{ 'id:a:False' = @{ Attr = 1056; Tag = 2684354572 }; 'id:a:True' = @{ Attr = 32 } }
    $g = Invoke-FakeHash 'id:a'
    T 'by ID: a file that is a link now is named as changed, never read and never opened following the link' ($g -is [hashtable] -and [string]$g.Changed -ceq 'it is a link now' -and -not (Test-Called 'hash:*') -and -not (Test-Called 'openfile:id:a:True') -and (Test-Called 'close:f:id:a:False')) ($script:fvc -join ', ')
    $script:fvFiles = @{ 'id:a:False' = @{ Attr = 1056; Tag = 2147483671 }; 'id:a:True' = @{ Attr = 1056; Tag = 2147483671; Id = 'id:a' } }
    $script:fvNow = @{ 'f:id:a:False:ro' = @{ Attr = 1056; Tag = 2147483671 } }
    $g = Invoke-FakeHash 'id:a'
    $ci = $script:fvc
    T 'by ID: a file showing a storage reparse point is read through it, by a second open that is the same file, made while a handle sharing read only holds it shut, closed only after the hash' ($g -ceq 'hashof-f:id:a:True' -and (Test-Called 'close:f:id:a:False') -and (Test-Called 'held:id:a') -and [Array]::IndexOf($ci.ToArray(), 'held:id:a') -lt [Array]::IndexOf($ci.ToArray(), 'openfile:id:a:True') -and [Array]::IndexOf($ci.ToArray(), 'hash:f:id:a:True') -lt [Array]::IndexOf($ci.ToArray(), 'close:f:id:a:False:ro')) ([string]$g + ' | ' + ($script:fvc -join ', '))
    $script:fvNow = @{ 'f:id:a:False:ro' = @{ Attr = 1056; Tag = 2684354572 } }
    $g = Invoke-FakeHash 'id:a'
    T 'by ID: a held file whose reparse point changed while it was read is named as changed, and its hash is not used' ($g -is [hashtable] -and [string]$g.Changed -ceq 'its reparse point changed while it was read' -and (Test-Called 'close:f:id:a:False:ro')) ([string]$g + ' | ' + ($script:fvc -join ', '))
    $script:fvFiles = @{ 'id:a:False' = @{ Attr = 1056; Tag = 2147483671 }; 'id:a:False:ro' = @{ Attr = 1056; Tag = 2684354572 }; 'id:a:True' = @{ Attr = 32; Id = 'id:a' } }
    $g = Invoke-FakeHash 'id:a'
    T 'by ID: a file that is a link by the time it is held shut is named as changed, never opened following it' ($g -is [hashtable] -and [string]$g.Changed -ceq 'it is a link now' -and -not (Test-Called 'openfile:id:a:True')) ([string]$g + ' | ' + ($script:fvc -join ', '))
    $script:fvFiles = @{ 'id:a:False' = @{ Attr = 1056; Tag = 2147483671 } }
    $fOpenFileSave = $fOpenFile
    $fOpenFile = { param($hint, $id, [bool]$follow, [bool]$shareRO) [void]$script:fvc.Add(('openfile:' + $id + ':' + $follow)); if ($shareRO) { throw (New-Object System.IO.IOException('The process cannot access the file because it is being used by another process. (error 32)', -2147024864)) }; & $fOpenFileSave $hint $id $follow $false }
    $r = Get-HashTry -Path @{ Id = 'id:a' } -Hash { param($p) Get-ItemHash -Item $p -Hint 'h:R' -OpenFile $fOpenFile -HashOpen $fHashOpen -Close $fClose -HandleNow $fHandleNow } -Exists { param($p) $true } -Wait $noWait -Budget @{ Ms = 10000 }
    $fOpenFile = $fOpenFileSave
    T 'by ID: a writer holding a file with a storage reparse point makes the hold fail: in use, tried again, then named' ($r.State -eq 'failed' -and $r.Why -eq 'in use by another process' -and $r.Tries -eq 3) ("$($r.State) why=$($r.Why) tries=$($r.Tries)")
    $script:fvFiles = @{ 'id:a:False' = @{ Attr = 1056; Tag = 2147483671 }; 'id:a:True' = @{ Attr = 32; Id = 'id:a'; Serial = 9 } }
    $script:fvNow = @{ 'f:id:a:False:ro' = @{ Attr = 1056; Tag = 2147483671 } }
    $g = Invoke-FakeHash 'id:a'
    T 'by ID: a second open that reached a file with the same ID on another volume is named as changed and not read' ($g -is [hashtable] -and [string]$g.Changed -ceq 'opening it through its reparse point led to another file' -and -not (Test-Called 'hash:*')) ($script:fvc -join ', ')
    $script:fvFiles = @{ 'id:a:False' = @{ Attr = 1056; Tag = 2147483671 }; 'id:a:True' = @{ Attr = 32 } }
    $g = Invoke-FakeHash 'id:a'
    T 'by ID: a compressed file whose second open led to another file is named as changed and not read' ($g -is [hashtable] -and [string]$g.Changed -ceq 'opening it through its reparse point led to another file' -and -not (Test-Called 'hash:*')) ($script:fvc -join ', ')
    # A cloud file kept here at the first open, a placeholder by the second:
    # reading it would download it.
    $script:fvFiles = @{ 'id:a:False' = @{ Attr = 1056; Tag = 2415919130 }; 'id:a:True' = @{ Attr = 4195360; Tag = 2415919130; Id = 'id:a' } }
    $g = Invoke-FakeHash 'id:a'
    T 'by ID: a cloud file kept here that is a placeholder by its second open is named as changed and not read (the read would download it)' ($g -is [hashtable] -and [string]$g.Changed -ceq 'it is a reparse point this check does not open now' -and -not (Test-Called 'hash:*') -and (Test-Called 'close:f:id:a:True')) ([string]$g + ' | ' + ($script:fvc -join ', '))
    $script:fvFiles = @{ 'id:a:False' = @{ Attr = 1056; Tag = 2415919132 } }
    $g = Invoke-FakeHash 'id:a'
    T 'by ID: a file that is a reparse point this check does not open now is named as changed, not read' ($g -is [hashtable] -and [string]$g.Changed -ceq 'it is a reparse point this check does not open now' -and -not (Test-Called 'hash:*')) ($script:fvc -join ', ')
    $script:fvFiles = @{ 'id:a:False' = @{ Attr = 16 } }
    $g = Invoke-FakeHash 'id:a'
    T 'by ID: an ID that opens a folder where a file was listed is named as changed' ($g -is [hashtable] -and [string]$g.Changed -ceq 'it is not the kind of item it was listed as') ''
    $r = Get-HashTry -Path @{ Id = 'id:a' } -Hash { param($p) @{ Changed = 'it is a link now' } } -Exists { param($p) $true } -Wait $noWait -Budget @{ Ms = 10000 }
    T 'a changed item is its own state, said with its reason, never tried again' ($r.State -eq 'changed' -and $r.Why -ceq 'it is a link now' -and $r.Tries -eq 1) ("$($r.State) why=$($r.Why) tries=$($r.Tries)")
    # Still listed? Asked of the folder that listed it, by handle.
    $script:fvc = New-Object System.Collections.ArrayList
    $script:fvLists = @{ 'h:R' = @((New-FE 'a.exe')); 'h:id:sub' = @((New-FE 'b.exe')) }
    $script:fvDirs = @{ 'id:sub' = @{ Attr = 16 } }
    $s1 = Test-IdListed -Hint 'h:R' -RootH 'h:R' -ParentId $null -Id 'id:a.exe' -OpenDir $fOpenDir -List $fList -Close $fClose
    $s2 = Test-IdListed -Hint 'h:R' -RootH 'h:R' -ParentId $null -Id 'id:zz' -OpenDir $fOpenDir -List $fList -Close $fClose
    $s3 = Test-IdListed -Hint 'h:R' -RootH 'h:R' -ParentId 'id:sub' -Id 'id:b.exe' -OpenDir $fOpenDir -List $fList -Close $fClose
    $s4 = Test-IdListed -Hint 'h:R' -RootH 'h:R' -ParentId 'id:gone' -Id 'id:b.exe' -OpenDir $fOpenDir -List $fList -Close $fClose
    $script:fvDirs = @{ 'id:sub' = @{ Attr = 1040; Tag = 2684354563 } }
    $s5 = Test-IdListed -Hint 'h:R' -RootH 'h:R' -ParentId 'id:sub' -Id 'id:b.exe' -OpenDir $fOpenDir -List $fList -Close $fClose
    T 'still listed is asked of the listing folder by handle: there, not there, and "cannot tell" (a folder that will not open, or one that is a link now) is never "gone"' ($s1 -eq $true -and $s2 -eq $false -and $s3 -eq $true -and $null -eq $s4 -and $null -eq $s5 -and (Test-Called 'close:h:id:sub')) ("$s1 $s2 $s3 $s4 $s5")
    # Names as the reader sees them, compared by character code.
    T 'a hiding character is printed by its number, and so is a trailing space' ((Get-ShownText ('nb' + [char]0xA0)) -eq 'nb<U+00A0>' -and (Get-ShownText 'sp  ') -eq 'sp<U+0020><U+0020>' -and (Get-ShownText ('Jos' + [char]0xE9)) -eq 'Jos<U+00E9>') ''
    $uq = @(Get-UniqueOrdinal -Items @('C:\T\update.exe', ('C:\T\up' + [char]0xAD + 'date.exe'), 'C:\T\update.exe', ('C:\T\up' + [char]0x200B + 'date.exe')))
    T 'two names that differ only by a soft hyphen or a zero-width space are two files' ($uq.Count -eq 3) ("count=$($uq.Count)")
    T 'under-roots compares by character code, folder by folder' ((Test-UnderRoots 'C:\Users\me\AppData\Local\Temp\x' @('C:\Users\me\')) -and -not (Test-UnderRoots 'C:\Users\meX\a' @('C:\Users\me\'))) ''
    # Coverage of the new lists.
    $c = Get-HashCoverage -RefusedOwn @('C:\Users\me\AppData\Local\Temp\stage') -RefusedOther @('C:\Windows\Temp\svc') -OutOfTime @('C:\Windows\Temp: 40 folder(s) not listed after 300 s') -DeniedFiles @('C:\Windows\System32\drivers\x.sys') -IsElevated $false
    $j = $c.Lines -join ' '
    T 'a refused subfolder of the account''s own folders is a raised gap naming it' ($c.Gap -and $j -match 'subfolder\(s\) of this account''s own folders refused to list .*Temp\\stage') $j
    T 'a refused subfolder elsewhere is named as context' ($j -match '\[INFO\] 1 subfolder\(s\) outside this account''s own folders could not be listed .*Temp\\svc') $j
    T 'a walk out of time is a raised gap that says what was not listed' ($j -match 'the walk stopped at its time budget before it finished: C:\\Windows\\Temp: 40 folder') $j
    T 'a file denied outside the profile on a standard-user token is a counted deferral, not a gap' ($c.Deferred -eq 1 -and $j -match '\[DEFERRED - ADMIN REQUIRED\] 1 file\(s\) outside this account''s profile .*x\.sys') $j
    $c = Get-HashCoverage -Links @('C:\T\lnk') -NotEntered @('C:\T\weird')
    T 'a link not followed is said as context; a folder not entered is a raised gap' ($c.Gap -and ($c.Lines -join ' ') -match 'folder\(s\) not entered .*C:\\T\\weird' -and ($c.Lines -join ' ') -match '\[INFO\] 1 folder link\(s\) .*NOT followed.*C:\\T\\lnk') ($c.Lines -join ' | ')
    $c = Get-HashCoverage -Changed @('C:\Users\me\AppData\Local\Temp\stage (it is a link now)')
    T 'an item that changed between its listing and its open is a raised gap that names it and says how' ($c.Gap -and ($c.Lines -join ' ') -match 'changed between being listed and being opened, so they were not opened .*stage \(it is a link now\)') ($c.Lines -join ' | ')
    # The pure functions reach the disk only through their doors: read from
    # this file's own syntax tree, as an allow-list (a deny-list misses what
    # it has not seen). Inside them: only listed commands, .NET types and
    # method calls; a door only by the parameter that carries it, never given
    # a default, never reassigned (not even as a foreach variable), and no
    # live door or other script-scope variable but the listed data ones.
    # The helpers the walk trusts are held to the same lists, so a call to
    # one is not a way around them.
    $pureNames = @('Invoke-HashWalk', 'Get-ItemHash', 'Test-IdListed', 'Get-HashTry', 'Get-HandleChange', 'Get-OpenFailure', 'Get-NameExt', 'Test-ExtIn', 'Get-IdKey', 'Get-NewCandidates', 'Get-OwnRoots',
                   'Get-OpenKind', 'Get-NotOpenedWhy', 'Get-ShortPath', 'Get-ShownText', 'Get-HashFailWhy', 'Test-InChain', 'ConvertTo-LineText')
    $okCommands = @($pureNames) + @('New-Object')
    $okTypes = @('long', 'string', 'string[]', 'int', 'bool', 'char', 'void', 'hashtable', 'scriptblock', 'switch', 'byte[]', 'BitConverter', 'StringComparison', 'regex', 'System.UnauthorizedAccessException')
    $okMembers = @('Add', 'Push', 'Pop', 'Trim', 'TrimEnd', 'LastIndexOf', 'Substring', 'ToCharArray', 'ToArray', 'Append', 'ToString', 'Equals', 'Match', 'GetType')
    $okScript = @('DroppedAtEnd')
    $tree = [System.Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$null, [ref]$null)
    $astBad = New-Object System.Collections.ArrayList
    $seenPure = 0
    foreach ($fd in @($tree.FindAll({ param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))) {
        if ($pureNames -cnotcontains $fd.Name) { continue }
        $seenPure++
        $doors = @(@($fd.Body.ParamBlock.Parameters) | Where-Object { $_.StaticType -eq [scriptblock] } | ForEach-Object { $_.Name.VariablePath.UserPath })
        foreach ($ca in @($fd.Body.FindAll({ param($a) $a -is [System.Management.Automation.Language.CommandAst] }, $true))) {
            $first = $ca.CommandElements[0]
            if ($ca.InvocationOperator -eq 'Ampersand') {
                if (-not ($first -is [System.Management.Automation.Language.VariableExpressionAst]) -or $doors -cnotcontains $first.VariablePath.UserPath) { [void]$astBad.Add(($fd.Name + ': & ' + $first.Extent.Text)) }
                continue
            }
            $nm = $ca.GetCommandName()
            if ($okCommands -cnotcontains $nm) { [void]$astBad.Add(($fd.Name + ': ' + $nm)) }
            if ($ca.InvocationOperator -eq 'Dot') { [void]$astBad.Add(($fd.Name + ': . ' + $first.Extent.Text)) }
            if ($nm -ceq 'New-Object' -and $ca.Extent.Text -cnotmatch '^New-Object System\.(Collections\.(ArrayList|Stack)|Text\.StringBuilder)$') { [void]$astBad.Add(($fd.Name + ': ' + $ca.Extent.Text)) }
        }
        foreach ($te in @($fd.FindAll({ param($a) $a -is [System.Management.Automation.Language.TypeExpressionAst] -or $a -is [System.Management.Automation.Language.TypeConstraintAst] }, $true))) {
            $tn = $te.TypeName.FullName
            if (@($okTypes | Where-Object { [string]::Equals($_, $tn, [StringComparison]::OrdinalIgnoreCase) }).Count -eq 0) { [void]$astBad.Add(($fd.Name + ': [' + $tn + ']')) }
        }
        foreach ($im in @($fd.Body.FindAll({ param($a) $a -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true))) {
            $mn = ''
            if ($im.Member -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $mn = $im.Member.Value }
            if ($okMembers -cnotcontains $mn) { [void]$astBad.Add(($fd.Name + ': .' + $im.Member.Extent.Text + '()')) }
            if ($im.Static -and -not ($im.Expression -is [System.Management.Automation.Language.TypeExpressionAst])) { [void]$astBad.Add(($fd.Name + ': ' + $im.Extent.Text)) }
        }
        foreach ($bx in @($fd.Body.FindAll({ param($a) $a -is [System.Management.Automation.Language.BinaryExpressionAst] -and $a.Operator -eq 'As' }, $true))) { [void]$astBad.Add(($fd.Name + ': ' + $bx.Extent.Text)) }
        foreach ($as in @($fd.Body.FindAll({ param($a) $a -is [System.Management.Automation.Language.AssignmentStatementAst] -and $a.Left -is [System.Management.Automation.Language.VariableExpressionAst] }, $true))) {
            if ($doors -ccontains $as.Left.VariablePath.UserPath) { [void]$astBad.Add(($fd.Name + ': a door reassigned: ' + $as.Extent.Text)) }
        }
        foreach ($fe in @($fd.Body.FindAll({ param($a) $a -is [System.Management.Automation.Language.ForEachStatementAst] }, $true))) {
            if ($doors -ccontains $fe.Variable.VariablePath.UserPath) { [void]$astBad.Add(($fd.Name + ': a door reassigned by foreach: ' + $fe.Variable.Extent.Text)) }
        }
        foreach ($pa in @(@($fd.Body.ParamBlock.Parameters) | Where-Object { $null -ne $_ -and $_.StaticType -eq [scriptblock] -and $null -ne $_.DefaultValue })) {
            if ($pa.DefaultValue.Extent.Text -cne '$null') { [void]$astBad.Add(($fd.Name + ': a door with a default: ' + $pa.Extent.Text)) }
        }
        foreach ($va in @($fd.Body.FindAll({ param($a) $a -is [System.Management.Automation.Language.VariableExpressionAst] }, $true))) {
            # The name without its scope prefix ('script:DroppedAtEnd').
            $vn = [string]$va.VariablePath.UserPath
            $vn = $vn.Substring($vn.IndexOf([char]58) + 1)
            if ($vn -match '(?i)Live\z' -or ($va.VariablePath.IsScript -and $okScript -cnotcontains $vn)) { [void]$astBad.Add(($fd.Name + ': ' + $va.Extent.Text)) }
        }
    }
    T 'the walk, the hashing and their judgements reach the disk only through their doors (read from this file''s syntax tree)' ($astBad.Count -eq 0 -and $seenPure -eq $pureNames.Count) (($astBad -join '; ') + ' (pure functions found: ' + $seenPure + ')')
    # The compiled reader on a real folder (Windows only: elsewhere it does
    # not exist, and these cases are not counted).
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        T 'the reader compiles on this machine' (Initialize-IdWalk) $script:idWalkError
        $tmpDir = Join-Path ([IO.Path]::GetTempPath()) ('dz_18k_st_' + $PID)
        $rootH = $null
        try {
            $null = New-Item -ItemType Directory -Path $tmpDir -Force
            $tf = Join-Path $tmpDir 'w.ps1'
            [IO.File]::WriteAllText($tf, 'dz 18k self-test')
            $want = (Get-FileHash -LiteralPath $tf -Algorithm SHA256).Hash.ToLower()
            # A folder named with a trailing dot holding a file: .NET cannot
            # open it by name; by ID it is entered.
            & cmd.exe /d /c ('mkdir "\\?\' + $tmpDir + '\dot." && echo dz> "\\?\' + $tmpDir + '\dot.\in.ps1"') 2>&1 | Out-Null
            $rootH = & $script:OpenRootLive $tmpDir
            $ents = @(& $script:ListLive $rootH.H)
            $we = @($ents | Where-Object { [string]$_.Name -ceq 'w.ps1' })
            $de = @($ents | Where-Object { [string]$_.Name -ceq 'dot.' })
            T 'the reader lists a real folder through its handle, each entry with a 16-byte file ID' ($we.Count -eq 1 -and $null -ne $we[0].Id -and @($we[0].Id).Count -eq 16 -and ([long]$we[0].Attr -band 0x10) -eq 0) ((@($ents | ForEach-Object { [string]$_.Name }) -join ', '))
            $g = Get-ItemHash -Item @{ Id = $we[0].Id } -Hint $rootH.H -OpenFile $script:OpenFileLive -HashOpen $script:HashOpenLive -Close $script:CloseLive -HandleNow $script:HandleNowLive
            T 'by ID the reader gives the same SHA256 as Get-FileHash' ([string]$g -ceq $want) ([string]$g)
            $w2 = [IO.File]::Open($tf, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::Read)
            try {
                $got = ''; try { $got = [string](Get-ItemHash -Item @{ Id = $we[0].Id } -Hint $rootH.H -OpenFile $script:OpenFileLive -HashOpen $script:HashOpenLive -Close $script:CloseLive -HandleNow $script:HandleNowLive) } catch { $got = 'threw: ' + $_.Exception.Message }
                T 'a file another process holds open for writing, letting others read, is hashed by ID' ($got -ceq $want) $got
                # The case must reproduce the defect it guards against, or it
                # passes for the wrong reason.
                $gfh = 'hashed'; try { $null = Get-FileHash -LiteralPath $tf -Algorithm SHA256 -ErrorAction Stop } catch { $gfh = 'refused' }
                T 'on Windows, Get-FileHash refuses that same file (the defect this reader avoids)' ($gfh -eq 'refused') $gfh
            } finally { $w2.Dispose() }
            if ($de.Count -eq 1) {
                $dh = & $script:OpenDirLive $rootH.H $de[0].Id
                $inside = @(& $script:ListLive $dh.H | ForEach-Object { [string]$_.Name })
                & $script:CloseLive $dh.H
                T 'by ID a folder named with a trailing dot is entered, and what is inside is listed' ($inside -ccontains 'in.ps1') ($inside -join ', ')
            } else { Write-Output '[ SKIP ] a folder named with a trailing dot could not be made here: the case is not exercised' }
            $s = Test-IdListed -Hint $rootH.H -RootH $rootH.H -ParentId $null -Id $we[0].Id -OpenDir $script:OpenDirLive -List $script:ListLive -Close $script:CloseLive
            Remove-Item -LiteralPath $tf -Force
            $s2 = Test-IdListed -Hint $rootH.H -RootH $rootH.H -ParentId $null -Id $we[0].Id -OpenDir $script:OpenDirLive -List $script:ListLive -Close $script:CloseLive
            T 'the folder that listed a file, asked again by its handle, says it is there, and gone once it is deleted' ($s -eq $true -and $s2 -eq $false) ("$s $s2")
        } finally {
            if ($null -ne $rootH) { & $script:CloseLive $rootH.H }
            & cmd.exe /d /c ('rmdir /s /q "\\?\' + $tmpDir + '\dot."') 2>&1 | Out-Null
            Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    if ($fails) { Write-Output "[FAIL] $fails ioc_hash_check self-test expectation(s) unmet"; exit 1 }
    Write-Output '[OK] ioc_hash_check self-test: a folder that refused to list or a file that could not be hashed is a raised gap (a deferral for C:\Windows\Temp on a standard-user token), never under an [OK] that says nothing matched.'
    exit 0
}
if (-not $IocFile) { 'ioc_hash_check: -IocFile is required.'; exit 1 }
if ($Elevated -lt 0) {
    $Elevated = 0
    try { if ((New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.SecurityIdentifier]'S-1-5-32-544')) { $Elevated = 1 } } catch {}
}

if (-not (Test-Path -LiteralPath $IocFile)) {
    "[WARNING] File hash IOC match NOT performed -- $IocFile not found."
    New-Item "$env:TEMP\dz_iochit_18k_gap.txt" -Force | Out-Null
    return
}

# Parse SHA256|Family|Source rows. Skip comments + blank lines.
$hashTable = @{}
$rowCount = 0
foreach ($line in (Get-Content -LiteralPath $IocFile -EA SilentlyContinue)) {
    $t = $line.Trim()
    if (-not $t -or $t.StartsWith('#')) { continue }
    $parts = $t -split '\|', 3
    if ($parts.Count -lt 1) { continue }
    $h = $parts[0].Trim().ToLower()
    if ($h.Length -ne 64) { continue }  # SHA256 is 64 hex chars
    if ($h -notmatch '^[0-9a-f]{64}$') { continue }
    $family = if ($parts.Count -ge 2) { $parts[1].Trim() } else { '' }
    $source = if ($parts.Count -ge 3) { $parts[2].Trim() } else { '' }
    $hashTable[$h] = "$family ($source)"
    $rowCount++
}

if ($rowCount -eq 0) {
    "[WARNING] File hash IOC match NOT performed -- $IocFile holds no valid SHA256 rows."
    New-Item "$env:TEMP\dz_iochit_18k_gap.txt" -Force | Out-Null
    return
}

# The reader is compiled before anything is walked. Without it the check is
# NOT performed: opening by path follows links, so there is no safe fallback.
# -NoReaderTest is a CI-only hook that takes this path on purpose.
if ($NoReaderTest -or -not (Initialize-IdWalk)) {
    $why = $script:idWalkError
    if ($NoReaderTest) { $why = 'the reader was withheld for a test (-NoReaderTest)' }
    "[WARNING] File hash IOC match NOT performed -- the file reader could not be compiled ($why). This check opens files only by the ID their folder's listing gave, never by a path (a path is followed through a link), so it has no fallback."
    New-Item "$env:TEMP\dz_iochit_18k_gap.txt" -Force | Out-Null
    return
}

# The folders to search: recent drivers (their own files only), then this
# account's TEMP and Downloads and Windows' Temp. -ScanDir is a CI-only hook
# that replaces them all.
# This account's own folders, as written AND as the walk names them: every
# path the walk reports is a walked one (a profile relocated by a junction
# to D:\ is walked under D:\), and "whose folder is it" decides whether a
# refusal is a gap or context, and a denied file a gap or a deferral.
$ownRoots = @(Get-OwnRoots -Dirs @($env:USERPROFILE, $env:TEMP, $env:LOCALAPPDATA) -WalkTo { param($p) [string](Get-FolderRefusal -Path $p -DriveKind $script:DriveKindLive -Attr $script:AttrLive -LinkTarget $script:LinkTargetLive).Path })
$script:ownRoots = $ownRoots
$exts = @('.exe', '.dll', '.sys', '.ps1', '.vbs')
$cutoffUtc = (Get-Date).ToUniversalTime().AddDays(-$RecentUserDays)
$driverCutoffUtc = (Get-Date).ToUniversalTime().AddDays(-$RecentDriverDays)
$keepUser = { param($e) (Test-ExtIn (Get-NameExt ([string]$e.Name)) $exts) -and $e.WriteUtc -gt $cutoffUtc -and [long]$e.Size -lt 650MB }
# An exact extension: -Filter *.sys also matched a file whose 8.3 short name
# ends in .SYS.
$keepDriver = { param($e) (Test-ExtIn (Get-NameExt ([string]$e.Name)) @('.sys')) -and $e.WriteUtc -gt $driverCutoffUtc }
$specs = New-Object System.Collections.ArrayList
if ($ScanDir.Count) { foreach ($d in $ScanDir) { [void]$specs.Add(@{ Path = $d; Keep = $keepUser; NoDescent = $false }) } }
else {
    [void]$specs.Add(@{ Path = (Join-Path $env:SystemRoot 'System32\drivers'); Keep = $keepDriver; NoDescent = $true })
    foreach ($d in @($env:TEMP, (Join-Path $env:USERPROFILE 'Downloads'), (Join-Path $env:LOCALAPPDATA 'Temp'), (Join-Path $env:SystemRoot 'Temp'))) { [void]$specs.Add(@{ Path = $d; Keep = $keepUser; NoDescent = $false }) }
}

$walkClock = [Diagnostics.Stopwatch]::StartNew()
$pause = { param([int]$ms) Start-Sleep -Milliseconds $ms }
# Two budgets: the hashing's, for files being written, and the walk's, for
# folders pending deletion. One spent never starves the other.
$budget = @{ Ms = 10000 }
$walkRetry = @{ Ms = 4000 }
$script:unlisted = @()
$subErrors = 0; $links = @(); $notEntered = @(); $changed = @(); $hashFailed = @()
$refusedOwn = @(); $refusedOther = @(); $overBudget = @(); $deniedFiles = @()
$walks = New-Object System.Collections.ArrayList
$walkedSeen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$seenIds = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
$all = New-Object System.Collections.ArrayList
try {
    foreach ($sp in $specs) {
        $d = ([string]$sp.Path).TrimEnd('\')
        if (-not $d) { continue }
        if ($d -match '^[A-Za-z]:$') { $d = $d + '\' }
        $own = Test-UnderRoots $d $script:ownRoots
        # Walked from the drive root before anything is opened: on a drive of
        # this machine, no link on the way that does not lead to such a path,
        # no name read two ways. A priority folder that is not there is
        # skipped, as it always was.
        $ref = Get-FolderRefusal -Path $d -DriveKind $script:DriveKindLive -Attr $script:AttrLive -LinkTarget $script:LinkTargetLive
        if ($ref.Absent) { continue }
        if ($ref.Why) { $script:unlisted += @{ Dir = $d; Error = ('it ' + [string]$ref.Why); Own = $own; Denied = [bool]$ref.Denied }; continue }
        if (-not $ref.Path) { continue }
        $wp = [string]$ref.Path
        # TEMP is often the 8.3 form of LOCALAPPDATA\Temp: one folder, walked once.
        if (-not $walkedSeen.Add($wp)) { continue }
        $w = Invoke-HashWalk -Root $wp -OpenRoot $script:OpenRootLive -List $script:ListLive -OpenDir $script:OpenDirLive -Close $script:CloseLive -Keep $sp.Keep `
            -OutOfTime { $walkClock.Elapsed.TotalSeconds -ge $WalkBudgetSeconds } -NoDescent:([bool]$sp.NoDescent) -Wait $pause -Budget $walkRetry -WorthRetry { param($p) Test-UnderRoots $p $script:ownRoots }
        if ($w.RootFailed) {
            if (-not $w.RootMissing) { $script:unlisted += @{ Dir = $d; Error = [string]$w.RootWhy; Own = $own; Denied = [bool]$w.RootDenied } }
            continue
        }
        [void]$walks.Add($w)
        foreach ($c in @(Get-NewCandidates -Walk $w -Seen $seenIds)) { [void]$all.Add($c) }
        foreach ($u in @($w.Unopened)) { $hashFailed += (Get-FailedEntry ([string]$u.Path) ([string]$u.Why)) }
        $links += @($w.Links); $notEntered += @($w.NotEntered); $changed += @($w.Changed); $subErrors += [int]$w.SubErrors
        # A subfolder that refused: inside this account's own folders the
        # token does not explain it (a gap); elsewhere Windows or another
        # account protects it (named).
        foreach ($rf in @($w.Refused)) { if (Test-UnderRoots $rf $script:ownRoots) { $refusedOwn += [string]$rf } else { $refusedOther += [string]$rf } }
        if ($w.OutOfTime) { $overBudget += ($d + ': ' + [int]$w.Pending + ' folder(s) not listed after ' + $WalkBudgetSeconds + ' s') }
    }
    $unlisted = @($script:unlisted)
    $links = @(Get-UniqueOrdinal -Items $links)
    $notEntered = @(Get-UniqueOrdinal -Items $notEntered)
    $refusedOwn = @(Get-UniqueOrdinal -Items $refusedOwn)
    $refusedOther = @(Get-UniqueOrdinal -Items $refusedOther)
    $capped = [Math]::Max(0, $all.Count - $MaxFiles)
    $candidates = @($all.ToArray() | Select-Object -First $MaxFiles)
    "[INFO] Local hash IOC check: $($candidates.Count) candidate file(s) vs $rowCount IOC hashes."

    $hits = @()
    $nHashed = 0
    $hashDoor = { param($it) Get-ItemHash -Item $it -Hint $it.Hint -OpenFile $script:OpenFileLive -HashOpen $script:HashOpenLive -Close $script:CloseLive -HandleNow $script:HandleNowLive }
    # Gone only when the folder that listed it, asked again through its
    # handle, no longer lists its ID; a folder that cannot be asked counts as
    # still holding it.
    $existsDoor = { param($it) (Test-IdListed -Hint $it.Hint -RootH $it.Hint -ParentId $it.ParentId -Id $it.Id -OpenDir $script:OpenDirLive -List $script:ListLive -Close $script:CloseLive) -ne $false }
    foreach ($f in $candidates) {
        $r = Get-HashTry -Path $f -Hash $hashDoor -Exists $existsDoor -Wait $pause -Budget $budget
        if ($r.State -eq 'gone') { continue }
        if ($r.State -eq 'changed') { $changed += ((Get-ShortPath ([string]$f.Path)) + ' (' + $r.Why + ')'); continue }
        if ($r.State -ne 'hashed') {
            # Denied, on a standard-user token, outside this account's profile:
            # the token explains it (a deferral). Anything else is a gap.
            if ($r.Why -eq 'access denied' -and $Elevated -ne 1 -and -not (Test-UnderRoots ([string]$f.Path) $script:ownRoots)) { $deniedFiles += [string]$f.Path; continue }
            $hashFailed += (Get-FailedEntry ([string]$f.Path) $r.Why); continue
        }
        $nHashed++
        $h = [string]$r.Hash
        if ($hashTable.ContainsKey($h)) {
            $hits += "  [CRITICAL] $(Get-ShownText ([string]$f.Path)) -- IOC HASH MATCH: $($hashTable[$h]) (sha256 $h)"
        }
    }
} finally {
    foreach ($w in $walks) { & $script:CloseLive $w.Hint }
}

$cov = Get-HashCoverage -Unlisted $unlisted -SubErrors $subErrors -HashFailed $hashFailed -Capped $capped -IsElevated ($Elevated -eq 1) -Changed $changed -Links $links -NotEntered $notEntered `
    -RefusedOwn $refusedOwn -RefusedOther $refusedOther -OutOfTime $overBudget -DeniedFiles $deniedFiles
if ($hits.Count -gt 0) {
    $hits
    "[CRITICAL] Local hash IOC: $($hits.Count) file(s) matched a known-bad hash from ioc_hashes.txt. QUARANTINE IMMEDIATELY."
    New-Item "$env:TEMP\dz_iochit_18k.txt" -Force | Out-Null
} elseif ($cov.Gap) {
    "[OK] Local hash IOC: no matches among the $nHashed file(s) that could be hashed."
} else {
    "[OK] Local hash IOC: no matches against $rowCount known-bad SHA256 hashes ($nHashed file(s) hashed)."
}
foreach ($l in $cov.Lines) { $l }
if ($cov.Gap) { New-Item "$env:TEMP\dz_iochit_18k_gap.txt" -Force | Out-Null }
if ($cov.Deferred -gt 0) { Set-Content -LiteralPath (Join-Path $env:TEMP 'dz_iochit_18k_deferred.txt') -Value '1' -Encoding ASCII }
