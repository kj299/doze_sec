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
# it can be used to hide what is inside) is a raised gap, not churn.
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

param(
    [string]$IocFile = '',
    [int]$MaxFiles = 500,
    [int]$RecentDriverDays = 90,
    [int]$RecentUserDays = 14,
    [string[]]$ScanDir = @(),
    # The whole walk's time budget, declared when spent (a gap, never silence).
    [int]$WalkBudgetSeconds = 300,
    [int]$Elevated = -1,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Continue'

function ConvertTo-LineText {
    param([string]$s, [int]$Max = 200)
    $t = (([string]$s) -replace '[\x00-\x1F\x7F]+', ' ').Trim()
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) + '...' }
    return $t
}

# PURE. $Unlisted: @{ Dir; Error; Own } for priority folders that refused to
# list. Returns @{ Lines; Gap; Deferred }.
function Get-HashCoverage {
    param($Unlisted = @(), [int]$SubErrors = 0, [string[]]$HashFailed = @(), [int]$Capped = 0, [bool]$IsElevated = $true, [string[]]$Unopened = @(), [string[]]$Links = @(), [string[]]$NotEntered = @(),
          [string[]]$RefusedOwn = @(), [string[]]$RefusedOther = @(), [string[]]$OutOfTime = @(), [string[]]$DeniedFiles = @())
    $out = New-Object System.Collections.ArrayList
    $gapDirs = @(); $defDirs = @()
    foreach ($u in @($Unlisted)) { if ($null -eq $u) { continue }; if ((-not $IsElevated) -and (-not $u.Own)) { $defDirs += $u } else { $gapDirs += $u } }
    $hf = @($HashFailed | Where-Object { $_ })
    $parts = @()
    if ($gapDirs.Count) { $parts += ([string]$gapDirs.Count + ' folder(s) could not be listed: ' + ((@($gapDirs | ForEach-Object { (ConvertTo-LineText ([string]$_.Dir)) + ' (' + (ConvertTo-LineText ([string]$_.Error) 80) + ')' })) -join '; ')) }
    if ($hf.Count) { $parts += ([string]$hf.Count + ' file(s) could not be hashed: ' + ((@($hf | Select-Object -First 5 | ForEach-Object { ConvertTo-LineText $_ })) -join '; ') + $(if ($hf.Count -gt 5) { '; and ' + ($hf.Count - 5) + ' more' } else { '' })) }
    $uo = @($Unopened | Where-Object { $_ })
    if ($uo.Count) { $parts += ([string]$uo.Count + ' item(s) Windows lists but this check could not open by name (a trailing dot, space or similar character does this, and can be used to hide what is inside): ' + ((@($uo | Select-Object -First 5 | ForEach-Object { Get-ShortPath $_ })) -join '; ')) }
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
        [void]$out.Add(('[DEFERRED - ADMIN REQUIRED] ' + $defDirs.Count + ' priority folder(s) cannot be listed from a standard-user token: ' + ((@($defDirs | ForEach-Object { ConvertTo-LineText ([string]$_.Dir) })) -join '; ') + ' -- re-run as administrator to hash them.'))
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

# PURE. Is the item at $Path still there? Asked of the folders that hold it,
# never of the item itself: gone only when the nearest folder that answers
# lists no such name. A folder that refuses to answer counts as still
# holding it, and so does a name a folder lists that .NET cannot open (a
# trailing dot or space -- a classic way to hide). $List: { param($dir,
# $name) } returns the entries of $dir matching $name, or throws.
function Test-StillListed {
    param([string]$Path, [scriptblock]$List)
    $t = ([string]$Path).TrimEnd('\', '/')
    for ($i = 0; $i -lt 64; $i++) {
        $cut = [Math]::Max($t.LastIndexOf('\', [StringComparison]::Ordinal), $t.LastIndexOf('/', [StringComparison]::Ordinal))
        if ($cut -lt 1) { return $true }
        $dir = $t.Substring(0, $cut)
        $name = $t.Substring($cut + 1)
        if ($dir.EndsWith(':', [StringComparison]::Ordinal)) { $dir += '\' }
        if ($name.Length -eq 0) { return $true }
        try { return (@(& $List $dir $name).Count -gt 0) }
        catch {
            if (-not (Test-InChain $_.Exception 'System.IO.DirectoryNotFoundException')) { return $true }
        }
        # The folder itself is not there: ask ITS folder about it.
        $t = $t.Substring(0, $cut)
    }
    return $true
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

# PURE. A subfolder the walk could not open: 'churn' when it is gone (its
# folder no longer lists it), 'hidden' when its folder lists it under a name
# ending in a dot or a space -- a name .NET cannot open, a way to hide what
# is inside -- and 'refused' otherwise (recreated mid-walk, a broken link):
# context, not a finding.
function Get-SubfolderVerdict {
    param([string]$Path, [scriptblock]$List)
    if (-not (Test-StillListed -Path $Path -List $List)) { return 'churn' }
    $t = ([string]$Path).TrimEnd('\', '/')
    $cut = [Math]::Max($t.LastIndexOf('\', [StringComparison]::Ordinal), $t.LastIndexOf('/', [StringComparison]::Ordinal))
    if ($cut -lt 1) { return 'refused' }
    $dir = $t.Substring(0, $cut)
    if ($dir.EndsWith(':', [StringComparison]::Ordinal)) { $dir += '\' }
    try { $names = @(& $List $dir $t.Substring($cut + 1)) } catch { return 'refused' }
    foreach ($x in $names) {
        $s = [string]$x
        if (Test-TrailingDropped $s) { return 'hidden' }
    }
    return 'refused'
}

# PURE. One file's hash. $Hash returns the lower-case SHA256 or throws;
# $Exists says whether the file is still there; $Wait pauses (injected, so
# the self-test does not sleep). Only "in use" is tried again -- a denial, a
# path too long or a broken link does not clear up in a second -- and every
# pause comes out of $Budget.Ms, which the whole walk shares, so files held
# open on purpose cannot stretch the audit: once it is spent, a file still in
# use is raised at once. Returns @{ State = hashed | gone | failed; Hash;
# Why; Tries }.
function Get-HashTry {
    param([string]$Path, [scriptblock]$Hash, [scriptblock]$Exists, [scriptblock]$Wait, [hashtable]$Budget, [int]$Tries = 3, [int]$DelayMs = 400)
    $why = ''
    for ($i = 1; $i -le $Tries; $i++) {
        try { return @{ State = 'hashed'; Hash = [string](& $Hash $Path); Why = ''; Tries = $i } }
        catch { $why = Get-HashFailWhy $_.Exception }
        if (-not (& $Exists $Path)) { return @{ State = 'gone'; Hash = ''; Why = ''; Tries = $i } }
        if ($why -ne 'in use by another process' -or $i -ge $Tries -or $null -eq $Budget -or [int]$Budget.Ms -lt $DelayMs) {
            return @{ State = 'failed'; Hash = ''; Why = $why; Tries = $i }
        }
        $Budget.Ms = [int]$Budget.Ms - $DelayMs
        & $Wait $DelayMs
    }
    return @{ State = 'failed'; Hash = ''; Why = $why; Tries = $Tries }
}

# The real door: read with ReadWrite and Delete sharing, so a file another
# process is writing (and lets others read) is hashed, not refused. A file
# that grew or shrank while it was read was being written: what was hashed
# is no file that exists, so it counts as in use and is tried again. The
# CryptoServiceProvider class works where a FIPS policy refuses the managed
# one (.NET 4.6.1 and earlier).
$script:HashOf = {
    param([string]$p)
    $s = [IO.File]::Open($p, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try {
        $len = $s.Length
        $was = [IO.File]::GetLastWriteTimeUtc($p)
        $sha = New-Object System.Security.Cryptography.SHA256CryptoServiceProvider
        try { $d = $sha.ComputeHash($s) } finally { $sha.Dispose() }
        if ($s.Length -ne $len -or [IO.File]::GetLastWriteTimeUtc($p) -ne $was) { throw (New-Object System.IO.IOException('the file changed while it was read', -2147024864)) }
        return (([BitConverter]::ToString($d)) -replace '-', '').ToLower()
    } finally { $s.Dispose() }
}
# The real lister. The name as a search pattern first (cheap in a large
# TEMP); when that finds nothing, the whole folder compared by name, because
# a pattern loses a trailing dot or space -- exactly how such a name hides --
# and .NET drops them from a path it is handed, so a listed name that matches
# only once its trailing dots and spaces are dropped counts as a match too.
$script:ListEntries = {
    param([string]$d, [string]$n)
    # A pattern .NET refuses (one ending in '..') is no answer: fall through
    # to the full listing, which raises what the folder itself raises.
    $quick = @()
    try { $quick = @([IO.Directory]::GetFileSystemEntries($d, $n) | ForEach-Object { [IO.Path]::GetFileName($_) }) } catch { $quick = @() }
    $want = $n.TrimEnd($script:DroppedAtEnd)
    $exact = @($quick | Where-Object { [string]::Equals([string]$_, $n, [StringComparison]::OrdinalIgnoreCase) })
    if ($exact.Count) { return $exact }
    foreach ($e in [IO.Directory]::GetFileSystemEntries($d)) {
        $l = [IO.Path]::GetFileName($e)
        if ([string]::Equals($l, $n, [StringComparison]::OrdinalIgnoreCase) -or [string]::Equals($l.TrimEnd($script:DroppedAtEnd), $want, [StringComparison]::OrdinalIgnoreCase)) { $l }
    }
}
$script:StillThere = { param([string]$p) Test-StillListed -Path $p -List $script:ListEntries }

# The walk, one folder at a time, as file_walk_check's Invoke-Walk does on
# 5.1. It replaced `Get-ChildItem -Recurse`, which on Windows PowerShell 5.1
# stopped with a Win32Exception ("The system cannot find the file
# specified") at a folder named with a trailing dot -- -EA SilentlyContinue
# did not silence it -- so ONE such folder in TEMP cut 18k short (measured,
# #327's run). Here a folder that fails to list loses only itself: its names
# are read without .NET's normalisation and each entry is fetched alone, so
# one name .NET cannot open never hides the files beside it.
#   $ListDir   { param($dir) }  the folder's items, or throws
#   $ListNames { param($dir) }  the full paths of its entries, or throws
#   $GetItem   { param($path) } one item, or throws
#   $Tag       { param($path) } a reparse tag, or $null
#   $Keep      { param($item) } is this file a candidate
#   $Verdict   { param($path) } churn | hidden | refused, for a folder whose
#                               listing and names both failed
# An item: Name, FullName, PSIsContainer, Attributes (and what $Keep reads).
# Returns @{ Files; Unopened; Links; NotEntered; SubErrors; RootFailed }.
function Invoke-HashWalk {
    param([string]$Root, [scriptblock]$ListDir, [scriptblock]$ListNames, [scriptblock]$GetItem, [scriptblock]$Tag, [scriptblock]$Keep, [scriptblock]$Verdict,
          [scriptblock]$OutOfTime = $null, [string[]]$CandidateExts = @())
    $r = @{ Files = (New-Object System.Collections.ArrayList); Unopened = (New-Object System.Collections.ArrayList); Links = (New-Object System.Collections.ArrayList); NotEntered = (New-Object System.Collections.ArrayList); Refused = (New-Object System.Collections.ArrayList); SubErrors = 0; RootFailed = $false; OutOfTime = $false; Pending = 0 }
    $stack = New-Object System.Collections.Stack
    $stack.Push($Root)
    while ($stack.Count -gt 0) {
        # The budget is checked before each folder: what is left is counted.
        if ($null -ne $OutOfTime -and (& $OutOfTime)) { $r.OutOfTime = $true; $r.Pending = $stack.Count; break }
        $dir = [string]$stack.Pop()
        $items = $null
        $failed = $false
        try { $items = @(& $ListDir $dir) } catch { $failed = $true }
        if ($failed) {
            $names = $null
            try { $names = @(& $ListNames $dir) } catch { $names = $null }
            if ($null -eq $names) {
                if ($dir -ne $Root) {
                    $v = & $Verdict $dir
                    if ($v -eq 'hidden') { [void]$r.Unopened.Add($dir) } elseif ($v -ne 'churn') { [void]$r.Refused.Add($dir) }
                } else { $r.RootFailed = $true }
                continue
            }
            $items = New-Object System.Collections.ArrayList
            foreach ($n in $names) {
                $np = [string]$n
                $cut = [Math]::Max($np.LastIndexOf('\', [StringComparison]::Ordinal), $np.LastIndexOf('/', [StringComparison]::Ordinal))
                $leaf = $np.Substring($cut + 1)
                if (Test-TrailingDropped $leaf) { [void]$r.Unopened.Add($np); continue }
                # A device name (NUL, COM1, nul.640 ...): asked for by name it
                # is the device. Named whatever its extension -- from a name
                # alone a folder cannot be told from a file, and a folder can
                # have an extension too.
                if (Test-DeviceName $leaf) { [void]$r.Unopened.Add($np); continue }
                # An entry that cannot be fetched alone is most likely the one
                # that broke the listing: named (a raised gap) while its
                # folder still lists it, churn only once it does not.
                try { [void]$items.Add((& $GetItem $np)) } catch { if ((& $Verdict $np) -ne 'churn') { [void]$r.Unopened.Add($np) } }
            }
        }
        foreach ($it in @($items)) {
            if ($null -eq $it) { continue }
            try {
                $nm = [string]$it.Name
                $fp = [string]$it.FullName
                # A name .NET cannot open, or one Windows reads as a device
                # (NUL, COM1 ...: asked for by name, it is the device): named,
                # never opened or entered -- a folder always, a file when it
                # would have been hashed (WSL makes trailing-dot names, and
                # shell tools a file called nul, that nobody would hash).
                if ((Test-TrailingDropped $nm) -or (Test-DeviceName $nm)) {
                    $tx = ([IO.Path]::GetExtension($nm.TrimEnd($script:DroppedAtEnd))).ToLower()
                    if ($it.PSIsContainer -or @($CandidateExts).Count -eq 0 -or ($CandidateExts -contains $tx)) { [void]$r.Unopened.Add($fp) }
                    continue
                }
                if ($it.PSIsContainer) {
                    # Decided like a file: a link is not followed, and a
                    # reparse folder whose data is not on this disk (offline,
                    # recall on open or on data access) or of a reparse kind
                    # this check does not open is not entered. A folder that is
                    # not a reparse point is entered whatever those bits say
                    # (Get-OpenKind): anyone can set them.
                    $attr = [long]$it.Attributes
                    if (($attr -band 0x441400) -ne 0) {
                        $tg = $null
                        if (($attr -band 0x400) -ne 0) { $tg = & $Tag $fp }
                        $k = Get-OpenKind -Attributes $attr -Tag $tg
                        if ($k -eq 'link') { [void]$r.Links.Add($fp); continue }
                        if ($k -ne 'open') { [void]$r.NotEntered.Add($fp); continue }
                    }
                    $stack.Push($fp)
                } elseif (& $Keep $it) {
                    [void]$r.Files.Add($it)
                }
            } catch { $r.SubErrors++ }
        }
    }
    return $r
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
    $c = Get-HashCoverage -Unlisted @(@{ Dir = 'C:\Users\me\Downloads'; Error = 'UnauthorizedAccessException'; Own = $true }) -IsElevated $false
    T 'the user''s own Downloads refusing to list is a gap on any token' ($c.Gap -and $c.Deferred -eq 0) ($c.Lines -join ' | ')
    $c = Get-HashCoverage -Unlisted @(@{ Dir = 'C:\Windows\Temp'; Error = 'UnauthorizedAccessException'; Own = $false }) -IsElevated $false
    T 'a standard user refused C:\Windows\Temp: a counted deferral, never a row' ((-not $c.Gap) -and $c.Deferred -eq 1) ($c.Lines -join ' | ')
    $c = Get-HashCoverage -Unlisted @(@{ Dir = 'C:\Windows\Temp'; Error = 'denied'; Own = $false }) -IsElevated $true
    T 'an administrator refused a priority folder: a gap' ($c.Gap) ($c.Lines -join ' | ')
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
    T 'a file this account may not read is a gap that says access denied, and is not retried' ($r.State -eq 'failed' -and $r.Why -eq 'access denied' -and $script:hCalls -eq 1 -and $script:waits -eq 0) ("$($r.State) why=$($r.Why) calls=$($script:hCalls)")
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
    T 'a tag given as [uint32], as Get-ReparseTag returns it, decides like the literal' ((Get-OpenKind 0x420 ([uint32]2147483671)) -eq 'open' -and (Get-OpenKind 0x420 ([uint32]2684354572)) -eq 'link' -and (Get-OpenKind 0x420 ([uint32]2415923226)) -eq 'open' -and (Get-OpenKind 0x420 ([uint32]2415919132)) -eq 'unknown') ''
    # A subfolder the walk could not open (Get-SubfolderVerdict), on a
    # pretend disk where C:\W lists 'stash.', 'plain' and nothing else.
    $wl = {
        param($d, $n)
        if ($d -eq 'C:\W') { return @(@('stash.', 'plain', ('nb' + [char]0xA0)) | Where-Object { $_ -eq $n -or $_.TrimEnd($script:DroppedAtEnd) -eq $n.TrimEnd($script:DroppedAtEnd) }) }
        if ($d -eq 'C:\') { return @(@('W') | Where-Object { $_ -eq $n }) }
        throw (New-Object System.Management.Automation.RuntimeException('wrapped', (New-Object System.IO.DirectoryNotFoundException('no such folder'))))
    }
    T 'a subfolder listed with a trailing dot is hidden, a raised gap' ((Get-SubfolderVerdict 'C:\W\stash' $wl) -eq 'hidden' -and (Get-SubfolderVerdict 'C:\W\stash.' $wl) -eq 'hidden') ''
    T 'a subfolder listed under its plain name (recreated, a broken link) is refused context, not hiding' ((Get-SubfolderVerdict 'C:\W\plain' $wl) -eq 'refused') ''
    T 'a subfolder listed with a trailing no-break space is hidden too (.NET drops it as it drops a dot)' ((Get-SubfolderVerdict 'C:\W\nb' $wl) -eq 'hidden') ''
    T 'the trailing characters .NET drops are each recognised, and an ordinary name is not' ((Test-TrailingDropped 'a.') -and (Test-TrailingDropped 'a ') -and (Test-TrailingDropped ('a' + [char]0xA0)) -and (Test-TrailingDropped ('a' + [char]0x85)) -and (Test-TrailingDropped ('a' + [char]0x09)) -and -not (Test-TrailingDropped 'a.b') -and -not (Test-TrailingDropped 'abc') -and -not (Test-TrailingDropped '')) ''
    T 'a subfolder its folder no longer lists is churn' ((Get-SubfolderVerdict 'C:\W\gone' $wl) -eq 'churn') ''
    # The walk, one folder at a time (Invoke-HashWalk), on a pretend tree:
    # R holds a.exe, the folder odd. (a trailing dot), the file x.exe. , the
    # folder sub (b.exe), a link lnk, a cloud folder kept here (c.exe) and a
    # folder of a reparse kind this check does not open (weird).
    function New-WalkItem { param([string]$P, [bool]$Dir = $false, [long]$Attr = 32) [pscustomobject]@{ Name = ($P -split '\\')[-1]; FullName = $P; PSIsContainer = $Dir; Attributes = $Attr; Extension = [IO.Path]::GetExtension($P) } }
    $script:wtree = @{
        'R' = @((New-WalkItem 'R\a.exe'), (New-WalkItem 'R\odd.' $true 16), (New-WalkItem 'R\x.exe.'), (New-WalkItem 'R\sub' $true 16),
                (New-WalkItem 'R\lnk' $true 1040), (New-WalkItem 'R\cloud' $true 1040), (New-WalkItem 'R\weird' $true 1040))
        'R\sub' = @((New-WalkItem 'R\sub\b.exe'))
        'R\cloud' = @((New-WalkItem 'R\cloud\c.exe'))
    }
    $script:wfail = @()
    $wnf = { throw (New-Object System.Management.Automation.RuntimeException('wrapped', (New-Object System.IO.DirectoryNotFoundException('no such folder')))) }
    $wld = { param($d) if ($script:wfail -contains $d) { throw (New-Object System.Management.Automation.RuntimeException('wrapped', (New-Object System.ComponentModel.Win32Exception(2)))) }; if ($script:wtree.ContainsKey($d)) { return $script:wtree[$d] }; & $wnf }
    $wln = { param($d) if ($script:wtree.ContainsKey($d)) { return @($script:wtree[$d] | ForEach-Object { $_.FullName }) }; & $wnf }
    $wgi = { param($p) foreach ($k in @($script:wtree.Keys)) { foreach ($i in $script:wtree[$k]) { if ($i.FullName -eq $p) { return $i } } }; throw 'no such item' }
    $wtg = { param($p) if ($p -eq 'R\lnk') { return [uint32]2684354572 }; if ($p -eq 'R\cloud') { return [uint32]2415919130 }; if ($p -eq 'R\weird') { return [uint32]2415919132 }; return $null }
    $wkp = { param($it) $it.Extension -eq '.exe' }
    $wvd = { param($p) 'refused' }
    function Show-Walk { param($W) ('files=' + ((@($W.Files | ForEach-Object { $_.Name }) | Sort-Object) -join ',') + ' unopened=' + ((@($W.Unopened) | Sort-Object) -join ',') + ' links=' + (@($W.Links) -join ',') + ' notentered=' + (@($W.NotEntered) -join ',') + ' suberrors=' + $W.SubErrors + ' refused=' + (@($W.Refused) -join ',')) }
    $want = 'files=a.exe,b.exe,c.exe unopened=R\odd.,R\x.exe. links=R\lnk notentered=R\weird suberrors=0 refused='
    # Device names: a folder NUL and a file nul.exe are named, never opened
    # (with no extension list given, every file counts -- the list case
    # below shows a plain nul file is not a candidate).
    $script:wtree['R'] = @($script:wtree['R']) + @((New-WalkItem 'R\NUL' $true 16), (New-WalkItem 'R\nul.exe'))
    $want = 'files=a.exe,b.exe,c.exe unopened=R\NUL,R\nul.exe,R\odd.,R\x.exe. links=R\lnk notentered=R\weird suberrors=0 refused='
    $w = Invoke-HashWalk -Root 'R' -ListDir $wld -ListNames $wln -GetItem $wgi -Tag $wtg -Keep $wkp -Verdict $wvd
    T 'the walk: every candidate found, dot-ended names named and never entered, the link not followed, an unknown reparse folder not entered' ((Show-Walk $w) -eq $want) (Show-Walk $w)
    $script:wfail = @('R')
    $w = Invoke-HashWalk -Root 'R' -ListDir $wld -ListNames $wln -GetItem $wgi -Tag $wtg -Keep $wkp -Verdict $wvd
    T 'a folder whose listing fails (the 5.1 Win32Exception) loses nothing: its names are read and each entry is fetched alone' ((Show-Walk $w) -eq $want) (Show-Walk $w)
    $script:wfail = @('R\sub')
    $w = Invoke-HashWalk -Root 'R' -ListDir $wld -ListNames $wln -GetItem $wgi -Tag $wtg -Keep $wkp -Verdict $wvd
    T 'a subfolder whose listing fails still gives up its files' ((Show-Walk $w) -eq $want) (Show-Walk $w)
    # A subfolder whose listing AND names both fail: churn, hidden or refused.
    $script:wfail = @(); $script:wtree['R'] = @((New-WalkItem 'R\a.exe'), (New-WalkItem 'R\gone' $true 16))
    $w = Invoke-HashWalk -Root 'R' -ListDir $wld -ListNames $wln -GetItem $wgi -Tag $wtg -Keep $wkp -Verdict { param($p) 'churn' }
    T 'a subfolder gone mid-walk is churn: nothing raised' ((Show-Walk $w) -eq 'files=a.exe unopened= links= notentered= suberrors=0 refused=') (Show-Walk $w)
    $w = Invoke-HashWalk -Root 'R' -ListDir $wld -ListNames $wln -GetItem $wgi -Tag $wtg -Keep $wkp -Verdict { param($p) 'refused' }
    T 'a subfolder that refuses both ways is named, never dropped or merely counted' ((Show-Walk $w) -eq 'files=a.exe unopened= links= notentered= suberrors=0 refused=R\gone') (Show-Walk $w)
    $w = Invoke-HashWalk -Root 'R' -ListDir $wld -ListNames $wln -GetItem $wgi -Tag $wtg -Keep $wkp -Verdict { param($p) 'hidden' }
    T 'a subfolder its folder lists under a hidden name is named' ((Show-Walk $w) -eq 'files=a.exe unopened=R\gone links= notentered= suberrors=0 refused=') (Show-Walk $w)
    # A listed entry that cannot be fetched alone (when its folder's listing
    # failed): named while its folder still lists it; churn once it does not.
    $script:wfail = @('R'); $script:wtree['R'] = @((New-WalkItem 'R\a.exe'), (New-WalkItem 'R\broken.exe'))
    $wgi2 = { param($p) if ($p -eq 'R\broken.exe') { throw 'cannot be fetched by name' }; & $wgi $p }
    $w = Invoke-HashWalk -Root 'R' -ListDir $wld -ListNames $wln -GetItem $wgi2 -Tag $wtg -Keep $wkp -Verdict { param($p) 'refused' }
    T 'a listed file that cannot be fetched alone is named (a raised gap), never an [INFO] count' ((Show-Walk $w) -eq 'files=a.exe unopened=R\broken.exe links= notentered= suberrors=0 refused=') (Show-Walk $w)
    $w = Invoke-HashWalk -Root 'R' -ListDir $wld -ListNames $wln -GetItem $wgi2 -Tag $wtg -Keep $wkp -Verdict { param($p) 'churn' }
    T 'a file gone between the names and the fetch is churn' ((Show-Walk $w) -eq 'files=a.exe unopened= links= notentered= suberrors=0 refused=') (Show-Walk $w)
    # The priority folder itself giving neither its items nor its names.
    $w = Invoke-HashWalk -Root 'GONE' -ListDir $wld -ListNames $wln -GetItem $wgi -Tag $wtg -Keep $wkp -Verdict { param($p) 'refused' }
    T 'a priority folder that stops answering during the walk is said (RootFailed), never an [INFO] subfolder' ($w.RootFailed -and $w.SubErrors -eq 0) (Show-Walk $w)
    # A folder with the offline bits set but no reparse point: they recall
    # nothing there and anyone can set them, so it is entered and its file
    # hashed (until the re-review of c83a4be it was a gap: a hash hit inside
    # became a WARNING). A reparse folder whose data is not here is not.
    $script:wfail = @(); $script:wtree['R'] = @((New-WalkItem 'R\a.exe'), (New-WalkItem 'R\online' $true 4194320), (New-WalkItem 'R\offline' $true 5136))
    $script:wtree['R\online'] = @((New-WalkItem 'R\online\p.exe'))
    $w = Invoke-HashWalk -Root 'R' -ListDir $wld -ListNames $wln -GetItem $wgi -Tag { param($p) if ($p -eq 'R\offline') { return [uint32]2415919130 }; $null } -Keep $wkp -Verdict $wvd
    T 'a plain folder with offline bits is entered (its payload is hashed); a reparse folder whose data is not here is not entered' ((Show-Walk $w) -eq 'files=a.exe,p.exe unopened= links= notentered=R\offline suberrors=0 refused=') (Show-Walk $w)
    # The walk's time budget: what is left is counted, never silently dropped.
    $script:wtree['R'] = @((New-WalkItem 'R\a.exe'), (New-WalkItem 'R\sub' $true 16), (New-WalkItem 'R\cloud' $true 16))
    $script:ootCalls = 0
    $w = Invoke-HashWalk -Root 'R' -ListDir $wld -ListNames $wln -GetItem $wgi -Tag $wtg -Keep $wkp -Verdict $wvd -OutOfTime { $script:ootCalls++; $script:ootCalls -gt 1 }
    T 'a walk out of time stops, says so, and counts the folders it did not list' ($w.OutOfTime -and $w.Pending -eq 2 -and @($w.Files).Count -eq 1) ("outoftime=$($w.OutOfTime) pending=$($w.Pending) files=$(@($w.Files).Count)")
    # The same names reached by the fallback (the folder's own listing failed,
    # so only its names are known): every device name is named, a folder with
    # an extension included.
    $script:wtree['R'] = @((New-WalkItem 'R\a.exe'), (New-WalkItem 'R\con.d' $true 16)); $script:wfail = @('R')
    $w = Invoke-HashWalk -Root 'R' -ListDir $wld -ListNames $wln -GetItem $wgi -Tag $wtg -Keep $wkp -Verdict $wvd -CandidateExts @('.exe', '.dll', '.sys', '.ps1', '.vbs')
    $script:wfail = @()
    T 'from names alone, a device-named folder with an extension (con.d) is named, never dropped' ((Show-Walk $w) -eq 'files=a.exe unopened=R\con.d links= notentered= suberrors=0 refused=') (Show-Walk $w)
    # A dot-ended FILE is named only when it would have been hashed.
    $script:wtree['R'] = @((New-WalkItem 'R\x.exe.'), (New-WalkItem 'R\notes.txt.'), (New-WalkItem 'R\dir.' $true 16), (New-WalkItem 'R\nul'), (New-WalkItem 'R\aux.dll'))
    $w = Invoke-HashWalk -Root 'R' -ListDir $wld -ListNames $wln -GetItem $wgi -Tag $wtg -Keep $wkp -Verdict $wvd -CandidateExts @('.exe', '.dll', '.sys', '.ps1', '.vbs')
    T 'a dot-ended or device-named file of a hashed kind and a dot-ended folder are named; a dot-ended .txt and a plain nul file are not candidates' ((Show-Walk $w) -eq 'files= unopened=R\aux.dll,R\dir.,R\x.exe. links= notentered= suberrors=0 refused=') (Show-Walk $w)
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
    $c = Get-HashCoverage -Unopened @('C:\Users\me\AppData\Local\Temp\stash.')
    T 'a folder Windows lists but will not open by name is a raised gap that names it' ($c.Gap -and ($c.Lines -join ' ') -match 'could not open by name .*stash\.') ($c.Lines -join ' | ')
    # Gone or still there, asked of the folders (Test-StillListed): a pretend
    # disk where C:\T lists a.ps1 and the folder 'odd.' (which .NET cannot
    # open), C:\T\gone does not exist, and C:\L refuses to list.
    $nf = { throw (New-Object System.Management.Automation.RuntimeException('wrapped', (New-Object System.IO.DirectoryNotFoundException('no such folder')))) }
    $lister = {
        param($d, $n)
        if ($d -eq 'C:\T') { return @(@('a.ps1', 'odd.') | Where-Object { $_ -eq $n }) }
        if ($d -eq 'C:\') { return @(@('T', 'L') | Where-Object { $_ -eq $n }) }
        if ($d -eq 'C:\L') { throw (New-Object System.UnauthorizedAccessException('denied')) }
        & $nf
    }
    T 'a file its folder lists is still there' (Test-StillListed 'C:\T\a.ps1' $lister) ''
    T 'a file its folder does not list is gone' (-not (Test-StillListed 'C:\T\b.ps1' $lister)) ''
    T 'a file whose folder was deleted is gone (the folder above answers without it)' (-not (Test-StillListed 'C:\T\gone\x.ps1' $lister)) ''
    T 'a file under a folder its parent still lists but .NET cannot open is still there' (Test-StillListed 'C:\T\odd.\x.ps1' $lister) ''
    T 'a file under a folder that refuses to list counts as still there' (Test-StillListed 'C:\L\x.ps1' $lister) ''
    # The real reader and the real folder probe, on a scratch file.
    $tmpDir = Join-Path ([IO.Path]::GetTempPath()) ('dz_18k_st_' + $PID)
    try {
        $null = New-Item -ItemType Directory -Path $tmpDir -Force
        $tf = Join-Path $tmpDir 'w.ps1'
        [IO.File]::WriteAllText($tf, 'dz 18k self-test')
        $want = (Get-FileHash -LiteralPath $tf -Algorithm SHA256).Hash.ToLower()
        T 'the reader gives the same SHA256 as Get-FileHash' ((& $script:HashOf $tf) -eq $want) ''
        # A writer that lets others read: Get-FileHash's own FileShare.Read
        # conflicts with it on Windows; this reader does not.
        $w = [IO.File]::Open($tf, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::Read)
        try {
            $got = ''; try { $got = & $script:HashOf $tf } catch { $got = 'threw: ' + $_.Exception.Message }
            T 'a file another process holds open for writing, letting others read, is hashed' ($got -eq $want) $got
            # On Windows the case must reproduce the defect it guards against,
            # or it passes for the wrong reason (sharing modes are not
            # enforced elsewhere).
            if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
                $gfh = 'hashed'; try { $null = Get-FileHash -LiteralPath $tf -Algorithm SHA256 -ErrorAction Stop } catch { $gfh = 'refused' }
                T 'on Windows, Get-FileHash refuses that same file (the defect this reader avoids)' ($gfh -eq 'refused') $gfh
            }
        } finally { $w.Dispose() }
        T 'the folder probe sees a file that is there' (& $script:StillThere $tf) ''
        T 'the folder probe says gone for a file the folder does not hold' (-not (& $script:StillThere (Join-Path $tmpDir 'absent.ps1'))) ''
        T 'the folder probe says gone for a file whose folder does not exist' (-not (& $script:StillThere (Join-Path $tmpDir 'no_such_dir\x.ps1'))) ''
        # A folder whose name ends in a dot (Windows needs \\?\ to make one;
        # elsewhere it is an ordinary name): asked by the name .NET would
        # hand over, without the dot, the folder above still lists it.
        if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
            $null = New-Item -ItemType Directory -Path (Join-Path $tmpDir 'hid.') -Force
            T 'a folder listed with a trailing dot is still there when asked for without it' (& $script:StillThere (Join-Path (Join-Path $tmpDir 'hid') 'x.ps1')) ''
        }
    } finally { Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue }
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

# Build candidate file list. Each priority folder must answer when asked to
# list itself; a subfolder that refuses is counted. -ScanDir is a CI-only hook
# that replaces the user folders.
$candidates = New-Object System.Collections.Generic.List[object]
$unlisted = @(); $subErrors = 0; $unopened = @(); $links = @(); $notEntered = @()
$ownRoots = @(@($env:USERPROFILE, $env:TEMP, $env:LOCALAPPDATA) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') + '\' })
function Test-ListDir {
    param([string]$Dir)
    try { $null = [IO.Directory]::GetFileSystemEntries($Dir); return $true }
    catch [System.IO.DirectoryNotFoundException] { return $false }
    catch {
        $x = $_.Exception; if ($x.InnerException) { $x = $x.InnerException }
        $own = @($script:ownRoots | Where-Object { ($Dir.TrimEnd('\') + '\').StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
        $script:unlisted += @{ Dir = $Dir; Error = $x.GetType().Name; Own = $own }
        return $false
    }
}
$script:ownRoots = $ownRoots
$driverDir = Join-Path $env:SystemRoot 'System32\drivers'
if (-not $ScanDir.Count -and (Test-ListDir $driverDir)) {
    Get-ChildItem -LiteralPath $driverDir -Filter *.sys -Force -EA SilentlyContinue |
        Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-$RecentDriverDays) } |
        ForEach-Object { $candidates.Add($_) }
}
$userDirs = if ($ScanDir.Count) { $ScanDir } else { @(
    $env:TEMP,
    (Join-Path $env:USERPROFILE 'Downloads'),
    (Join-Path $env:LOCALAPPDATA 'Temp'),
    (Join-Path $env:SystemRoot 'Temp')
) }
$exts = @('.exe', '.dll', '.sys', '.ps1', '.vbs')
# TEMP is often the 8.3 form of LOCALAPPDATA\Temp: compare folders by their
# long path, or every file in it is hashed (and counted) twice.
$fullDirs = New-Object System.Collections.ArrayList
foreach ($d in ($userDirs | Where-Object { $_ })) {
    $full = $d
    try { $full = (Get-Item -LiteralPath $d -Force -ErrorAction Stop).FullName } catch {}
    # A drive root keeps its backslash: 'R:' alone is R:'s current folder.
    $full = $full.TrimEnd('\')
    if ($full -match '^[A-Za-z]:$') { $full = $full + '\' }
    [void]$fullDirs.Add($full)
}
$uniqDirs = @(Get-UniqueOrdinal -Items @($fullDirs.ToArray()) -IgnoreCase)
# One folder's items: -Force, so hidden and system files are listed; a path
# too long is asked again in the form Windows takes at any length.
$script:ListDirLive = {
    param([string]$x)
    # Collected first, handed over only whole: a listing that fails halfway
    # and is asked again through \\?\ must not hand over its first half twice.
    $got = $null
    try { $got = @(Get-ChildItem -LiteralPath $x -Force -ErrorAction Stop) }
    catch {
        if ((Test-InChain $_.Exception 'System.IO.PathTooLongException') -and -not $x.StartsWith('\\')) { $got = @(Get-ChildItem -LiteralPath ('\\?\' + $x) -Force -ErrorAction Stop) }
        else { throw }
    }
    $got
}
$walkClock = [Diagnostics.Stopwatch]::StartNew()
$refusedOwn = @(); $refusedOther = @(); $overBudget = @(); $deniedFiles = @()
$cutoff = (Get-Date).AddDays(-$RecentUserDays)
foreach ($d in $uniqDirs) {
    if (-not (Test-ListDir $d)) { continue }
    # -Force: a hidden or system file is a candidate like any other -- without
    # it, setting the hidden attribute was enough to stay out of 18k.
    $w = Invoke-HashWalk -Root $d -ListDir $script:ListDirLive -ListNames { param([string]$x) [IO.Directory]::GetFileSystemEntries($x) } `
        -GetItem { param([string]$x) Get-Item -LiteralPath $x -Force -ErrorAction Stop } -Tag { param([string]$x) Get-ReparseTag $x } `
        -Keep { param($it) ($exts -contains ([string]$it.Extension).ToLower()) -and $it.LastWriteTime -gt $cutoff -and $it.Length -lt 650MB } `
        -Verdict { param([string]$x) Get-SubfolderVerdict -Path $x -List $script:ListEntries } `
        -OutOfTime { $walkClock.Elapsed.TotalSeconds -ge $WalkBudgetSeconds } -CandidateExts $exts
    foreach ($f in $w.Files) { $candidates.Add($f) }
    $unopened += @($w.Unopened); $links += @($w.Links); $notEntered += @($w.NotEntered); $subErrors += [int]$w.SubErrors
    # A subfolder that refused to list: inside this account's own folders the
    # token does not explain it (a gap); elsewhere Windows or another account
    # protects it (named).
    foreach ($rf in @($w.Refused)) { if (Test-UnderRoots $rf $script:ownRoots) { $refusedOwn += [string]$rf } else { $refusedOther += [string]$rf } }
    if ($w.OutOfTime) { $overBudget += ($d + ': ' + [int]$w.Pending + ' folder(s) not listed after ' + $WalkBudgetSeconds + ' s') }
    # The priority folder itself answered Test-ListDir a moment ago and then
    # gave neither its items nor its names: a priority-folder gap.
    if ($w.RootFailed) { $script:unlisted += @{ Dir = $d; Error = 'it stopped answering during the walk'; Own = (@($script:ownRoots | Where-Object { ($d.TrimEnd('\') + '\').StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0) } }
}
$unlisted = @($script:unlisted)
$unopened = @(Get-UniqueOrdinal -Items $unopened)
$links = @(Get-UniqueOrdinal -Items $links)
$notEntered = @(Get-UniqueOrdinal -Items $notEntered)
$refusedOwn = @(Get-UniqueOrdinal -Items $refusedOwn)
$refusedOther = @(Get-UniqueOrdinal -Items $refusedOther)

# Each file once, by character code, in the order the walk found them
# (drivers, then each priority folder): never by language rules.
$seenFiles = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
$allList = New-Object System.Collections.ArrayList
foreach ($c in $candidates) { if ($seenFiles.Add([string]$c.FullName)) { [void]$allList.Add($c) } }
$all = @($allList.ToArray())
$capped = [Math]::Max(0, $all.Count - $MaxFiles)
$candidates = @($all | Select-Object -First $MaxFiles)
"[INFO] Local hash IOC check: $($candidates.Count) candidate file(s) vs $rowCount IOC hashes."

$hits = @()
$hashFailed = @()
$pause = { param([int]$ms) Start-Sleep -Milliseconds $ms }
$budget = @{ Ms = 10000 }
$nHashed = 0
foreach ($f in $candidates) {
    # A link, or a file whose data is not on this disk, is named and never
    # opened; the tag is read only for a reparse point, from the listing.
    $attr = [long]$f.Attributes
    $fileTag = $null
    if (($attr -band 0x400) -ne 0) { $fileTag = Get-ReparseTag $f.FullName }
    $kind = Get-OpenKind -Attributes $attr -Tag $fileTag
    if ($kind -ne 'open') { $hashFailed += (Get-FailedEntry $f.FullName (Get-NotOpenedWhy $kind)); continue }
    # Removed since it was listed: churn. Still refusing after the retries:
    # not hashed, named with the reason.
    $r = Get-HashTry -Path $f.FullName -Hash $script:HashOf -Exists $script:StillThere -Wait $pause -Budget $budget
    if ($r.State -eq 'gone') { continue }
    if ($r.State -ne 'hashed') {
        # Denied, on a standard-user token, outside this account's profile:
        # the token explains it (a deferral). Anything else is a gap.
        if ($r.Why -eq 'access denied' -and $Elevated -ne 1 -and -not (Test-UnderRoots $f.FullName $script:ownRoots)) { $deniedFiles += [string]$f.FullName; continue }
        $hashFailed += (Get-FailedEntry $f.FullName $r.Why); continue
    }
    $nHashed++
    $h = [string]$r.Hash
    if ($hashTable.ContainsKey($h)) {
        $hits += "  [CRITICAL] $($f.FullName) -- IOC HASH MATCH: $($hashTable[$h]) (sha256 $h)"
    }
}

$cov = Get-HashCoverage -Unlisted $unlisted -SubErrors $subErrors -HashFailed $hashFailed -Capped $capped -IsElevated ($Elevated -eq 1) -Unopened $unopened -Links $links -NotEntered $notEntered `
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
