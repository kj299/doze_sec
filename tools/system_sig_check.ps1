# system_sig_check.ps1 -- a program in System32 or SysWOW64 that is not
# Windows' own file (T1554). Section 14.
#
# WHY: system_swap_check.ps1 reads the name each program says it was built
# under, and a file can say anything. A program altered in place, or another
# file under a Windows program's name, loses Windows' own signature. Nothing
# read the signature of every program there.
#
# THE RULE (pure, in Get-SigGrade, pinned by -SelfTest). MEASURED on build
# 26100: of 1,004 programs, 994 are validly signed AND marked by Windows as
# part of the operating system (IsOSBinary); the other ten are Docker, two
# debugging tools, a Defender installer stub and a taskbar helper, and Windows
# keeps no program of those names in its component store (WinSxS).
#   * part of Windows and signed by Microsoft -> fine;
#   * anything else under a name the component store DOES hold is not the file
#     Windows put there -> CRITICAL; a WARNING when it is validly signed with
#     a Microsoft name that is not Windows' own;
#   * no valid signature, and no such name in the store (Docker's own programs
#     are like this) -> WARNING;
#   * validly signed as "Microsoft Windows" but not part of Windows -> WARNING.
#     MEASURED: a made-up signer of that name reads Valid once this PC trusts
#     its root certificate, and is not marked as part of Windows;
#   * validly signed by anyone else -> listed as [INFO], not cleared;
#   * a signature Windows could not judge, a file or folder that could not be
#     read, and a store that could not be listed are gaps: raised, or deferred
#     when a standard-user token was refused;
#   * MANY failures are a different claim from some: when Windows' signature
#     catalogs do not answer, nearly every program reads as unsigned. That is
#     one raised gap, never hundreds of findings.
# LIMITS: an older genuine Windows program is validly signed and passes; DLLs
# and subfolders are not read; links and names ending in a space or a dot are
# judged by system_swap_check.ps1, and the sign-in screen's programs in
# Section 17. Someone with administrator rights who also removes the copy
# in the component store gets the WARNING instead of the CRITICAL.
#
# Cost: 83 s on the runner when nothing was in memory yet, 9 s when it was.
#
# Markers: dz_syssig_hit (CRITICAL) / _odd (WARNING) / _gap / _deferred /
# _done (written last).
#
# Usage:
#   powershell -File tools\system_sig_check.ps1 [-MarkerDir <dir>] [-Elevated 0|1]
#   powershell -File tools\system_sig_check.ps1 -SelfTest   (reads no file)
#
# Windows PowerShell 5.1 compatible; pure ASCII. Read-only.

[CmdletBinding()]
param(
    [string]$MarkerDir = $env:TEMP,
    [int]$Elevated = -1,
    [int]$BudgetSeconds = 420,
    # Only CI changes this: scratch folders standing in for System32.
    [string[]]$Dirs,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Continue'
if (-not $MarkerDir) { $MarkerDir = [IO.Path]::GetTempPath() }

# Two Microsoft publishers sign other companies' files.
$script:ForOthers = 'CN=Microsoft (Windows Hardware Compatibility Publisher|3rd Party Application Component)'
# Graded in Section 17, by tools\accessibility_backdoor_check.ps1.
$script:SignIn = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
foreach ($n in 'sethc.exe', 'utilman.exe', 'osk.exe', 'magnify.exe', 'narrator.exe', 'displayswitch.exe', 'atbroker.exe', 'easeofaccessdialog.exe') { [void]$script:SignIn.Add($n) }
# This many unsigned programs, and a quarter of all: the catalogs did not answer.
$script:ManyAtLeast = 40

function Write-Marker {
    param([string]$Name, [string]$Sev)
    if (-not $Sev) { return }
    if (-not (Test-Path -LiteralPath $MarkerDir)) {
        New-Item -ItemType Directory -Path $MarkerDir -Force -ErrorAction Stop | Out-Null
    }
    Set-Content -LiteralPath (Join-Path $MarkerDir ("dz_{0}.txt" -f $Name)) -Value $Sev -Encoding ASCII -ErrorAction Stop
}

# Anything outside plain ASCII is printed by its number, so a look-alike
# character cannot pass for a plain one.
function ConvertTo-PrintableText {
    param([string]$s)
    $sb = New-Object Text.StringBuilder
    foreach ($c in $s.ToCharArray()) {
        if ([int]$c -ge 0x20 -and [int]$c -le 0x7E) { [void]$sb.Append($c) } else { [void]$sb.Append(('<U+{0:X4}>' -f [int]$c)) }
        if ($sb.Length -gt 260) { [void]$sb.Append('...'); break }
    }
    return $sb.ToString()
}

# PURE. A FILE name as it is compared: lower case, nothing trimmed, because
# "sethc.exe " is not sethc.exe.
function Get-FileKey {
    param([string]$s)
    if (-not [regex]::IsMatch($s, '^[\x20-\x7E]*\z')) { return $s }
    return $s.ToLowerInvariant()
}

# PURE. Who signed it: 'windows' (CN is exactly Microsoft Windows) |
# 'microsoft' (Microsoft's own, another name) | 'other'.
function Get-SignerKind {
    param([string]$Subject)
    if ($Subject -cnotmatch '(^|,\s*)O=Microsoft Corporation\s*(,|\z)' -or $Subject -cmatch $script:ForOthers) { return 'other' }
    if ($Subject -cmatch '^CN=Microsoft Windows\s*,') { return 'windows' }
    return 'microsoft'
}

# PURE. Has this file a valid signature? 'valid' | 'none' | 'unread'.
function Get-SigState {
    param($F)
    if ([string]$F.Error) { return 'unread' }
    switch -CaseSensitive ([string]$F.Status) {
        'Valid' { if ([string]$F.Signer) { return 'valid' } else { return 'unread' } }
        'NotSigned' { return 'none' }
        'HashMismatch' { return 'none' }
        'NotTrusted' { return 'none' }
        # A signer whose root this PC does not trust reads as UnknownError
        # (MEASURED); without a signer the file could not be judged.
        'UnknownError' { if ([string]$F.Signer) { return 'none' } else { return 'unread' } }
        default { return 'unread' }
    }
}

# PURE. One program: @{ Status; Signer; Os; Error }. $Store: does the
# component store hold a program of this name? 'yes' | 'no' | 'unknown'.
# -> 'ok' | 'hit' | 'odd' | 'listed' | 'unread' | 'nostore'.
function Get-SigGrade {
    param($F, [string]$Store)
    $s = Get-SigState $F
    if ($s -ceq 'unread') { return 'unread' }
    $who = Get-SignerKind ([string]$F.Signer)
    if ($s -ceq 'valid') {
        if ($F.Os -eq $true -and $who -cne 'other') { return 'ok' }
        if ($Store -ceq 'yes') { if ($who -ceq 'microsoft' -or [string]$F.Signer -cmatch $script:ForOthers) { return 'odd' } else { return 'hit' } }
        if ($who -ceq 'windows') { return 'odd' }
        if ($Store -cne 'no') { return 'nostore' }
        return 'listed'
    }
    if ($Store -ceq 'yes') { return 'hit' }
    return 'odd'
}

# PURE. What is wrong with the signature, for a person.
function Get-SigWords {
    param($F)
    $by = ConvertTo-PrintableText ([string]$F.Signer)
    switch -CaseSensitive ([string]$F.Status) {
        'NotSigned' { return 'it has no signature' }
        'HashMismatch' { return ('it was changed after it was signed (signer ' + $by + ')') }
        'Valid' { return ('it is validly signed, but not as part of Windows (signer ' + $by + ')') }
        default { return ('it carries a signature this PC does not trust (' + (ConvertTo-PrintableText ([string]$F.Status)) + ', signer ' + $(if ($by) { $by } else { 'unknown' }) + ')') }
    }
}

# PURE. Names Windows has a program of, from the store: @{ State =
# 'ok'|'part'|'none'; Names }. A name found is found; one not found is 'no' only when
# every folder of the store answered.
function Get-StoreAnswer {
    param($Store, [string]$Name)
    if ($null -eq $Store) { return 'unknown' }
    if ($Store.Names -and $Store.Names.Contains((Get-FileKey $Name))) { return 'yes' }
    if ([string]$Store.State -ceq 'ok') { return 'no' }
    return 'unknown'
}

function Get-CappedList {
    param($Items)
    $a = @($Items)
    $t = (@($a | Select-Object -First 40) -join '; ')
    if ($a.Count -gt 40) { $t += ('; and ' + [string]($a.Count - 40) + ' more') }
    return $t
}

# PURE. $Folders: @( @{ Dir; State = ok|missing|unreadable; Error; Denied;
# Required; Left; Skipped; Files = @( @{ Name; Path; Status; Signer; Os; Error; Denied;
# Facts } ) } ). $Store: see Get-StoreAnswer; Error and Denied say why it is not 'ok'.
# Returns @{ Lines; Hit; Odd; Gap; Deferred }.
function Get-SigVerdict {
    param($Folders, $Store, [bool]$IsElevated)
    $out = New-Object System.Collections.ArrayList
    $unread = New-Object System.Collections.ArrayList
    $denied = New-Object System.Collections.ArrayList
    $listed = New-Object System.Collections.ArrayList
    $r = @{ Hit = $false; Odd = $false; Gap = $false; Deferred = $false }
    $read = 0; $answered = 0; $skipped = 0; $noStore = 0
    # Many at once: the catalogs, not the programs. Only 'no signature' and
    # 'not part of Windows under Windows' own name' can come from that.
    $total = 0; $many = 0
    foreach ($d in @($Folders)) { foreach ($f in @($d.Files)) { if ($null -ne $f) { $total++; if (Test-CatalogShape $f) { $many++ } } } }
    $noCatalogs = ($many -ge $script:ManyAtLeast -and ($many * 4) -ge $total)
    foreach ($d in @($Folders)) {
        if ($null -eq $d) { continue }
        $dir = ConvertTo-PrintableText ([string]$d.Dir)
        if ([string]$d.State -ceq 'missing' -and $d.Required) { [void]$unread.Add(($dir + ' (not found, and every Windows has it)')); continue }
        if ([string]$d.State -ceq 'missing') { [void]$out.Add(('[INFO] ' + $dir + ' is not on this Windows, so it was not checked.')); continue }
        if ([string]$d.State -cne 'ok') {
            $t = $dir + ' (the folder could not be listed: ' + $(if ([string]$d.Error) { ConvertTo-PrintableText ([string]$d.Error) } else { 'no result' }) + ')'
            if ($d.Denied) { [void]$denied.Add($t) } else { [void]$unread.Add($t) }
            continue
        }
        $answered++; $skipped += [int]$d.Skipped
        if (@($d.Files).Count -eq 0 -and [int]$d.Left -eq 0) { [void]$unread.Add(($dir + ' (it listed no program, and Windows keeps hundreds there)')) }
        if ([int]$d.Left -gt 0) { [void]$unread.Add(($dir + ' (the time budget ran out with ' + [string]$d.Left + ' program(s) not looked at)')) }
        foreach ($f in @($d.Files)) {
            if ($null -eq $f) { continue }
            if ($noCatalogs -and (Test-CatalogShape $f)) { continue }
            $p = ConvertTo-PrintableText ([string]$f.Path)
            $has = Get-StoreAnswer $Store ([string]$f.Name)
            $facts = $(if ([string]$f.Facts) { ' [' + (ConvertTo-PrintableText ([string]$f.Facts)) + ']' } else { '' })
            switch (Get-SigGrade $f $has) {
                'ok' { $read++ }
                'hit' {
                    $read++; $r.Hit = $true
                    [void]$out.Add(('[CRITICAL] ' + $p + ' is not the file Windows put there: Windows has a program of this name, and ' + (Get-SigWords $f) + ' (T1554).' + $facts))
                }
                'odd' {
                    $read++; $r.Odd = $true
                    $tail = $(switch ($has) {
                            'yes' { 'Windows has a program of this name, so this may not be the file Windows put there' }
                            'no' { 'Windows keeps no program of this name in its component store, so it is most likely something installed later' }
                            default { 'whether Windows has a program of this name could not be told' }
                        })
                    if ([string]$f.Status -ceq 'Valid' -and $has -cne 'yes') { $tail = 'a file Microsoft signs with that name is marked as part of Windows, and this one is not, so the signer may be made up' }
                    [void]$out.Add(('[WARNING] ' + $p + ' is a program in a Windows system folder, and ' + (Get-SigWords $f) + '; ' + $tail + ' (T1554).' + $facts))
                }
                'listed' { $read++; [void]$listed.Add(($p + ' (' + $(if ([string]$f.Signer) { ConvertTo-PrintableText (([string]$f.Signer) -creplace '^CN=("[^"]*"|[^,]*).*\z', '$1') } else { 'no signer' }) + ')')) }
                'nostore' { $read++; $noStore++; [void]$listed.Add($p) }
                default {
                    $t = $p + ' (' + $(if ([string]$f.Error) { ConvertTo-PrintableText ([string]$f.Error) } else { 'Windows could not judge its signature: ' + (ConvertTo-PrintableText ([string]$f.Status)) }) + ')'
                    if ($f.Denied) { [void]$denied.Add($t) } else { [void]$unread.Add($t) }
                }
            }
        }
    }
    if ($r.Hit) { [void]$out.Add('[INFO] A program altered in place, another file under its name, and a damaged disk all read this way. Changing a file there needs administrator rights, so treat this PC as compromised until you know what did it. Keep a copy of the file first; then sfc /scannow, run as administrator, puts Windows'' own file back.') }
    if ($listed.Count) { [void]$out.Add(('[INFO] Validly signed, but not part of Windows (listed, not cleared; products and Microsoft''s own tools install programs here): ' + (Get-CappedList $listed) + '.')) }
    if ($noCatalogs) { [void]$unread.Add(([string]$many + ' of ' + [string]$total + ' programs, which read as not signed by Windows (so many at once usually means that Windows'' signature catalogs did not answer: look at the Cryptographic Services service; if it is running, treat it as programs altered in bulk)')) }
    if ($noStore) {
        $t = [string]$noStore + ' validly signed program(s) that are not part of Windows (its component store could not be listed in full, so whether Windows has a program of that name is not known: ' + $(if ($null -ne $Store -and [string]$Store.Error) { ConvertTo-PrintableText ([string]$Store.Error) } else { 'no result' }) + ')'
        if ($null -ne $Store -and $Store.Denied) { [void]$denied.Add($t) } else { [void]$unread.Add($t) }
    }
    # A refusal is the token's doing only on a standard-user token.
    if ($IsElevated) { foreach ($x in $denied) { [void]$unread.Add($x) } }
    elseif ($denied.Count) {
        $r.Deferred = $true
        [void]$out.Add(('[DEFERRED - ADMIN REQUIRED] ' + [string]$denied.Count + ' could not be read by a standard user: ' + (Get-CappedList $denied) + '.'))
    }
    if ($answered -eq 0 -and $unread.Count -eq 0 -and -not $r.Deferred) { [void]$unread.Add('no system folder answered') }
    if ($unread.Count) {
        $r.Gap = $true
        [void]$out.Add(('[WARNING] System program signature check NOT performed ' + $(if ($read) { 'in full ' } else { '' }) + '-- ' + [string]$unread.Count + ' could not be judged: ' + (Get-CappedList $unread) + ', so an altered program among them would go unseen (T1554).'))
    }
    if (-not ($r.Hit -or $r.Odd -or $r.Gap -or $r.Deferred)) { [void]$out.Add(('[OK] No altered or unsigned program was found in the Windows system folders (' + [string]$read + ' programs read' + $(if ($skipped) { '; ' + [string]$skipped + ' not read here: links, odd names and the sign-in screen''s, which the check above and Section 17 judge' } else { '' }) + ').')) }
    else { [void]$out.Add(('[INFO] System program signatures: ' + [string]$read + ' programs read.')) }
    $r.Lines = @($out.ToArray())
    return $r
}

# PURE. The two shapes a missing catalog gives a genuine Windows program.
function Test-CatalogShape {
    param($F)
    if ([string]$F.Error) { return $false }
    if ([string]$F.Status -ceq 'NotSigned') { return $true }
    return ([string]$F.Status -ceq 'Valid' -and $F.Os -ne $true -and (Get-SignerKind ([string]$F.Signer)) -ceq 'windows')
}

# Live. Does the folder, asked again, still list this name? Only a folder that
# answers without it makes a file gone; no answer means it is still there.
function Test-StillListed {
    param([string]$Dir, [string]$Name)
    try { return (@(Get-ChildItem -LiteralPath $Dir -Force -ErrorAction Stop | Where-Object { [string]::Equals([string]$_.Name, $Name, 'Ordinal') }).Count -gt 0) } catch { return $true }
}

# Live. When it was written, how big it is and its hash, to look it up.
function Get-FileFacts {
    param($Item)
    $t = ''
    try { $t = [string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0} bytes; written {1:yyyy-MM-dd HH:mm} UTC, created {2:yyyy-MM-dd HH:mm} UTC', $Item.Length, $Item.LastWriteTimeUtc, $Item.CreationTimeUtc) } catch { $t = 'size and times not read' }
    $sha = $null; $fs = $null
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        $fs = New-Object IO.FileStream($Item.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        $t += '; SHA256 ' + ([BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '')
    } catch { $t += '; hash not read' } finally { if ($fs) { $fs.Dispose() }; if ($sha) { $sha.Dispose() } }
    return $t
}

# Live. Every program name the component store holds. Only the store's own
# folders are listed; nothing in them is opened.
function Read-StoreNames {
    param([string]$Path)
    $s = @{ State = 'ok'; Error = ''; Denied = $false; Names = (New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)) }
    $subs = @()
    try { $subs = [IO.Directory]::GetDirectories($Path) }
    catch { $x = $_.Exception; while ($x.InnerException) { $x = $x.InnerException }; $s.State = 'none'; $s.Error = $x.Message; $s.Denied = ($x -is [UnauthorizedAccessException]); return $s }
    if ($subs.Count -eq 0) { $s.State = 'none'; $s.Error = 'it lists no folder'; return $s }
    $other = $false
    foreach ($d in $subs) {
        try {
            foreach ($p in [IO.Directory]::GetFiles($d)) { if ($p -cmatch '\.([eE][xX][eE]|[sS][cC][rR]|[cC][oO][mM])\z') { [void]$s.Names.Add((Get-FileKey ([IO.Path]::GetFileName($p)))) } }
        } catch {
            $x = $_.Exception; while ($x.InnerException) { $x = $x.InnerException }
            # Removed while the audit ran (servicing does that).
            if ($x -is [IO.DirectoryNotFoundException]) { continue }
            $s.State = 'part'; $s.Error = $x.Message
            if ($x -is [UnauthorizedAccessException]) { $s.Denied = $true } else { $other = $true }
        }
    }
    if ($other) { $s.Denied = $false }
    return $s
}

# Live. One folder's programs. $SkipSignIn: Section 17 grades those.
function Read-SigFolder {
    param([string]$Dir, [bool]$SkipSignIn, $Watch)
    $d = @{ Dir = $Dir; State = 'ok'; Error = ''; Denied = $false; Left = 0; Skipped = 0; Files = @() }
    $items = @()
    try { $items = @(Get-ChildItem -LiteralPath $Dir -Force -ErrorAction Stop) }
    catch [System.Management.Automation.ItemNotFoundException] { $d.State = 'missing'; return $d }
    catch {
        $d.State = 'unreadable'; $d.Error = ($_.Exception.GetType().Name + ': ' + $_.Exception.Message)
        $d.Denied = ($_.Exception -is [UnauthorizedAccessException]); return $d
    }
    $files = New-Object System.Collections.ArrayList
    foreach ($it in $items) {
        if ($it.PSIsContainer) { continue }
        $n = [string]$it.Name
        if ($n -cnotmatch '\.([eE][xX][eE]|[sS][cC][rR]|[cC][oO][mM])[ .]*\z') { continue }
        # The swapped-program check judges a link and a name ending in a
        # space or a dot; neither is opened here.
        if ($n -cmatch '[ .]\z' -or ($it.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or ($SkipSignIn -and $script:SignIn.Contains((Get-FileKey $n)))) { $d.Skipped++; continue }
        if ($Watch.Elapsed.TotalSeconds -gt $BudgetSeconds) { $d.Left++; continue }
        $f = @{ Name = $n; Path = ($Dir + '\' + $n); Status = ''; Signer = ''; Os = $null; Error = ''; Denied = $false; Facts = ''; Item = $it }
        try {
            $s = Get-AuthenticodeSignature -LiteralPath $f.Path -ErrorAction Stop
            $f.Status = [string]$s.Status; $f.Os = $s.IsOSBinary
            if ($s.SignerCertificate) { $f.Signer = [string]$s.SignerCertificate.Subject }
        } catch { $f.Error = $_.Exception.GetType().Name + ': ' + $_.Exception.Message }
        if ((Get-SigState $f) -ceq 'unread') {
            # Why: the signature call does not say that a file was refused.
            try { $fs = New-Object IO.FileStream($f.Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)); $fs.Dispose() }
            catch {
                $x = $_.Exception; while ($x.InnerException) { $x = $x.InnerException }
                # Replaced while the audit ran: ordinary, and not a gap.
                if ($x -is [IO.FileNotFoundException] -and -not (Test-StillListed $Dir $n)) { continue }
                $f.Error = $x.Message; $f.Denied = ($x -is [UnauthorizedAccessException])
            }
        }
        [void]$files.Add($f)
    }
    $d.Files = @($files.ToArray())
    return $d
}

if ($SelfTest) {
    $fails = 0
    function T { param([string]$Name, [bool]$Ok, [string]$Got)
        if ($Ok) { Write-Output "[OK]   $Name" } else { Write-Output "[FAIL] $Name$(if ($Got) { ": $Got" })"; $script:fails++ }
    }
    $msTail = ', O=Microsoft Corporation, L=Redmond, S=Washington, C=US'
    $msWin = 'CN=Microsoft Windows' + $msTail; $msCorp = 'CN=Microsoft Corporation' + $msTail
    $acme = 'CN=Acme Ltd, O=Acme Ltd, C=US'
    function P { param([string]$Name, [string]$Status = 'Valid', [string]$Signer = $msWin, $Os = $true, [string]$Err = '', [bool]$Denied = $false)
        @{ Name = $Name; Path = ('C:\Windows\System32\' + $Name); Status = $Status; Signer = $Signer; Os = $Os; Error = $Err; Denied = $Denied; Facts = 'FACTS' } }
    function St { param([string]$State = 'ok', [bool]$Denied = $false)
        $q = @{ State = $State; Error = 'store error'; Denied = $Denied; Names = (New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)) }
        if ($State -cne 'none') { foreach ($n in 'wermgr.exe', 'cmd.exe', 'calc.exe') { [void]$q.Names.Add($n) } }
        return $q }
    function V { param($Files, $Store = (St), [bool]$El = $true, [string]$State = 'ok', [string]$Err = '', [bool]$Denied = $false, [int]$Left = 0, [int]$Skipped = 0)
        $q = Get-SigVerdict @(@{ Dir = 'C:\Windows\System32'; State = $State; Error = $Err; Denied = $Denied; Left = $Left; Skipped = $Skipped; Files = @($Files) }) $Store $El
        $q.Text = ($q.Lines -join "`n"); return $q }
    function Flags { param($q) return ((@('Hit', 'Odd', 'Gap', 'Deferred') | Where-Object { $q[$_] }) -join ',') }
    $good = P 'calc.exe'

    $v = V @($good, (P 'cmd.exe')) (St) $true 'ok' '' $false 0 8
    T 'an ordinary folder: [OK] counting what was read and what was not' ((Flags $v) -ceq '' -and $v.Text -cmatch '(?m)^\[OK\] No altered or unsigned program was found in the Windows system folders \(2 programs read; 8 not read here') $v.Text
    T 'a store that could not be listed raises nothing when every program is part of Windows' ((Flags (V @($good) (St 'none'))) -ceq '') ''

    # Every shape under a name Windows has (yes), has not (no), or that could
    # not be told (unknown). The grade of each is written out.
    $table = @(
        @('NotSigned', '', $false, 'hit', 'odd', 'odd'), @('HashMismatch', $msWin, $false, 'hit', 'odd', 'odd'), @('HashMismatch', $acme, $false, 'hit', 'odd', 'odd'),
        @('NotTrusted', $acme, $false, 'hit', 'odd', 'odd'), @('UnknownError', $msWin, $false, 'hit', 'odd', 'odd'),
        @('UnknownError', '', $false, 'unread', 'unread', 'unread'), @('NotSupportedFileFormat', '', $false, 'unread', 'unread', 'unread'), @('', '', $null, 'unread', 'unread', 'unread'),
        @('Valid', '', $true, 'unread', 'unread', 'unread'),
        @('Valid', $msWin, $true, 'ok', 'ok', 'ok'), @('Valid', $msWin, $false, 'hit', 'odd', 'odd'), @('Valid', $msWin, $null, 'hit', 'odd', 'odd'),
        @('Valid', $msCorp, $true, 'ok', 'ok', 'ok'), @('Valid', $msCorp, $false, 'odd', 'listed', 'nostore'),
        @('Valid', ('CN=Microsoft Windows Kits Publisher' + $msTail), $false, 'odd', 'listed', 'nostore'),
        @('Valid', ('CN=Microsoft Windows Hardware Compatibility Publisher' + $msTail), $true, 'odd', 'listed', 'nostore'),
        @('Valid', ('CN=Microsoft 3rd Party Application Component' + $msTail), $true, 'odd', 'listed', 'nostore'),
        @('Valid', $acme, $false, 'hit', 'listed', 'nostore'), @('Valid', $acme, $true, 'hit', 'listed', 'nostore'),
        @('Valid', 'CN=Microsoft Windows, O=Microsoft Corporation Ltd', $true, 'hit', 'listed', 'nostore'),
        @('Valid', 'CN=Microsoft Windows, OU=O=Microsoft Corporation', $true, 'hit', 'listed', 'nostore'))
    foreach ($c in $table) {
        $i = 2
        foreach ($has in 'yes', 'no', 'unknown') {
            $i++; $g = Get-SigGrade (P 'x.exe' $c[0] $c[1] $c[2]) $has
            T ('grade: [' + $c[0] + '] signer [' + $c[1] + '] part of Windows [' + $c[2] + '], Windows has the name: ' + $has + ' -> ' + $c[$i]) ([string]::Equals($g, $c[$i], 'Ordinal')) $g
        }
    }
    T 'an error reading the signature is never a grade, whatever the status says' ((Get-SigGrade (P 'x.exe' 'Valid' $msWin $true 'IOException: in use') 'yes') -ceq 'unread') ''

    # What the report says.
    $v = V @($good, (P 'wermgr.exe' 'NotSigned' '' $false))
    T 'an unsigned file under the name wermgr.exe: CRITICAL with its facts, no [OK]' ((Flags $v) -ceq 'Hit' -and $v.Text -cmatch '(?m)^\[CRITICAL\] C:\\Windows\\System32\\wermgr\.exe is not the file Windows put there: .*it has no signature \(T1554\)\. \[FACTS\]' -and $v.Text -cnotmatch '\[OK\]') $v.Text
    T 'the CRITICAL says to keep a copy before the repair' ($v.Text -cmatch 'Keep a copy of the file first; then sfc /scannow') $v.Text
    $v = V @($good, (P 'WerMgr.EXE' 'HashMismatch' $msWin $false))
    T 'one byte changed (the runner''s own answer), the name in another case: CRITICAL, "changed after it was signed"' ((Flags $v) -ceq 'Hit' -and $v.Text -cmatch 'it was changed after it was signed \(signer CN=Microsoft Windows,') $v.Text
    $v = V @($good, (P 'wermgr.exe' 'UnknownError' $msWin $false))
    T 'signed by a made-up Microsoft Windows this PC does not trust: CRITICAL' ((Flags $v) -ceq 'Hit' -and $v.Text -cmatch 'a signature this PC does not trust \(UnknownError') $v.Text
    $v = V @($good, (P 'wermgr.exe' 'Valid' $msWin $false))
    T 'signed by a made-up Microsoft Windows this PC was made to trust: CRITICAL, "not as part of Windows"' ((Flags $v) -ceq 'Hit' -and $v.Text -cmatch 'validly signed, but not as part of Windows') $v.Text
    $v = V @($good, (P 'newtool.exe' 'Valid' $msWin $false))
    T 'the same signer under a name Windows does not have: WARNING, the signer may be made up' ((Flags $v) -ceq 'Odd' -and $v.Text -cmatch '(?m)^\[WARNING\] .*newtool\.exe .*the signer may be made up') $v.Text
    $v = V @($good, (P 'docker.exe' 'NotSigned' '' $false))
    T 'Docker''s unsigned docker.exe (verbatim from the runner): WARNING, most likely installed later' ((Flags $v) -ceq 'Odd' -and $v.Text -cmatch '(?m)^\[WARNING\] C:\\Windows\\System32\\docker\.exe is a program in a Windows system folder, and it has no signature; .*most likely something installed later \(T1554\)\. \[FACTS\]') $v.Text
    $v = V @($good, (P 'docker.exe' 'NotSigned' '' $false)) (St 'none')
    T 'the store not listed: an unsigned program is still the WARNING, and says what is not known' ((Flags $v) -ceq 'Odd' -and $v.Text -cmatch 'could not be told') $v.Text
    $v = V @($good, (P 'wermgr.exe' 'Valid' $msCorp $false))
    T 'a Windows name signed as Microsoft Corporation: WARNING, not CRITICAL' ((Flags $v) -ceq 'Odd' -and $v.Text -cmatch 'this may not be the file Windows put there') $v.Text
    $v = V @($good, (P 'vsjitdebugger.exe' 'Valid' $msCorp $false), (P 'acme.exe' 'Valid' $acme $false))
    T 'validly signed programs that are not part of Windows: listed with the signer, nothing raised' ((Flags $v) -ceq '' -and $v.Text -cmatch '(?m)^\[INFO\] Validly signed, but not part of Windows .*vsjitdebugger\.exe \(Microsoft Corporation\); .*acme\.exe \(Acme Ltd\)' -and $v.Text -cmatch '\[OK\] .*\(3 programs read') $v.Text

    # What could not be judged.
    $v = V @($good, (P 'odd.exe' 'UnknownError' '' $false))
    T 'a signature Windows could not judge: a raised gap naming the file, never [OK]' ((Flags $v) -ceq 'Gap' -and $v.Text -cmatch 'NOT performed in full -- 1 could not be judged: .*odd\.exe .*UnknownError' -and $v.Text -cnotmatch '\[OK\]') $v.Text
    $v = V @($good, (P 'locked.exe' '' '' $null 'Access denied' $true)) (St) $false
    T 'a file a standard user is refused: deferred, never a row' ((Flags $v) -ceq 'Deferred' -and $v.Text -cnotmatch '\[(OK|WARNING)\]') $v.Text
    T 'the same refusal elevated: a raised gap' ((Flags (V @($good, (P 'locked.exe' '' '' $null 'Access denied' $true)))) -ceq 'Gap') ''
    T 'a file in use on a standard-user token: still a raised gap' ((Flags (V @($good, (P 'busy.exe' '' '' $null 'in use')) (St) $false)) -ceq 'Gap') ''
    T 'a folder that could not be listed: a gap' ((Flags (V @() (St) $true 'unreadable' 'Access denied' $true)) -ceq 'Gap') ''
    T 'a folder that failed for another reason than a refusal, standard user: a raised gap' ((Flags (V @() (St) $false 'unreadable' 'a device error')) -ceq 'Gap') ''
    T 'a folder a standard user is refused: deferred' ((Flags (V @() (St) $false 'unreadable' 'Access denied' $true)) -ceq 'Deferred') ''
    T 'a folder that lists no program: a gap' ((Flags (V @())) -ceq 'Gap') ''
    $v = V @($good) (St) $true 'ok' '' $false 12
    T 'the time budget ran out: a gap saying how many were left' ((Flags $v) -ceq 'Gap' -and $v.Text -cmatch '12 program\(s\) not looked at') $v.Text
    $v = Get-SigVerdict @(@{ Dir = 'C:\Windows\System32'; State = 'missing'; Required = $true }, @{ Dir = 'C:\Windows\SysWOW64'; State = 'ok'; Files = @($good) }) (St) $true
    T 'System32 itself not found: a gap, whatever SysWOW64 answered' ((Flags $v) -ceq 'Gap') ($v.Lines -join ' | ')
    $v = Get-SigVerdict @(@{ Dir = 'C:\Windows\System32'; State = 'ok'; Files = @($good) }, @{ Dir = 'C:\Windows\SysWOW64'; State = 'missing' }) (St) $true
    T 'no SysWOW64 (32-bit Windows): said, not raised' ((Flags $v) -ceq '' -and ($v.Lines -join ' ') -cmatch 'SysWOW64 is not on this Windows') ($v.Lines -join ' | ')
    T 'no folder answered at all: a gap' ((Flags (Get-SigVerdict @(@{ Dir = 'x'; State = 'missing' }) (St) $true)) -ceq 'Gap') ''
    $acmeFile = P 'acme.exe' 'Valid' $acme $false
    $v = V @($good, $acmeFile) (St 'part')
    T 'the store listed in part and another company''s program: a raised gap that says why' ((Flags $v) -ceq 'Gap' -and $v.Text -cmatch 'store error') $v.Text
    T 'the same, the store refused a standard user: deferred' ((Flags (V @($good, $acmeFile) (St 'part' $true) $false)) -ceq 'Deferred') ''
    T 'the store failed for another reason than a refusal, standard user: a raised gap' ((Flags (V @($good, $acmeFile) (St 'part') $false)) -ceq 'Gap') ''
    T 'a name found in a store listed only in part is found' ((Flags (V @($good, (P 'wermgr.exe' 'NotSigned' '' $false)) (St 'part'))) -ceq 'Hit') ''
    T 'no store answer at all is unknown, never "no"' ((Get-StoreAnswer $null 'x.exe') -ceq 'unknown') ''
    $v = V @($good, (P 'wermgr.exe' 'NotSigned' '' $false), (P 'odd.exe' 'UnknownError' '' $false), (P 'docker.exe' 'NotSigned' '' $false))
    T 'a finding, a warning and a gap: all three raised' ((Flags $v) -ceq 'Hit,Odd,Gap') (Flags $v)

    # Many at once.
    $crowd = @(foreach ($i in 1..60) { P ('w' + $i + '.exe') 'NotSigned' '' $false }); $fine = @(foreach ($i in 1..60) { P ('g' + $i + '.exe') })
    $v = V ($crowd + $fine)
    T '60 of 120 programs unsigned: one gap about the catalogs, no finding for each' ((Flags $v) -ceq 'Gap' -and $v.Text -cmatch '60 of 120 programs, which read as not signed by Windows .*Cryptographic Services') $v.Text
    $v = V ($crowd + $fine + @(P 'wermgr.exe' 'HashMismatch' $msWin $false))
    T 'an altered program among them is still CRITICAL: a changed file does not need the catalogs' ((Flags $v) -ceq 'Hit,Gap') (Flags $v)
    $fake = @(foreach ($i in 1..60) { P ('w' + $i + '.exe') 'Valid' $msWin $false })
    T '60 Windows programs without the part-of-Windows mark: one gap' ((Flags (V ($fake + $fine))) -ceq 'Gap') ''
    $tools = @(foreach ($i in 1..60) { P ('m' + $i + '.exe') 'Valid' $msCorp $false })
    T '60 of Microsoft''s own tools: listed, not a catalog fault' ((Flags (V ($tools + $fine))) -ceq '') ''
    $bad = @(foreach ($i in 1..60) { P ('e' + $i + '.exe') 'NotSigned' '' $false 'in use' })
    $v = V ($bad + $fine)
    T '60 programs that could not be read: named as that, not as a catalog fault' ((Flags $v) -ceq 'Gap' -and $v.Text -cmatch 'e1\.exe \(in use\)' -and $v.Text -cnotmatch 'Cryptographic') $v.Text
    T '39 unsigned programs: each a WARNING, not a catalog fault' ((Flags (V @($crowd[0..38] + $good))) -ceq 'Odd') ''
    T '40 unsigned programs among 40: the catalogs' ((Flags (V @($crowd[0..39]))) -ceq 'Gap') ''
    $big = @(foreach ($i in 1..200) { P ('g' + $i + '.exe') })
    T '60 unsigned among 260 (under a quarter): each a WARNING' ((Flags (V ($crowd + $big))) -ceq 'Odd') ''

    # Text from the machine.
    $v = V @((P ('a' + [char]10 + '[OK] x.exe') 'NotSigned' '' $false))
    T 'a line break in a name cannot forge a line' (@($v.Text -split "`n" | Where-Object { $_ -cmatch '^\[OK\]' }).Count -eq 0) $v.Text
    $v = V @((P 'x.exe' 'Valid' ('CN=Acme' + [char]10 + '[OK] fine, O=Acme') $false))
    T 'a line break in a signer cannot forge a line' (@($v.Text -split "`n" | Where-Object { $_ -cmatch '^\[OK\] fine' }).Count -eq 0) $v.Text
    T 'a letter outside plain ASCII in a name is not the plain letter' ((Get-StoreAnswer (St) ('wermgr' + [char]0x200B + '.exe')) -ceq 'no') ''
    $keep = [Threading.Thread]::CurrentThread.CurrentCulture
    try {
        [Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::GetCultureInfo('tr-TR')
        $q = St; [void]$q.Names.Add('msiexec.exe')
        T 'Turkish regional format: MSIEXEC.EXE is still a name Windows has' ((Get-StoreAnswer $q 'MSIEXEC.EXE') -ceq 'yes') ''
    } finally { [Threading.Thread]::CurrentThread.CurrentCulture = $keep }
    if ($fails) { Write-Output "[FAIL] $fails system_sig_check self-test expectation(s) unmet"; exit 1 }
    Write-Output '[OK] system_sig_check self-test: a file under a Windows program''s name that is not signed as part of Windows is CRITICAL, an unsigned product is a WARNING, a signature that could not be judged is never [OK], and a catalog fault is one gap.'
    exit 0
}

# --- live ---------------------------------------------------------------------
$isAdmin = ($Elevated -eq 1)
if ($Elevated -lt 0) { try { $isAdmin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { $isAdmin = $false } }
$realSystem = (-not $Dirs)
if ($realSystem) {
    # A 32-bit PowerShell on 64-bit Windows is shown SysWOW64 as System32.
    $first = 'System32'
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { $first = 'Sysnative' }
    $Dirs = @(($env:SystemRoot + '\' + $first), ($env:SystemRoot + '\SysWOW64'))
}
$v = $null; $why = 'no result'
try {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $got = New-Object System.Collections.ArrayList
    for ($i = 0; $i -lt $Dirs.Count; $i++) { $one = Read-SigFolder ([string]$Dirs[$i]) ($realSystem -and $i -eq 0) $watch; $one.Required = ($i -eq 0); [void]$got.Add($one) }
    # The store is asked only when some program is not plainly Windows' own.
    $rest = @(foreach ($d in $got) { foreach ($f in @($d.Files)) { if ($null -ne $f -and (Get-SigGrade $f 'no') -cne 'ok') { $f } } })
    $store = $null
    if ($rest.Count) {
        $store = Read-StoreNames ($env:SystemRoot + '\WinSxS')
        foreach ($f in @($rest | Select-Object -First 40)) { $f.Facts = Get-FileFacts $f.Item }
    }
    $v = Get-SigVerdict @($got.ToArray()) $store $isAdmin
} catch { $v = $null; $why = ConvertTo-PrintableText $_.Exception.Message }
if ($null -eq $v -or @($v.Lines).Count -eq 0) {
    '[WARNING] System program signature check NOT performed -- the check failed before it produced a verdict (' + $why + ') (T1554).'
    $v = @{ Lines = @(); Hit = $false; Odd = $false; Gap = $true; Deferred = $false }
}
foreach ($l in $v.Lines) { $l }
try {
    if ($v.Hit) { Write-Marker -Name 'syssig_hit' -Sev 'CRITICAL' }
    if ($v.Odd) { Write-Marker -Name 'syssig_odd' -Sev 'WARNING' }
    if ($v.Gap) { Write-Marker -Name 'syssig_gap' -Sev 'WARNING' }
    if ($v.Deferred) { Write-Marker -Name 'syssig_deferred' -Sev '1' }
    Write-Marker -Name 'syssig_done' -Sev 'done'
} catch { ('system_sig_check: the verdict above could not be saved for the bat (' + (ConvertTo-PrintableText $_.Exception.Message) + ').'); exit 1 }
exit 0
