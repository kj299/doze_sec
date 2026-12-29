# accessibility_backdoor_check.ps1 -- the login-screen backdoor checks
# (T1546.008): a Debugger planted on an accessibility binary, or the binary
# itself replaced. Pressing Shift five times or Win+U at the logon screen then
# gives a SYSTEM shell with no password.
#
#   -Part Ifeo      Section 13. The Image File Execution Options Debugger
#                   value on eight accessibility binaries.
#   -Part Binaries  Section 17. Defender's record of a past
#                   Win32/AccessibilityEscalation detection, and the
#                   signatures of the binaries themselves.
#
# Both were inline blocks, and the registry part was read THREE times (twice
# in sections, once in a dashboard tile), each with
#   Get-ItemProperty ... -Name Debugger -EA SilentlyContinue
# A key that could not be read printed "[OK] No IFEO Debugger hijacks on
# accessibility binaries." -- the same line as a key with nothing in it.
# The Defender part printed "[OK] No ... detections on record" when Defender
# could not be asked, and a MISSING sethc.exe printed nothing at all.
#
# THE RULE (pure, pinned by -SelfTest):
#   * a Debugger value present -> the CRITICAL the bats always printed;
#   * a key that does not exist, or has no Debugger value, is the ordinary
#     machine; a key that could not be READ is a raised gap that names it.
#     A hit and a gap are independent: both are raised;
#   * the registry is read ONCE (Section 13). Section 17 and the dashboard
#     state that verdict from its state line; they do not measure again;
#   * Defender's history: always asked (it keeps its record in passive
#     mode). A failed query is a raised gap when Section 9 found Defender to
#     be the active antivirus, and [INFO] not consulted otherwise. A standard-user token cannot ask at all:
#     [DEFERRED - ADMIN REQUIRED], counted, never a row;
#   * a binary whose signature is not valid Microsoft -> CRITICAL (kept);
#   * a VALID Microsoft signature does not say WHICH Microsoft program it is:
#     cmd.exe copied over utilman.exe carries one, and until 2026-12-28 it
#     read [OK] here. So the name the program was built under, read from its
#     own bytes, must be one Windows gives that file ($script:BuiltNames).
#     The name of another program this Windows holds -> CRITICAL; any other
#     name, or none -> a WARNING (a later Windows may rename one); a name
#     that could not be read -> a gap; a link in place of the program ->
#     CRITICAL, and it is not opened (Windows ships a file there; a program
#     Windows compressed does not read as a link, MEASURED);
#   * [OK] also needs the signer Windows' own programs carry, whole: CN=
#     Microsoft Windows. "Microsoft Windows Hardware Compatibility Publisher"
#     signs other companies' files, whose built-in names they choose. Any
#     other Microsoft signer -> the same WARNING.
#     A binary MISSING -> WARNING (Windows ships them; EaseOfAccessDialog.exe
#     alone may be absent, which is said as [INFO]; since
#     2026-11-21 this is their only signature check). A signature that could not be read is a gap, never a pass.
# Markers: dz_accifeo_hit / _gap ; dz_accbin_hit / _missing / _odd /
# _gap / _deferred. State files: dz_accifeo_state.txt  ifeo=<clean|hijack|gap|
# hijack+gap> ; dz_accbin_state.txt  bins=<ok|bad|odd|missing|gap>,def=<none|
# found|na|gap|deferred>.
#
# Usage:
#   powershell -File tools\accessibility_backdoor_check.ps1 -Part Ifeo [-MarkerDir <dir>] [-StateFile <path>]
#   powershell -File tools\accessibility_backdoor_check.ps1 -Part Binaries [-IfeoState <ifeo=...>] [-DefenderMode <mode>] [-Elevated 0|1]
#   powershell -File tools\accessibility_backdoor_check.ps1 -SelfTest   (reads nothing)
#
# Windows PowerShell 5.1 compatible; pure ASCII. Read-only.

[CmdletBinding()]
param(
    [ValidateSet('Ifeo', 'Binaries')]
    [string]$Part,
    [string]$MarkerDir = $env:TEMP,
    [string]$StateFile,
    [int]$Elevated = -1,
    # Section 13's verdict and Section 9's Defender mode, as the bat holds them.
    [string]$IfeoState = '',
    [string]$DefenderMode = 'unknown',
    # Only CI changes these: a throwaway registry root and a scratch folder
    # standing in for System32, so every state runs through the real readers.
    [string]$KeyRoot = 'HKLM:',
    [string]$SystemDir,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Continue'
if (-not $MarkerDir) { $MarkerDir = [IO.Path]::GetTempPath() }
$script:AccBins = @('sethc.exe', 'utilman.exe', 'osk.exe', 'Magnify.exe', 'Narrator.exe', 'DisplaySwitch.exe', 'AtBroker.exe', 'EaseOfAccessDialog.exe')
# The names Windows builds each one under. MEASURED on build 26100 (Server
# 2025): utilman.exe is utilman2.exe, Magnify.exe is ScreenMagnifier.exe and
# Narrator.exe is SR.exe. The file's own name is accepted beside it, in case
# another build uses it. Lower case.
$script:BuiltNames = @{
    'sethc.exe' = @('sethc.exe'); 'utilman.exe' = @('utilman2.exe', 'utilman.exe'); 'osk.exe' = @('osk.exe')
    'Magnify.exe' = @('screenmagnifier.exe', 'magnify.exe'); 'Narrator.exe' = @('sr.exe', 'narrator.exe')
    'DisplaySwitch.exe' = @('displayswitch.exe'); 'AtBroker.exe' = @('atbroker.exe'); 'EaseOfAccessDialog.exe' = @('easeofaccessdialog.exe')
}
# EaseOfAccessDialog.exe: utilman.exe and sethc.exe both carry its path
# (MEASURED, build 26100), so it is started where they are.
# The two whose hash and signer are printed, as the old block did.
$script:MustExist = @('sethc.exe', 'utilman.exe')

# PURE. The signer is Microsoft's only when its subject carries the
# organisation component O=Microsoft Corporation, exactly. The rule was
# "-match 'Microsoft'", which a validly signed binary from any signer with the
# word in its name passed ("CN=Not Microsoft Ltd", "O=Microsoft Corporation
# Fake"). A code-signing certificate's organisation is validated by the CA
# that issued it, which is what makes the exact field meaningful.
function Test-MicrosoftSigner {
    param([string]$Subject)
    return ([string]$Subject -cmatch '(^|,\s*)O=Microsoft Corporation\s*(,|$)')
}

# PURE. One accessibility binary that carries a valid Microsoft signature:
# is it the program its name says? -> 'ok' | 'other' | 'odd' |
# 'signer' | 'fake' (signed as Microsoft Windows, but Windows does not mark
# it as its own; MEASURED: a made-up signer this PC was made to trust reads
# Valid, and all eight programs carry the mark) | 'unread'.
function Get-BuiltNameGrade {
    param($B)
    $st = [string]$B.OwnState
    # 'nover', 'nores' and 'notpe' are answers; anything else is a file the
    # reader could not follow.
    if (-not [regex]::IsMatch($st, '^(ok|nover|nores|notpe)\z')) { return 'unread' }
    $own = [string]$B.Own
    # Plain ASCII first: lower-casing turns U+212A (KELVIN SIGN) into k.
    if ($st -cne 'ok' -or $own -cnotmatch '^[\x20-\x7E]+\z') { return 'odd' }
    $low = $own.ToLowerInvariant()
    foreach ($n in @($script:BuiltNames[[string]$B.Name])) {
        if ([string]::Equals($low, [string]$n, 'Ordinal')) {
            if ([string]$B.Signer -cmatch '^CN=Microsoft Windows,\s*O=Microsoft Corporation\s*(,|\z)') { if ($B.Os -eq $true) { return 'ok' } else { return 'fake' } }
            return 'signer'
        }
    }
    if ([string]$B.OtherAt) { return 'other' }
    return 'odd'
}

function Write-Marker {
    param([string]$Name, [string]$Sev)
    # An empty value is no verdict, never a marker.
    if (-not $Sev) { return }
    if (-not (Test-Path -LiteralPath $MarkerDir)) {
        New-Item -ItemType Directory -Path $MarkerDir -Force -EA SilentlyContinue | Out-Null
    }
    Set-Content -LiteralPath (Join-Path $MarkerDir ("dz_{0}.txt" -f $Name)) -Value $Sev -Encoding ASCII
}

function ConvertTo-PrintableText {
    # A registry value or an error message goes into the report as text: no
    # control characters, and capped.
    param([string]$s)
    $t = (([string]$s) -replace '[\x00-\x1F\x7F]', '?')
    if ($t.Length -gt 300) { $t = $t.Substring(0, 300) + '...' }
    return $t
}

# PURE. $Base: the read of the IFEO key itself (it exists on every Windows).
# $Reads: @( @{ Bin; S = <Read-RegValueState result> } ).
function Get-IfeoVerdict {
    param($Base, $Reads)
    $out = New-Object System.Collections.ArrayList
    $r = @{ Hit = $false; Gap = $false }
    if ($null -eq $Base -or [string]$Base.State -eq 'unreadable' -or [string]$Base.State -eq 'nokey' -or -not [string]$Base.State) {
        $why = if ($null -ne $Base -and [string]$Base.State -eq 'nokey') { 'the key was not found, and it exists on every Windows' } elseif ($null -ne $Base -and [string]$Base.Error) { ConvertTo-PrintableText ([string]$Base.Error) } else { 'no result' }
        [void]$out.Add(('[WARNING] Accessibility IFEO check NOT performed -- the Image File Execution Options key could not be read (' + $why + '), so a Debugger planted on an accessibility binary would go unseen (T1546.008).'))
        $r.Gap = $true; $r.Lines = @($out.ToArray()); $r.State = 'ifeo=gap'; return $r
    }
    $bad = New-Object System.Collections.ArrayList
    $seen = @{}
    foreach ($x in @($Reads)) {
        if ($null -eq $x) { continue }
        $seen[[string]$x.Bin] = $true
        $st = [string]$x.S.State
        if ($st -eq 'present') {
            $r.Hit = $true
            [void]$out.Add(('[CRITICAL] IFEO Debugger hijack: ' + [string]$x.Bin + ' -> ' + (ConvertTo-PrintableText ([string]$x.S.Value))))
        } elseif ($st -ne 'absent' -and $st -ne 'nokey') {
            [void]$bad.Add(([string]$x.Bin + ' (' + $(if ([string]$x.S.Error) { ConvertTo-PrintableText ([string]$x.S.Error) } else { 'no result' }) + ')'))
        }
    }
    # A binary that was never read is not a binary that is clean.
    foreach ($b in $script:AccBins) { if (-not $seen.ContainsKey($b)) { [void]$bad.Add(($b + ' (no result)')) } }
    if ($r.Hit) { [void]$out.Add('[INFO] An accessibility IFEO hijack is a SYSTEM-level login-screen backdoor. Remove the Debugger value, then find out what put it there.') }
    if ($bad.Count -gt 0) {
        $r.Gap = $true
        [void]$out.Add(('[WARNING] Accessibility IFEO check NOT performed in full -- ' + [string]$bad.Count + ' key(s) could not be read: ' + ($bad.ToArray() -join '; ') + ', so a Debugger planted there would go unseen (T1546.008).'))
    }
    if (-not ($r.Hit -or $r.Gap)) { [void]$out.Add('[OK] No IFEO Debugger hijacks on accessibility binaries.') }
    $r.Lines = @($out.ToArray())
    $r.State = if ($r.Hit -and $r.Gap) { 'ifeo=hijack+gap' } elseif ($r.Hit) { 'ifeo=hijack' } elseif ($r.Gap) { 'ifeo=gap' } else { 'ifeo=clean' }
    return $r
}

# PURE. $Ifeo: Section 13's state line. $Def: @{ State = none|found|failed|
# na|deferred; Rows; Error }. $Bins: @( @{ Name; Exists; Status; Signer;
# Os; Hash; Error; Link; OwnState; Own; OwnError; OtherAt } ).
function Get-BinariesVerdict {
    param([string]$Ifeo, $Def, $Bins)
    $out = New-Object System.Collections.ArrayList
    $r = @{ Hit = $false; Missing = $false; Odd = $false; Gap = $false; Deferred = 0 }
    $bad = $false; $swapped = $false
    # Section 13 read the registry; this states its verdict, it does not
    # measure again.
    if ($Ifeo -match '^ifeo=hijack') {
        $r.Hit = $true
        [void]$out.Add('[CRITICAL][T1546.008] IFEO Debugger hijack on an accessibility binary -- found by the check in Section 13, which lists the binary and the value.')
    } elseif ($Ifeo -eq 'ifeo=clean') {
        [void]$out.Add('[OK] No IFEO accessibility backdoor entries found (Linen/Violet Typhoon check; read once, in Section 13).')
    } else {
        [void]$out.Add('[INFO] IFEO accessibility backdoor entries: NOT graded here -- Section 13 could not read the registry keys, and raises that there.')
    }
    [void]$out.Add('')
    $defState = 'none'
    $ds = if ($null -eq $Def) { 'failed' } else { [string]$Def.State }
    if ($ds -eq 'found') {
        $r.Hit = $true; $defState = 'found'
        [void]$out.Add('[CRITICAL] Defender previously detected Win32/AccessibilityEscalation on this system.')
        foreach ($row in @($Def.Rows)) { [void]$out.Add(('    ' + (ConvertTo-PrintableText ([string]$row)))) }
    } elseif ($ds -eq 'none') {
        [void]$out.Add('[OK] No Win32/AccessibilityEscalation Defender detections on record.')
    } elseif ($ds -eq 'na') {
        $defState = 'na'
        [void]$out.Add(('[INFO] Defender detection history not consulted: Defender would not answer' + $(if ($null -ne $Def -and [string]$Def.Error) { ' (' + (ConvertTo-PrintableText ([string]$Def.Error)) + ')' } else { '' }) + ', and Section 9 did not find it to be the active antivirus on this PC. A past detection, if there was one, is NOT shown here.'))
    } elseif ($ds -eq 'deferred') {
        $defState = 'deferred'; $r.Deferred = 1
        [void]$out.Add('[DEFERRED - ADMIN REQUIRED] Get-MpThreatDetection requires admin.')
    } else {
        $defState = 'gap'; $r.Gap = $true
        $why = if ($null -ne $Def -and [string]$Def.Error) { ConvertTo-PrintableText ([string]$Def.Error) } else { 'no result' }
        [void]$out.Add(('[WARNING] Defender detection-history check NOT performed -- Defender could not be asked (' + $why + '), so a past Win32/AccessibilityEscalation detection would go unseen (T1546.008).'))
    }
    [void]$out.Add('')
    $binState = 'ok'
    $unread = New-Object System.Collections.ArrayList
    $seen = @{}
    # No answer for any of them is a PowerShell that does not give the mark.
    $marked = @(@($Bins) | Where-Object { $null -ne $_ -and $_.Exists -and $null -ne $_.Os }).Count
    foreach ($b in @($Bins)) {
        if ($null -eq $b) { continue }
        $n = [string]$b.Name; $seen[$n] = $true
        if (-not $b.Exists) {
            # Windows ships every one of them, so a missing one was
            # removed by something.
            # EaseOfAccessDialog.exe: seen on build 26100, not established
            # for every Windows, so its absence is said and not raised.
            if ($n -ceq 'EaseOfAccessDialog.exe') { [void]$out.Add('[INFO] EaseOfAccessDialog.exe is not on this Windows, so it was not checked.'); continue }
            $r.Missing = $true
            [void]$out.Add(('[WARNING] ' + $n + ' is MISSING from the system directory -- Windows ships it, so something removed it (T1546.008).'))
            continue
        }
        if ($b.Link) {
            $r.Hit = $true; $bad = $true; $swapped = $true
            [void]$out.Add(('[CRITICAL] ' + $n + ' is a link to another file, and Windows ships a program there. The link was not opened; the sign-in screen would start whatever it points to (T1546.008).'))
            continue
        }
        if ([string]$b.Error) { [void]$unread.Add(($n + ' (' + (ConvertTo-PrintableText ([string]$b.Error)) + ')')); continue }
        if ($script:MustExist -contains $n) {
            [void]$out.Add(($n + ' SHA256: ' + [string]$b.Hash))
            [void]$out.Add(($n + ' Signature: ' + [string]$b.Status + ' / ' + (ConvertTo-PrintableText ([string]$b.Signer))))
        }
        if ([string]$b.Status -ne 'Valid' -or -not (Test-MicrosoftSigner ([string]$b.Signer))) {
            $r.Hit = $true; $bad = $true
            [void]$out.Add(('[CRITICAL] ' + $n + ' may have been replaced with a non-Microsoft binary! (signature: ' + [string]$b.Status + ')'))
            continue
        }
        $own = (ConvertTo-PrintableText ([string]$b.Own)) -replace '[^\x20-\x7E]', '?'
        switch (Get-BuiltNameGrade $b) {
            'ok' { }
            'other' {
                $r.Hit = $true; $bad = $true; $swapped = $true
                [void]$out.Add(('[CRITICAL] ' + $n + ' has been replaced by another Windows program: it was built as ' + $own + ', which Windows keeps at ' + (ConvertTo-PrintableText ([string]$b.OtherAt)) + '. Its signature is a valid Microsoft one, which does not say which program it is (T1546.008).'))
            }
            'odd' {
                $r.Odd = $true
                [void]$out.Add(('[WARNING] ' + $n + ' is signed by Microsoft but ' + $(if ($own) { 'was built under a name not known for it: ' + $own } else { 'carries no built-in name' }) + ' -- it may be another program put in its place, or a Windows version this audit does not know (T1546.008).'))
            }
            'fake' {
                if ($marked) {
                    $r.Hit = $true; $bad = $true; $swapped = $true
                    [void]$out.Add(('[CRITICAL] ' + $n + ' is not the file Windows ships: it is signed by a "Microsoft Windows" whose files Windows does not mark as its own, so the signer is made up and this PC was made to trust it (T1546.008).'))
                } else { [void]$unread.Add(($n + ' (Windows did not say whether any of these programs is its own, so its signer could not be confirmed)')) }
            }
            'signer' {
                $r.Odd = $true
                [void]$out.Add(('[WARNING] ' + $n + ' has the right built-in name but is not signed as Windows'' own programs are: ' + (ConvertTo-PrintableText ([string]$b.Signer)) + ' -- Microsoft signs other companies'' files under other names, so it may not be the program Windows ships (T1546.008).'))
            }
            default { [void]$unread.Add(($n + ' (its built-in name: ' + $(if ([string]$b.OwnError) { ConvertTo-PrintableText ([string]$b.OwnError) } else { 'no result' }) + ')')) }
        }
    }
    foreach ($n in $script:AccBins) { if (-not $seen.ContainsKey($n)) { [void]$unread.Add(($n + ' (no result)')) } }
    if ($swapped) { [void]$out.Add('[INFO] The sign-in screen starts these programs before anyone signs in, as SYSTEM, so whoever is at this PC (or connects to it by Remote Desktop) can use the replacement with no password. Run sfc /scannow as administrator to put Windows'' own file back, then audit again. The swap needs administrator rights or the disk started from another system: find out who had either.') }
    if ($r.Odd) { [void]$out.Add('[INFO] sfc /scannow, run as administrator, puts Windows'' own file back if this one is not it. If the line is still here afterwards, report it to the doze_sec project with the Windows version.') }
    if ($unread.Count -gt 0) {
        $r.Gap = $true
        [void]$out.Add(('[WARNING] Accessibility binary signature check NOT performed in full -- ' + [string]$unread.Count + ' binary(ies) could not be read: ' + ($unread.ToArray() -join '; ') + ', so a replaced binary among them would go unseen (T1546.008).'))
    }
    if ($bad) { $binState = 'bad' } elseif ($r.Odd) { $binState = 'odd' } elseif ($r.Missing) { $binState = 'missing' } elseif ($unread.Count -gt 0) { $binState = 'gap' }
    else { [void]$out.Add('[OK] The accessibility binaries present are signed as Windows'' own programs are, each under a name Windows builds it with.') }
    $r.Lines = @($out.ToArray()); $r.State = ('bins=' + $binState + ',def=' + $defState)
    return $r
}

function Read-OwnName {
    # Live. The file's own version strings (RT_VERSION), from its bytes.
    # Windows' version functions take the strings from the language file found
    # by the program's CURRENT name (Microsoft, GetFileVersionInfo), so they
    # answer about two files at once; this answers about one.
    param([string]$Path)
    $r = @{ State = 'ok'; Orig = ''; Internal = ''; Error = '' }
    $fs = $null
    try {
        $fs = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        $br = New-Object IO.BinaryReader($fs)
        if ($fs.Length -lt 256 -or $br.ReadUInt16() -ne 0x5A4D) { $r.State = 'notpe'; return $r }
        $fs.Position = 0x3C; $pe = [int64]$br.ReadUInt32()
        # A DOS program holds something else there.
        if ($pe + 24 -gt $fs.Length) { $r.State = 'notpe'; return $r }
        $fs.Position = $pe; if ($br.ReadUInt32() -ne 0x4550) { $r.State = 'notpe'; return $r }
        $fs.Position = $pe + 6; $nSec = [Math]::Min(96, [int]$br.ReadUInt16())
        $fs.Position = $pe + 20; $optLen = [int]$br.ReadUInt16()
        $opt = $pe + 24; $fs.Position = $opt; $magic = $br.ReadUInt16()
        $dd = $opt + 96; if ($magic -eq 0x20B) { $dd = $opt + 112 }
        $fs.Position = $dd + 16; $rva = [int64]$br.ReadUInt32()
        if ($rva -eq 0) { $r.State = 'nores'; return $r }
        $secs = @()
        for ($i = 0; $i -lt $nSec; $i++) {
            $fs.Position = $opt + $optLen + 40 * $i + 8
            $vs = [int64]$br.ReadUInt32(); $va = [int64]$br.ReadUInt32(); $rs = [int64]$br.ReadUInt32(); $rp = [int64]$br.ReadUInt32()
            $secs += , @($va, [Math]::Max($vs, $rs), $rp)
        }
        $toOff = { param([int64]$a) foreach ($s in $secs) { if ($a -ge $s[0] -and $a -lt $s[0] + $s[1]) { return [int64]($a - $s[0] + $s[2]) } }; return [int64]-1 }
        $base = & $toOff $rva
        if ($base -lt 0) { $r.State = 'badres'; return $r }
        # Type 16 (RT_VERSION), then the first name, then the first language.
        $dir = $base; $ok = $true
        for ($lv = 0; $lv -lt 3 -and $ok; $lv++) {
            $fs.Position = $dir + 12; $cnt = [Math]::Min(4096, [int]$br.ReadUInt16() + [int]$br.ReadUInt16())
            $next = [int64]-1
            for ($e = 0; $e -lt $cnt; $e++) {
                $id = [int64]$br.ReadUInt32(); $to = [int64]$br.ReadUInt32()
                if ($lv -gt 0 -or $id -eq 16) { $next = $to; break }
            }
            if ($next -lt 0) { $ok = $false; break }
            $dir = $base + ($next -band 0x7FFFFFFF)
        }
        if (-not $ok) { $r.State = 'nover'; return $r }
        $fs.Position = $dir; $drva = [int64]$br.ReadUInt32(); $dlen = [int]$br.ReadUInt32()
        $doff = & $toOff $drva
        if ($doff -lt 0 -or $dlen -le 0 -or $dlen -gt 1048576) { $r.State = 'badver'; return $r }
        $fs.Position = $doff
        $txt = [Text.Encoding]::Unicode.GetString($br.ReadBytes($dlen))
        foreach ($key in 'OriginalFilename', 'InternalName') {
            $at = $txt.IndexOf($key + [char]0, [StringComparison]::Ordinal)
            if ($at -lt 3) { continue }
            # The String header before the key: its length, the value's length
            # in characters (the closing zero included), its type.
            $n = [int]$txt[$at - 2]; $p = $at + $key.Length + 1
            while ($p -lt $txt.Length -and $txt[$p] -eq [char]0 -and $n -gt 0) { $p++ }
            $v = ''; if ($n -gt 0 -and $p + $n -le $txt.Length) { $v = $txt.Substring($p, $n).Trim([char]0) }
            if ($key -ceq 'OriginalFilename') { $r.Orig = $v } else { $r.Internal = $v }
        }
    } catch { $r.State = 'error'; $r.Error = (($_.Exception.Message) -replace '\s+', ' ') } finally { if ($fs) { $fs.Dispose() } }
    return $r
}

# Live. Where this Windows keeps a program of that name, or ''. Only a plain
# file name is looked up: it comes from the file being judged.
function Find-WindowsProgram {
    param([string]$Name)
    if ($Name -cnotmatch '^[A-Za-z0-9_][A-Za-z0-9_ .-]{0,80}\.(exe|EXE|Exe|com|COM|scr|SCR)\z') { return '' }
    $win = [string]$env:SystemRoot
    foreach ($d in ($win + '\System32'), ($win + '\System32\WindowsPowerShell\v1.0'), $win) {
        $p = $d + '\' + $Name
        if ([IO.File]::Exists($p)) { return $p }
    }
    return ''
}

# Live. Four states, never two: see THE RULE.
function Read-RegValueState {
    param([string]$KeyPath, [string]$Name)
    $k = $null
    try { $k = Get-Item -LiteralPath $KeyPath -ErrorAction Stop }
    catch {
        if ($_.Exception -is [System.Management.Automation.ItemNotFoundException]) { return @{ State = 'nokey'; Value = $null; Kind = ''; Error = '' } }
        return @{ State = 'unreadable'; Value = $null; Kind = ''; Error = ($_.Exception.GetType().Name + ': ' + $_.Exception.Message) }
    }
    try {
        if (@($k.GetValueNames()) -notcontains $Name) { return @{ State = 'absent'; Value = $null; Kind = ''; Error = '' } }
        return @{ State = 'present'; Value = $k.GetValue($Name, $null); Kind = [string]$k.GetValueKind($Name); Error = '' }
    } catch { return @{ State = 'unreadable'; Value = $null; Kind = ''; Error = ($_.Exception.GetType().Name + ': ' + $_.Exception.Message) } }
}

if ($SelfTest) {
    $fails = 0
    function T { param([string]$Name, [bool]$Ok, [string]$Got)
        if ($Ok) { Write-Output "[OK]   $Name" } else { Write-Output "[FAIL] $Name$(if ($Got) { ": $Got" })"; $script:fails++ }
    }
    $ok = @{ State = 'absent'; Value = $null; Error = '' }; $nok = @{ State = 'nokey'; Value = $null; Error = '' }
    $den = @{ State = 'unreadable'; Value = $null; Error = 'SecurityException: Requested registry access is not allowed.' }
    function IfeoReads { param([hashtable]$Over = @{})
        $l = @(); foreach ($b in $script:AccBins) { $l += @{ Bin = $b; S = $(if ($Over.ContainsKey($b)) { $Over[$b] } else { @{ State = 'nokey'; Value = $null; Error = '' } }) } }
        return $l
    }
    $v = Get-IfeoVerdict -Base $ok -Reads (IfeoReads); $t = $v.Lines -join "`n"
    T 'no IFEO subkey for any accessibility binary (the ordinary machine): the [OK] wording the bats always printed' ((-not ($v.Hit -or $v.Gap)) -and $v.State -eq 'ifeo=clean' -and $t -match '(?m)^\[OK\] No IFEO Debugger hijacks on accessibility binaries\.$') $t
    $v = Get-IfeoVerdict -Base $ok -Reads (IfeoReads @{ 'osk.exe' = $ok })
    T 'a subkey that exists with no Debugger value is clean too' ($v.State -eq 'ifeo=clean') ($v.Lines -join ' | ')
    $v = Get-IfeoVerdict -Base $ok -Reads (IfeoReads @{ 'sethc.exe' = @{ State = 'present'; Value = 'C:\Windows\System32\cmd.exe'; Error = '' } }); $t = $v.Lines -join "`n"
    T 'a Debugger on sethc.exe: the CRITICAL wording the harness greps, and a hit' ($v.Hit -and (-not $v.Gap) -and $v.State -eq 'ifeo=hijack' -and $t -match '(?m)^\[CRITICAL\] IFEO Debugger hijack: sethc\.exe -> C:\\Windows\\System32\\cmd\.exe$') $t
    $v = Get-IfeoVerdict -Base $ok -Reads (IfeoReads @{ 'utilman.exe' = $den }); $t = $v.Lines -join "`n"
    T 'a key that could not be read: a raised gap that names it, never "[OK] No IFEO Debugger hijacks"' ($v.Gap -and (-not $v.Hit) -and $v.State -eq 'ifeo=gap' -and $t -match '(?m)^\[WARNING\] Accessibility IFEO check NOT performed in full -- 1 key\(s\) could not be read: utilman\.exe \(' -and $t -notmatch '\[OK\]') $t
    $v = Get-IfeoVerdict -Base $ok -Reads (IfeoReads @{ 'sethc.exe' = @{ State = 'present'; Value = 'x.exe'; Error = '' }; 'utilman.exe' = $den })
    T 'a hijack AND an unreadable key: both raised -- one finding cannot hide what was not read' ($v.Hit -and $v.Gap -and $v.State -eq 'ifeo=hijack+gap') ($v.Lines -join ' | ')
    $v = Get-IfeoVerdict -Base $den -Reads (IfeoReads); $t = $v.Lines -join "`n"
    T 'the IFEO key itself unreadable: a raised gap, never an all-clear' ($v.Gap -and $v.State -eq 'ifeo=gap' -and $t -notmatch '\[OK\]') $t
    $v = Get-IfeoVerdict -Base $nok -Reads (IfeoReads)
    T 'the IFEO key itself not found (it exists on every Windows): a gap, not "nothing there"' ($v.Gap -and ($v.Lines -join ' ') -match 'exists on every Windows') ($v.Lines -join ' | ')
    $v = Get-IfeoVerdict -Base $ok -Reads @(@{ Bin = 'sethc.exe'; S = $nok })
    T 'a binary that was never read is not a binary that is clean' ($v.Gap -and ($v.Lines -join ' ') -match 'utilman\.exe \(no result\)') ($v.Lines -join ' | ')
    $v = Get-IfeoVerdict -Base $ok -Reads (IfeoReads @{ 'sethc.exe' = @{ State = 'present'; Value = ('a' + [char]10 + '[OK] fine'); Error = '' } })
    T 'a line break inside a Debugger value cannot forge an [OK] line' (@($v.Lines | Where-Object { $_ -match '^\[OK\] fine' }).Count -eq 0) ($v.Lines -join ' | ')

    function BinList { param([hashtable]$Over = @{})
        $l = @(); foreach ($n in $script:AccBins) { $l += $(if ($Over.ContainsKey($n)) { $Over[$n] } else { @{ Name = $n; Exists = $true; Status = 'Valid'; Signer = 'CN=Microsoft Windows, O=Microsoft Corporation'; Hash = 'AB12'; Error = ''; Os = $true; OwnState = 'ok'; Own = $script:BuiltNames[$n][0]; OtherAt = '' } }) }
        return $l
    }
    $none = @{ State = 'none'; Rows = @(); Error = '' }
    $v = Get-BinariesVerdict -Ifeo 'ifeo=clean' -Def $none -Bins (BinList); $t = $v.Lines -join "`n"
    T 'everything clean: three [OK] lines, the state says so, nothing raised' ((-not ($v.Hit -or $v.Gap -or $v.Missing)) -and $v.State -eq 'bins=ok,def=none' -and $t -match '(?m)^\[OK\] No Win32/AccessibilityEscalation Defender detections on record\.$' -and $t -match 'sethc\.exe SHA256: AB12') $t
    $v = Get-BinariesVerdict -Ifeo 'ifeo=hijack' -Def $none -Bins (BinList); $t = $v.Lines -join "`n"
    T 'Section 13 found a hijack: Section 17 states it as CRITICAL and raises its row, without reading the registry again' ($v.Hit -and $t -match '(?m)^\[CRITICAL\]\[T1546\.008\] IFEO Debugger hijack on an accessibility binary') $t
    $v = Get-BinariesVerdict -Ifeo 'ifeo=gap' -Def $none -Bins (BinList); $t = $v.Lines -join "`n"
    T 'Section 13 could not read the keys: Section 17 says NOT graded, never "[OK] No IFEO accessibility backdoor"' ($t -match 'NOT graded here' -and $t -notmatch 'No IFEO accessibility backdoor entries found') $t
    $v = Get-BinariesVerdict -Ifeo '' -Def $none -Bins (BinList)
    T 'no Section 13 verdict at all: NOT graded, never clean' (($v.Lines -join ' ') -match 'NOT graded here') ($v.Lines -join ' | ')
    $v = Get-BinariesVerdict -Ifeo 'ifeo=clean' -Def @{ State = 'found'; Rows = @('Win32/AccessibilityEscalation.A  2026-10-01'); Error = '' } -Bins (BinList); $t = $v.Lines -join "`n"
    T 'a past Defender detection: the CRITICAL wording kept, and a hit' ($v.Hit -and $v.State -eq 'bins=ok,def=found' -and $t -match '(?m)^\[CRITICAL\] Defender previously detected Win32/AccessibilityEscalation on this system\.$') $t
    $v = Get-BinariesVerdict -Ifeo 'ifeo=clean' -Def @{ State = 'failed'; Rows = @(); Error = 'CimException: provider load failure' } -Bins (BinList); $t = $v.Lines -join "`n"
    T 'Defender is the active antivirus and could not be asked: a raised gap, never "[OK] No ... detections on record"' ($v.Gap -and $v.State -eq 'bins=ok,def=gap' -and $t -match '(?m)^\[WARNING\] Defender detection-history check NOT performed -- ' -and $t -notmatch 'detections on record') $t
    $v = Get-BinariesVerdict -Ifeo 'ifeo=clean' -Def @{ State = 'na'; Rows = @(); Error = '' } -Bins (BinList); $t = $v.Lines -join "`n"
    T 'Defender would not answer and is not the active antivirus: [INFO] not consulted -- neither a gap nor an all-clear' ((-not $v.Gap) -and $v.State -eq 'bins=ok,def=na' -and $t -match '\[INFO\] Defender detection history not consulted' -and $t -match 'NOT shown here' -and $t -notmatch 'detections on record') $t
    $v = Get-BinariesVerdict -Ifeo 'ifeo=clean' -Def @{ State = 'deferred'; Rows = @(); Error = '' } -Bins (BinList); $t = $v.Lines -join "`n"
    T 'a standard-user token cannot ask Defender: the deferral line the noAdmin bat always printed, counted, never a row' ((-not $v.Gap) -and $v.Deferred -eq 1 -and $t -match '(?m)^\[DEFERRED - ADMIN REQUIRED\] Get-MpThreatDetection requires admin\.$') $t
    $v = Get-BinariesVerdict -Ifeo 'ifeo=clean' -Def $none -Bins (BinList @{ 'sethc.exe' = @{ Name = 'sethc.exe'; Exists = $true; Status = 'NotSigned'; Signer = ''; Hash = 'CD34'; Error = '' } }); $t = $v.Lines -join "`n"
    T 'sethc.exe replaced by an unsigned binary: the CRITICAL wording kept' ($v.Hit -and $v.State -eq 'bins=bad,def=none' -and $t -match '(?m)^\[CRITICAL\] sethc\.exe may have been replaced with a non-Microsoft binary!') $t
    $v = Get-BinariesVerdict -Ifeo 'ifeo=clean' -Def $none -Bins (BinList @{ 'osk.exe' = @{ Name = 'osk.exe'; Exists = $true; Status = 'Valid'; Signer = 'CN=Evil Corp'; Hash = 'x'; Error = '' } })
    T 'a validly signed binary that is not Microsoft''s is still the finding' ($v.Hit) ($v.Lines -join ' | ')
    foreach ($fake in @('CN=Not Microsoft Ltd, O=Not Microsoft Ltd, C=GB', 'CN=Microsoft Windows, O=Microsoft Corporation Fake, C=US', 'CN=Microsoft Corporation')) {
        $v = Get-BinariesVerdict -Ifeo 'ifeo=clean' -Def $none -Bins (BinList @{ 'sethc.exe' = @{ Name = 'sethc.exe'; Exists = $true; Status = 'Valid'; Signer = $fake; Hash = 'x'; Error = '' } })
        T ('a valid signature whose subject only CONTAINS Microsoft is the finding: ' + $fake) ($v.Hit -and $v.State -eq 'bins=bad,def=none') ($v.Lines -join ' | ')
    }
    $v = Get-BinariesVerdict -Ifeo 'ifeo=clean' -Def $none -Bins (BinList @{ 'sethc.exe' = @{ Name = 'sethc.exe'; Exists = $true; Status = 'Valid'; Signer = 'CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'; Hash = 'x'; Error = ''; Os = $true; OwnState = 'ok'; Own = 'sethc.exe' } })
    T 'the subject Windows signs its own binaries with stays clean under the exact rule' ((-not $v.Hit) -and $v.State -eq 'bins=ok,def=none') ($v.Lines -join ' | ')
    $v = Get-BinariesVerdict -Ifeo 'ifeo=clean' -Def $none -Bins (BinList @{ 'utilman.exe' = @{ Name = 'utilman.exe'; Exists = $false; Status = ''; Signer = ''; Hash = ''; Error = '' } }); $t = $v.Lines -join "`n"
    T 'utilman.exe MISSING: a WARNING of its own -- the old block printed nothing' ($v.Missing -and (-not $v.Hit) -and $v.State -eq 'bins=missing,def=none' -and $t -match '(?m)^\[WARNING\] utilman\.exe is MISSING from the system directory') $t
    $v = Get-BinariesVerdict -Ifeo 'ifeo=clean' -Def $none -Bins (BinList @{ 'Narrator.exe' = @{ Name = 'Narrator.exe'; Exists = $false; Status = ''; Signer = ''; Hash = ''; Error = '' } })
    T 'Narrator.exe missing is a WARNING like the rest: Windows ships it' ($v.Missing -and ($v.Lines -join ' ') -match '\[WARNING\] Narrator\.exe is MISSING') ($v.Lines -join ' | ')
    $v = Get-BinariesVerdict -Ifeo 'ifeo=clean' -Def $none -Bins (BinList @{ 'sethc.exe' = @{ Name = 'sethc.exe'; Exists = $true; Status = ''; Signer = ''; Hash = ''; Error = 'IOException: sharing violation' } }); $t = $v.Lines -join "`n"
    T 'a signature that could not be read is a raised gap, never a pass' ($v.Gap -and $v.State -eq 'bins=gap,def=none' -and $t -match 'NOT performed in full -- 1 binary\(ies\) could not be read: sethc\.exe' -and $t -notmatch '\[OK\] The accessibility binaries present') $t
    # A valid Microsoft signature, and the wrong program.
    function Swap { param([string]$Name, [string]$Own, [string]$At = '', [string]$State = 'ok', [string]$Err = '', $Os = $true)
        $x = @{ Name = $Name; Exists = $true; Status = 'Valid'; Signer = 'CN=Microsoft Windows, O=Microsoft Corporation, C=US'; Hash = 'x'; Error = ''; Os = $Os; Link = $false; OwnState = $State; Own = $Own; OwnError = $Err; OtherAt = $At }
        return Get-BinariesVerdict -Ifeo 'ifeo=clean' -Def $none -Bins (BinList @{ $Name = $x })
    }
    foreach ($c in @(@('utilman.exe', 'Cmd.Exe', 'C:\Windows\System32\cmd.exe'), @('sethc.exe', 'PowerShell.EXE', 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'), @('sethc.exe', 'osk.exe', 'C:\Windows\System32\osk.exe'), @('AtBroker.exe', 'Taskmgr.exe', 'C:\Windows\System32\taskmgr.exe'))) {
        $v = Swap $c[0] $c[1] $c[2]; $t = $v.Lines -join "`n"
        T ($c[1] + ' under the name ' + $c[0] + ', validly signed by Microsoft: CRITICAL, never "[OK] ... valid Microsoft signature"') ($v.Hit -and (-not $v.Odd) -and $v.State -eq 'bins=bad,def=none' -and $t -match ('(?m)^\[CRITICAL\] ' + [regex]::Escape($c[0]) + ' has been replaced by another Windows program: it was built as ' + [regex]::Escape($c[1]) + ', which Windows keeps at ' + [regex]::Escape($c[2])) -and $t -notmatch '\[OK\] The accessibility binaries present') $t
    }
    foreach ($c in @(@('utilman.exe', 'utilman2.exe'), @('utilman.exe', 'Utilman.exe'), @('Magnify.exe', 'ScreenMagnifier.exe'), @('Narrator.exe', 'SR.exe'), @('AtBroker.exe', 'ATBroker.exe'), @('sethc.exe', 'SETHC.EXE'))) {
        $v = Swap $c[0] $c[1] ('C:\Windows\System32\' + $c[1])
        T ('the name Windows builds it under is clean: ' + $c[0] + ' built as ' + $c[1]) ((-not ($v.Hit -or $v.Odd -or $v.Gap)) -and $v.State -eq 'bins=ok,def=none') ($v.Lines -join ' | ')
    }
    foreach ($c in @(@('sysinfo.exe', 'ok', 'not known for it: sysinfo\.exe'), @('', 'ok', 'carries no built-in name'), @('', 'nover', 'carries no built-in name'), @('', 'nores', 'carries no built-in name'), @('', 'notpe', 'carries no built-in name'), @('sethc.exe', 'nover', 'not known for it'), @(('sethc.exe' + [char]0xAD), 'ok', 'not known for it: sethc\.exe\?'), @('sethc.exe ', 'ok', 'not known for it'))) {
        $v = Swap 'sethc.exe' $c[0] '' $c[1]; $t = $v.Lines -join "`n"
        T ('a Microsoft-signed file built under no known name [' + ($c[0] -replace '[^\x20-\x7E]', '?') + '/' + $c[1] + ']: a WARNING of its own, never [OK]') ($v.Odd -and (-not $v.Hit) -and $v.State -eq 'bins=odd,def=none' -and $t -match ('(?m)^\[WARNING\] sethc\.exe is signed by Microsoft but .*' + $c[2]) -and $t -notmatch '\[OK\] The accessibility binaries present') $t
    }
    foreach ($os in $false, $null) {
        $v = Swap 'sethc.exe' 'sethc.exe' '' 'ok' '' $os; $t = $v.Lines -join "`n"
        T ('sethc.exe signed by a "Microsoft Windows" whose files Windows does not mark as its own [' + $os + ']: CRITICAL, never [OK]') ($v.Hit -and $v.State -eq 'bins=bad,def=none' -and $t -match '(?m)^\[CRITICAL\] sethc\.exe is not the file Windows ships: ' -and $t -notmatch '\[OK\] The accessibility') $t
    }
    $l = BinList; foreach ($b in $l) { $b.Os = $null }
    $v = Get-BinariesVerdict -Ifeo 'ifeo=clean' -Def $none -Bins $l; $t = $v.Lines -join "`n"
    T 'no answer about any of the eight: a raised gap, not eight findings and not [OK]' ($v.Gap -and (-not $v.Hit) -and $t -match 'did not say whether any of these programs is its own' -and $t -notmatch '\[OK\] The accessibility') $t
    $l = BinList; foreach ($b in $l) { $b.Os = $false }
    $v = Get-BinariesVerdict -Ifeo 'ifeo=clean' -Def $none -Bins $l
    T 'all eight signed by the made-up signer: CRITICAL, as one would be' ($v.Hit -and $v.State -eq 'bins=bad,def=none') ($v.Lines -join ' | ')
    $v = Swap 'AtBroker.exe' ('atbro' + [char]0x212A + 'er.exe')
    T 'a name with a KELVIN SIGN for its k is not that name' ($v.Odd) ($v.Lines -join ' | ')
    foreach ($c in @(@('error', 'IOException: in use'), @('badver', ''), @('badres', ''), @('', ''))) {
        $v = Swap 'osk.exe' '' '' $c[0] $c[1]
        T ('a built-in name that could not be read [' + $c[0] + ']: a raised gap, never a pass and never a swap') ($v.Gap -and -not ($v.Hit -or $v.Odd) -and $v.State -eq 'bins=gap,def=none' -and ($v.Lines -join ' ') -match 'osk\.exe \(its built-in name: ') ($v.Lines -join ' | ')
    }
    $v = Get-BinariesVerdict -Ifeo 'ifeo=clean' -Def $none -Bins (BinList @{ 'sethc.exe' = @{ Name = 'sethc.exe'; Exists = $true; Status = ''; Signer = ''; Hash = ''; Error = ''; Link = $true } }); $t = $v.Lines -join "`n"
    T 'a link in place of sethc.exe: CRITICAL, and nothing it points to is judged' ($v.Hit -and (-not $v.Odd) -and $v.State -eq 'bins=bad,def=none' -and $t -match '(?m)^\[CRITICAL\] sethc\.exe is a link to another file') $t
    foreach ($sg in 'CN=Not Microsoft Windows, O=Microsoft Corporation, C=US', 'CN=Microsoft Windows Hardware Compatibility Publisher, O=Microsoft Corporation, C=US', 'CN=Microsoft Corporation, O=Microsoft Corporation, C=US', 'CN=Microsoft Windows Publisher, O=Microsoft Corporation, C=US', 'O=Microsoft Corporation, CN=Microsoft Windows') {
        $v = Get-BinariesVerdict -Ifeo 'ifeo=clean' -Def $none -Bins (BinList @{ 'sethc.exe' = @{ Name = 'sethc.exe'; Exists = $true; Status = 'Valid'; Signer = $sg; Hash = 'x'; Error = ''; OwnState = 'ok'; Own = 'sethc.exe' } }); $t = $v.Lines -join "`n"
        T ('the right name under another Microsoft signer is a WARNING, never [OK]: ' + $sg) ($v.Odd -and (-not $v.Hit) -and $v.State -eq 'bins=odd,def=none' -and $t -match '(?m)^\[WARNING\] sethc\.exe has the right built-in name but is not signed as') $t
    }
    $v = Get-BinariesVerdict -Ifeo 'ifeo=clean' -Def $none -Bins (BinList @{ 'EaseOfAccessDialog.exe' = @{ Name = 'EaseOfAccessDialog.exe'; Exists = $false } }); $t = $v.Lines -join "`n"
    T 'EaseOfAccessDialog.exe absent: said, not raised' ((-not ($v.Hit -or $v.Missing -or $v.Gap -or $v.Odd)) -and $v.State -eq 'bins=ok,def=none' -and $t -match '(?m)^\[INFO\] EaseOfAccessDialog\.exe is not on this Windows') $t
    $v = Swap 'EaseOfAccessDialog.exe' 'Cmd.Exe' 'C:\Windows\System32\cmd.exe'
    T 'cmd.exe as EaseOfAccessDialog.exe is CRITICAL like the rest' ($v.Hit -and $v.State -eq 'bins=bad,def=none') ($v.Lines -join ' | ')
    $v = Get-BinariesVerdict -Ifeo 'ifeo=clean' -Def $none -Bins (BinList @{ 'sethc.exe' = @{ Name = 'sethc.exe'; Exists = $true; Error = 'IOException: in use' }; 'osk.exe' = @{ Name = 'osk.exe'; Exists = $false } })
    T 'one missing and one unreadable: both raised, and the tile gets the missing one' ($v.Gap -and $v.Missing -and $v.State -eq 'bins=missing,def=none') ($v.Lines -join ' | ')
    $x = Swap 'utilman.exe' 'Cmd.Exe' 'C:\Windows\System32\cmd.exe'
    $v = Get-BinariesVerdict -Ifeo 'ifeo=clean' -Def $none -Bins (BinList @{ 'utilman.exe' = @{ Name = 'utilman.exe'; Exists = $true; Status = 'Valid'; Signer = 'CN=Microsoft Windows, O=Microsoft Corporation, C=US'; Hash = 'x'; Error = ''; OwnState = 'ok'; Own = 'Cmd.Exe'; OtherAt = 'C:\Windows\System32\cmd.exe' }; 'sethc.exe' = @{ Name = 'sethc.exe'; Exists = $true; Status = ''; Signer = ''; Hash = ''; Error = 'IOException: in use' }; 'osk.exe' = @{ Name = 'osk.exe'; Exists = $false } })
    T 'a swap, an unreadable file and a missing one at once: all three raised, the state says bad' ($v.Hit -and $v.Gap -and $v.Missing -and $v.State -eq 'bins=bad,def=none') ($v.Lines -join ' | ')
    T 'the swap tells the reader what to do, on a line that is not a second finding' (@($x.Lines | Where-Object { $_ -match '^\[INFO\] .*sfc /scannow' }).Count -eq 1 -and @($x.Lines | Where-Object { $_ -match '^\[(CRITICAL|WARNING)\]' }).Count -eq 1) ($x.Lines -join ' | ')
    $v = Get-BinariesVerdict -Ifeo 'ifeo=clean' -Def $none -Bins @()
    T 'no binary results at all is a gap, never "[OK] ... valid Microsoft signature"' ($v.Gap -and ($v.Lines -join ' ') -notmatch '\[OK\] The accessibility binaries present') ($v.Lines -join ' | ')
    if ($fails) { Write-Output "[FAIL] $fails accessibility_backdoor_check self-test expectation(s) unmet"; exit 1 }
    Write-Output '[OK] accessibility_backdoor_check self-test: a Debugger or a replaced binary keeps its CRITICAL wording; another Microsoft program under one of these names is CRITICAL although its signature is valid; a key, a binary or Defender that could not be read is a raised gap, never an all-clear; and Section 17 states Section 13''s verdict instead of measuring again.'
    exit 0
}

# --- live ---------------------------------------------------------------------
if (-not $Part) { 'accessibility_backdoor_check: -Part is required (Ifeo or Binaries).'; exit 1 }
if ($Elevated -lt 0) {
    $Elevated = 0
    try { if ((New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { $Elevated = 1 } } catch {}
}
$root = ([string]$KeyRoot).TrimEnd('\')
$v = $null; $stateName = ''; $stateRx = ''
try {
    if ($Part -eq 'Ifeo') {
        $stateName = 'dz_accifeo_state.txt'; $stateRx = '^ifeo=(clean|hijack|gap|hijack\+gap)$'
        $ifeo = "$root\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
        $base = Read-RegValueState -KeyPath $ifeo -Name 'Debugger'
        $reads = @(); foreach ($b in $script:AccBins) { $reads += @{ Bin = $b; S = (Read-RegValueState -KeyPath (Join-Path $ifeo $b) -Name 'Debugger') } }
        $v = Get-IfeoVerdict -Base $base -Reads $reads
    } else {
        $stateName = 'dz_accbin_state.txt'; $stateRx = '^bins=(ok|bad|odd|missing|gap),def=(none|found|na|gap|deferred)$'
        $def = $null
        if ($Elevated -ne 1) { $def = @{ State = 'deferred'; Rows = @(); Error = '' } }
        else {
            # Always ASKED: Defender keeps its history in passive mode, and a
            # detection from before another antivirus took over is exactly
            # the evidence wanted. Only a FAILED query looks at the mode.
            try {
                # A detection record (MSFT_MpThreatDetection) carries no
                # ThreatName: the name lives on the threat (Get-MpThreat),
                # joined by ThreatID. Filtering the detection on ThreatName
                # matched nothing on every machine and printed "[OK] No ...
                # detections on record" having compared nothing.
                $names = @{}
                $hist = @(Get-MpThreatDetection -ErrorAction Stop)
                if ($hist.Count) { foreach ($t in @(Get-MpThreat -ErrorAction Stop)) { $names[[string]$t.ThreatID] = [string]$t.ThreatName } }
                $d = @($hist | Where-Object { $names[[string]$_.ThreatID] -match 'AccessibilityEscalation' })
                if ($d.Count -gt 0) { $def = @{ State = 'found'; Rows = @($d | ForEach-Object { ($names[[string]$_.ThreatID] + '  action succeeded: ' + [string]$_.ActionSuccess + '  first seen: ' + [string]$_.InitialDetectionTime) }); Error = '' } }
                else { $def = @{ State = 'none'; Rows = @(); Error = '' } }
            } catch {
                $err = ($_.Exception.GetType().Name + ': ' + $_.Exception.Message)
                # Section 9 said Defender is the active antivirus: it should
                # have answered, so this is a gap. Anything else (another
                # antivirus, or a mode Section 9 could not establish): said
                # as not consulted, never as a clean history.
                $def = @{ State = $(if ($DefenderMode -eq 'Normal') { 'failed' } else { 'na' }); Rows = @(); Error = $err }
            }
        }
        $sys = $SystemDir; if (-not $sys) { $sys = Join-Path $env:SystemRoot 'System32' }
        $bins = @()
        foreach ($n in $script:AccBins) {
            $f = Join-Path $sys $n
            $b = @{ Name = $n; Exists = $false; Status = ''; Signer = ''; Os = $null; Hash = ''; Error = ''; Link = $false; OwnState = ''; Own = ''; OwnError = ''; OtherAt = '' }
            # The folder's own listing says whether the file is there:
            # Test-Path answers "no" for a file it may not see.
            try { $b.Exists = (@([IO.Directory]::GetFiles($sys, $n)).Count -gt 0) } catch { $b.Exists = $true; $b.Error = ($_.Exception.GetType().Name + ': ' + $_.Exception.Message) }
            if ($b.Exists -and -not $b.Error) {
                # GetAttributes answers about the name itself: it does not
                # follow a link, so this opens nothing the link points to.
                try { $b.Link = (([IO.File]::GetAttributes($f) -band [IO.FileAttributes]::ReparsePoint) -ne 0) } catch { $b.Error = ($_.Exception.GetType().Name + ': ' + $_.Exception.Message) }
            }
            if ($b.Exists -and -not $b.Error -and -not $b.Link) {
                try {
                    $sig = Get-AuthenticodeSignature -LiteralPath $f -ErrorAction Stop
                    $b.Status = [string]$sig.Status; $b.Os = $sig.IsOSBinary
                    if ($sig.SignerCertificate) { $b.Signer = [string]$sig.SignerCertificate.Subject }
                    if ($script:MustExist -contains $n) { $b.Hash = [string](Get-FileHash -LiteralPath $f -Algorithm SHA256 -ErrorAction Stop).Hash }
                    $o = Read-OwnName $f
                    $b.OwnState = [string]$o.State; $b.Own = [string]$o.Orig; $b.OwnError = [string]$o.Error
                    $b.OtherAt = Find-WindowsProgram $b.Own
                } catch { $b.Error = ($_.Exception.GetType().Name + ': ' + $_.Exception.Message) }
            }
            $bins += $b
        }
        $v = Get-BinariesVerdict -Ifeo $IfeoState -Def $def -Bins $bins
    }
} catch { $v = $null }
if ($null -eq $v -or [string]$v.State -notmatch $stateRx) {
    # No verdict is never a verdict: write no state, and the bat raises the
    # gap for a tool that ran without one.
    'accessibility_backdoor_check: the grading step failed; no verdict was written.'
    exit 1
}
foreach ($l in $v.Lines) { $l }
if (-not $StateFile) { $StateFile = Join-Path $MarkerDir $stateName }
if ($Part -eq 'Ifeo') {
    if ($v.Hit) { Write-Marker -Name 'accifeo_hit' -Sev 'CRITICAL' }
    if ($v.Gap) { Write-Marker -Name 'accifeo_gap' -Sev 'WARNING' }
} else {
    if ($v.Hit) { Write-Marker -Name 'accbin_hit' -Sev 'CRITICAL' }
    if ($v.Odd) { Write-Marker -Name 'accbin_odd' -Sev 'WARNING' }
    if ($v.Missing) { Write-Marker -Name 'accbin_missing' -Sev 'WARNING' }
    if ($v.Gap) { Write-Marker -Name 'accbin_gap' -Sev 'WARNING' }
    if ($v.Deferred -gt 0) { Write-Marker -Name 'accbin_deferred' -Sev ([string]$v.Deferred) }
}
try { Set-Content -LiteralPath $StateFile -Value $v.State -Encoding ASCII -ErrorAction Stop }
catch { ('accessibility_backdoor_check: the verdict above could not be saved for the dashboard (' + (ConvertTo-PrintableText $_.Exception.Message) + ').'); exit 1 }
exit 0
