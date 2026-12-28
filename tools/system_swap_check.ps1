# system_swap_check.ps1 -- a shell or script runner sitting in System32 or
# SysWOW64 under ANOTHER program's name (T1036). Section 14.
#
# WHY: cmd.exe copied over another program keeps its valid Microsoft
# signature, so a signature check passes it, and whatever starts the other
# program (a service, a task, a person) starts a command prompt. Section 17
# checks the programs the sign-in screen starts; this checks the rest.
#
# THE RULE (pure, in Get-SwapVerdict, pinned by -SelfTest):
#   * the name a program was BUILT under is read from its own bytes
#     (Read-OwnName). Windows' version functions are not used: they take the
#     strings from the language file found by the program's current name;
#   * built as a shell or a program that runs what it is told ($script:Hosts),
#     under any other file name -> CRITICAL. MEASURED on build 26100: of the
#     657 programs in System32 and the 347 in SysWOW64, none is. A file has
#     two built-in names; a file that is not Microsoft's and says it only in
#     the second, or is validly signed by another company -> WARNING;
#   * no built-in name: compared, byte for byte, with the programs that run
#     what they are told and carry none (pcalua.exe, ssh.exe) -> CRITICAL when
#     equal; otherwise always listed, never cleared;
#   * any other mismatch is ordinary (a clean Windows has dozens,
#     $script:KnownNames). One that is NOT on that list is named as [INFO]:
#     listed, not cleared, and it raises nothing;
#   * a name ending in a space or a dot -> WARNING, and it is not opened:
#     Windows drops the ending, so it would open the file beside it;
#   * a link is not opened; where it points is read from the link itself. To
#     a shell under another name -> CRITICAL; to a file of the same name in
#     a folder only administrators write to -> [INFO] (Docker does this,
#     MEASURED), said as not checked; anywhere else -> WARNING; a target that
#     could not be read -> a gap;
#   * a file or folder that could not be read is a gap: raised, or deferred
#     when a standard-user token was refused.
# LIMITS: another build of pcalua.exe or ssh.exe is only listed; a tool that
# is not in $script:Hosts (reg.exe, net.exe, curl.exe) is only listed; a file
# whose built-in name was edited loses its signature, and no check here reads
# every signature (47 s for System32 on the runner); subfolders are not read.
#
# Markers: dz_sysswap_hit (CRITICAL) / _odd (WARNING) / _gap / _deferred /
# _done (written last).
#
# Usage:
#   powershell -File tools\system_swap_check.ps1 [-MarkerDir <dir>] [-Elevated 0|1]
#   powershell -File tools\system_swap_check.ps1 -SelfTest   (no Windows folder is read; three small files are made in
# the temp folder and removed)
#
# Windows PowerShell 5.1 compatible; pure ASCII. Read-only.

[CmdletBinding()]
param(
    [string]$MarkerDir = $env:TEMP,
    [int]$Elevated = -1,
    [int]$BudgetSeconds = 300,
    # Only CI changes this: scratch folders standing in for System32.
    [string[]]$Dirs,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Continue'
if (-not $MarkerDir) { $MarkerDir = [IO.Path]::GetTempPath() }

# Built-in name -> the one file name Windows keeps it under. Lower case.
# MEASURED on build 26100, wmic.exe alone recalled (it is not on that Windows).
$script:Hosts = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::Ordinal)
foreach ($n in 'cmd', 'powershell', 'powershell_ise', 'wscript', 'cscript', 'mshta', 'rundll32', 'regsvr32', 'msiexec', 'wmic', 'forfiles', 'conhost', 'explorer', 'taskmgr', 'mmc', 'bash', 'wsl', 'scriptrunner', 'msbuild', 'installutil', 'regasm', 'regsvcs', 'cmstp', 'schtasks', 'certutil', 'bitsadmin', 'runas', 'winrs', 'hh', 'regedit', 'control', 'ftp', 'at') { $script:Hosts[($n + '.exe')] = ($n + '.exe') }
$script:Hosts['pwsh.dll'] = 'pwsh.exe'

# file name = built-in name, for the programs a clean Windows keeps under a
# name they were not built with. MEASURED, build 26100.
$script:KnownNames = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
foreach ($n in @(
    'apphostregistrationverifier.exe=apphostnameregistrationverifier.exe', 'applytrustoffline.exe=applytrustoffline.program', 'audiodg.exe=audioadg.exe',
    'bdeuisrv.exe=bdeuisrv.dll', 'certenrollctrl.exe=enrollcomserver.exe', 'dcgpofix.exe=defaultgpofix',
    'devicepairingwizard.exe=devicepairing.exe', 'dfrgui.exe=lhdfrgui.exe', 'dplaysvr.exe=wcodstub.dll',
    'dpnsvr.exe=wcodstub.dll', 'hcsdiag.exe=hyper-v host compute service diagnostics tool', 'hnsdiag.exe=hyper-v host network service diagnostics tool',
    'hvc.exe=hyper-v command line tool', 'la57setup.exe=la57setup.dll', 'magnify.exe=screenmagnifier.exe',
    'mavinject.exe=mavinject32.exe', 'mavinject.exe=mavinject64.exe', 'mfpmp.exe=mf.dll',
    'microsoftedgebchost.exe=microsoftedgecp.exe', 'microsoftedgedevtools.exe=microsoftedgecp.exe', 'msinfo32.exe=msinfo.dll',
    'narrator.exe=sr.exe', 'nbtstat.exe=nbtinfo.exe', 'ndkperfcmd.exe=rdmaperf.sys',
    'ndkping.exe=rdmaping.sys', 'nltest.exe=nltestrk.exe', 'nmbind.exe=corebind.exe',
    'ntoskrnl.exe=ntkrnlmp.exe', 'nvspinfo.exe=nvspinfo.program', 'prproc.exe=playready process exe',
    'rasautou.exe=rasdlui.exe', 'rdpsign.exe=tssigntool.exe', 'register-cimprovider.exe=register-cimprovider2.exe',
    'rmactivate_isv.exe=rmactivate.exe', 'securekernella57.exe=securekernel.exe', 'servermanager.exe=servermanager.dll',
    'setup16.exe=setup.exe', 'spatialaudiolicensesrv.exe=spatiallicensesrv.exe', 'sstext3d.scr=text3d',
    'tar.exe=bsdtar', 'tstheme.exe=tsthemes.exe', 'ucsvc.exe=bfsvc.exe',
    'upnpcont.exe=upnpcont.dll', 'utilman.exe=utilman2.exe', 'w32tm.exe=w32time.dll',
    'wimserv.exe=extractr.exe', 'windows.media.backgroundplayback.exe=windows.media.playback.exe', 'winload.exe=osloader.exe',
    'winresume.exe=hiberrsm.exe', 'wlrmdr.exe=wlrmndr.exe'
    )) { [void]$script:KnownNames.Add($n) }

# Two Microsoft publishers sign other companies' files.
$script:ForOthers = 'CN=Microsoft (Windows Hardware Compatibility Publisher|3rd Party Application Component)'
# Graded in Section 17, by tools\accessibility_backdoor_check.ps1.
$script:SignIn = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
foreach ($n in 'sethc.exe', 'utilman.exe', 'osk.exe', 'magnify.exe', 'narrator.exe', 'displayswitch.exe', 'atbroker.exe', 'easeofaccessdialog.exe') { [void]$script:SignIn.Add($n) }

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

# PURE. A built-in name as it is compared: no quotes or spaces around it,
# lower case. A name that is not plain ASCII is left as it is, so it can
# equal nothing on a list (lower-casing turns U+212A KELVIN SIGN into k).
function Get-FoldedName {
    param([string]$s)
    if (-not [regex]::IsMatch($s, '^[\x20-\x7E]*\z')) { return $s }
    return $s.Trim([char[]]@(' ', '"')).ToLowerInvariant()
}

# PURE. A FILE name as it is compared: lower case, nothing trimmed, because
# "sethc.exe " is not sethc.exe.
function Get-FileKey {
    param([string]$s)
    if (-not [regex]::IsMatch($s, '^[\x20-\x7E]*\z')) { return $s }
    return $s.ToLowerInvariant()
}

# PURE. The shell or script runner a program was built as, or $null:
# @{ File = the name Windows keeps it under; Shown = the built-in name that
# says so; Second = only the second of the two names does }.
function Get-HostMatch {
    param($F)
    $i = 0
    foreach ($s in [string]$F.Orig, [string]$F.Internal) {
        $i++
        $n = Get-FoldedName $s
        if (-not $n) { continue }
        foreach ($t in $n, ($n + '.exe')) {
            if ($script:Hosts.ContainsKey($t)) { return @{ File = $script:Hosts[$t]; Shown = $s; Second = ($i -eq 2 -and [string]$F.Orig -ne '') } }
        }
    }
    return $null
}

# PURE. One program -> 'ok' | 'host' | 'nameless' | 'other' | 'unread'.
function Get-SwapGrade {
    param($F)
    if (-not [regex]::IsMatch([string]$F.State, '^(ok|nover|nores|notpe)\z')) { return 'unread' }
    $file = Get-FileKey ([string]$F.Name)
    $h = Get-HostMatch $F
    if ($h) {
        if ([string]::Equals($file, $h.File, 'Ordinal')) { return 'ok' }
        return 'host'
    }
    if (-not (Get-FoldedName ([string]$F.Orig)) -and -not (Get-FoldedName ([string]$F.Internal))) { return 'nameless' }
    $dot = $file.LastIndexOf([char]'.')
    $base = $(if ($dot -gt 0) { $file.Substring(0, $dot) } else { $file })
    $orig = Get-FoldedName ([string]$F.Orig)
    foreach ($o in $orig, (Get-FoldedName ([string]$F.Internal))) {
        if ($o -and ([string]::Equals($o, $file, 'Ordinal') -or [string]::Equals($o, $base, 'Ordinal'))) { return 'ok' }
    }
    if ($script:KnownNames.Contains($file + '=' + $orig)) { return 'ok' }
    return 'other'
}

# PURE. A link in a system folder -> 'same' | 'host' | 'elsewhere' |
# 'unread'. $Places: folders only administrators write to, lower case with
# the closing backslash; @{ Direct = the system folders; Under = Program Files }.
function Get-LinkGrade {
    param($F, [string]$Dir, $Places)
    $t = ([string]$F.Target)
    if (-not $t) { return 'unread' }
    if ($t.StartsWith('\??\', 'Ordinal')) { $t = $t.Substring(4) }
    # A relative target starts at the link's folder.
    if ($t.IndexOf([char]':') -lt 0 -and -not $t.StartsWith('\', 'Ordinal')) { $t = $Dir + '\' + $t }
    $t = $t.Replace([char]'/', [char]'\')
    if ([regex]::IsMatch($t, '^[A-Za-z]:\\')) {
        $seg = New-Object System.Collections.ArrayList
        foreach ($x in $t.Split([char]'\')) {
            if ($x -ceq '.') { continue }
            if ($x -ceq '..') { if ($seg.Count -gt 1) { $seg.RemoveAt($seg.Count - 1) }; continue }
            [void]$seg.Add($x)
        }
        $t = $seg.ToArray() -join '\'
    }
    $low = Get-FileKey $t
    $cut = $low.LastIndexOf([char]'\')
    $leaf = $low.Substring($cut + 1); $folder = $low.Substring(0, $cut + 1)
    $name = Get-FileKey ([string]$F.Name)
    if (-not [string]::Equals($leaf, $name, 'Ordinal')) {
        foreach ($v in $script:Hosts.Values) { if ([string]::Equals($leaf.TrimEnd([char[]]@(' ', '.')), $v, 'Ordinal')) { return 'host' } }
        return 'elsewhere'
    }
    # Only a plainly written local path is taken at its word: no
    # short name, no folder ending in a dot or a space.
    if (-not [regex]::IsMatch($low, '^[a-z]:\\[^/:*?"<>|]+\z') -or [regex]::IsMatch($low, '\\\\|[ .]\\|~')) { return 'elsewhere' }
    foreach ($p in @($Places.Direct)) { if ([string]::Equals($folder, [string]$p, 'Ordinal')) { return 'same' } }
    foreach ($p in @($Places.Under)) { if ([string]$p -and $folder.StartsWith([string]$p, 'Ordinal')) { return 'same' } }
    return 'elsewhere'
}

# PURE. $Folders: @( @{ Dir; State = ok|missing|unreadable; Error; Denied;
# Required; Left = files not looked at; Files = @( @{ Name; Path; Link; Target; State; Orig;
# Internal; Error; Denied; Sig; Signer } ) } ).
# Returns @{ Lines; Hit; Odd; Gap; Deferred }.
function Get-SwapVerdict {
    param($Folders, [bool]$IsElevated, $Places)
    $out = New-Object System.Collections.ArrayList
    $unread = New-Object System.Collections.ArrayList
    $denied = New-Object System.Collections.ArrayList
    $listed = New-Object System.Collections.ArrayList
    $links = New-Object System.Collections.ArrayList
    $nameless = New-Object System.Collections.ArrayList
    $r = @{ Hit = $false; Odd = $false; Gap = $false; Deferred = $false }
    $read = 0; $answered = 0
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
        $answered++
        if (@($d.Files).Count -eq 0) { [void]$unread.Add(($dir + ' (it listed no program, and Windows keeps hundreds there)')) }
        if ([int]$d.Left -gt 0) { [void]$unread.Add(($dir + ' (the time budget ran out with ' + [string]$d.Left + ' program(s) not looked at)')) }
        foreach ($f in @($d.Files)) {
            if ($null -eq $f) { continue }
            $p = ConvertTo-PrintableText ([string]$f.Path)
            if ($f.EndsOdd) {
                $r.Odd = $true
                [void]$out.Add(('[WARNING] "' + $p + '" has a name ending in a space or a dot. Windows drops the ending when it opens a file by name, so it cannot be started or checked the ordinary way, and a program of the same name without the ending is opened instead. This check did not open the file (T1036).'))
                continue
            }
            if ($f.Link) {
                $to = ConvertTo-PrintableText ([string]$f.Target)
                switch (Get-LinkGrade $f ([string]$d.Dir) $Places) {
                    'same' { [void]$links.Add(($p + ' -> ' + $to)) }
                    'host' {
                        $r.Hit = $true
                        [void]$out.Add(('[CRITICAL] ' + $p + ' is a link to ' + $to + ': a program that runs what it is told is there under another name (the link was not opened) (T1036).'))
                    }
                    'elsewhere' {
                        $r.Odd = $true
                        [void]$out.Add(('[WARNING] ' + $p + ' is a link to ' + $to + ': starting the program starts that file instead, and this check could not confirm that it is the same program in a folder only administrators can write to (the link was not opened) (T1036).'))
                    }
                    default { [void]$unread.Add(($p + ' (stored through a link whose target could not be read' + $(if ([string]$f.Error) { ': ' + (ConvertTo-PrintableText ([string]$f.Error)) } else { '' }) + ')')) }
                }
                continue
            }
            $own = ConvertTo-PrintableText $(if ([string]$f.Orig) { [string]$f.Orig } else { [string]$f.Internal })
            switch (Get-SwapGrade $f) {
                'ok' { $read++ }
                'host' {
                    $read++
                    $sig = ' (signature: ' + $(if ([string]$f.Sig) { ConvertTo-PrintableText ([string]$f.Sig) } else { 'not read' }) + $(if ([string]$f.Signer) { ', ' + (ConvertTo-PrintableText ([string]$f.Signer)) } else { '' }) + ')'
                    $h = Get-HostMatch $f
                    $own = ConvertTo-PrintableText $h.Shown
                    $ours = ([string]$f.Sig -ceq 'Valid' -and [string]$f.Signer -cmatch '(^|,\s*)O=Microsoft Corporation\s*(,|\z)' -and [string]$f.Signer -cnotmatch $script:ForOthers)
                    if ([string]$f.Sig -ceq 'Valid' -and [string]$f.Signer -and -not $ours) {
                        $r.Odd = $true
                        [void]$out.Add(('[WARNING] ' + $p + ' says it was built as ' + $own + ', a program that runs what it is told, and it is signed as another company''s program' + $(if ([string]$f.Signer -cmatch $script:ForOthers) { ', under a name Microsoft uses to sign other companies'' files' } else { '' }) + $sig + ' (T1036).'))
                    } elseif ($h.Second -and -not $ours) {
                        $r.Odd = $true
                        [void]$out.Add(('[WARNING] ' + $p + ' has two built-in names, ' + (ConvertTo-PrintableText ([string]$f.Orig)) + ' and ' + $own + '; the second is a program that runs what it is told, and no valid Microsoft signature was read that says which is true' + $sig + ' (T1036).'))
                    } else {
                        $r.Hit = $true
                        [void]$out.Add(('[CRITICAL] ' + $p + ' was built as ' + $own + ': a program that runs what it is told is there under another name' + $sig + ' (T1036).'))
                    }
                }
                'nameless' {
                    $read++
                    if ([string]$f.SameAs) {
                        $r.Hit = $true
                        [void]$out.Add(('[CRITICAL] ' + $p + ' is a copy of ' + (ConvertTo-PrintableText ([string]$f.SameAs)) + ': a program that runs what it is told is there under another name (the two files are equal, byte for byte) (T1036).'))
                    } elseif ([string]$f.NotCompared) {
                        $t = $p + ' (it carries no built-in name, and it could not be compared with ' + (ConvertTo-PrintableText ([string]$f.NotCompared)) + ')'
                        if ($f.CompareDenied) { [void]$denied.Add($t) } else { [void]$unread.Add($t) }
                    }
                    else { [void]$nameless.Add($p) }
                }
                'other' { $read++; [void]$listed.Add(($p + ' (built as ' + $own + ')')) }
                default {
                    $t = $p + ' (' + $(if ([string]$f.Error) { ConvertTo-PrintableText ([string]$f.Error) } else { 'its built-in name could not be followed' }) + ')'
                    if ($f.Denied) { [void]$denied.Add($t) } else { [void]$unread.Add($t) }
                }
            }
        }
    }
    if ($r.Hit) { [void]$out.Add('[INFO] Anything that starts the program by its file name starts the other one instead, and a valid Microsoft signature does not show it. If Windows ships a program of that name, sfc /scannow run as administrator puts it back. Keep a copy and find out what put it there first; the change needs administrator rights, so treat this PC as compromised until that is known.') }
    if ($links.Count) { [void]$out.Add(('[INFO] Links to a file of the same name in a folder normally only administrators write to (not opened, so what is there was NOT checked): ' + (Get-CappedList $links) + '.')) }
    if ($listed.Count) { [void]$out.Add(('[INFO] Built under another name than their file name, and not on the list measured on a clean Windows (listed, not cleared; another Windows version or an installed product is the usual reason): ' + (Get-CappedList $listed) + '.')) }
    if ($nameless.Count) { [void]$out.Add(('[INFO] Carry no built-in name, so this check cannot say what they are (a clean Windows has about ten' + $(if (@($Places.Bare).Count) { '; compared with this PC''s ' + (@($Places.Bare | ForEach-Object { ConvertTo-PrintableText ([string]$_) }) -join ' and ') + ', and none is a copy of one under another name' } else { '' }) + '): ' + (Get-CappedList $nameless) + '.')) }
    # A refusal is the token's doing only on a standard-user token.
    if ($IsElevated) { foreach ($x in $denied) { [void]$unread.Add($x) } }
    elseif ($denied.Count) {
        $r.Deferred = $true
        [void]$out.Add(('[DEFERRED - ADMIN REQUIRED] ' + [string]$denied.Count + ' could not be read by a standard user: ' + (Get-CappedList $denied) + '.'))
    }
    if ($answered -eq 0 -and $unread.Count -eq 0 -and -not $r.Deferred) { [void]$unread.Add('no system folder answered') }
    if ($unread.Count) {
        $r.Gap = $true
        [void]$out.Add(('[WARNING] Swapped-program check NOT performed ' + $(if ($read) { 'in full ' } else { '' }) + '-- ' + [string]$unread.Count + ' could not be read: ' + (Get-CappedList $unread) + ', so a shell under another name among them would go unseen (T1036).'))
    }
    if (-not ($r.Hit -or $r.Odd -or $r.Gap -or $r.Deferred)) { [void]$out.Add(('[OK] No shell or script runner was found under another name (' + [string]$read + ' programs read; the sign-in screen''s are graded in Section 17' + $(if ($links.Count) { '; ' + [string]$links.Count + ' link(s) not followed' } else { '' }) + ').')) }
    $r.Lines = @($out.ToArray())
    return $r
}

function Get-CappedList {
    param($Items)
    $a = @($Items)
    $t = (@($a | Select-Object -First 60) -join '; ')
    if ($a.Count -gt 60) { $t += ('; and ' + [string]($a.Count - 60) + ' more') }
    return $t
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

# PURE. Why a comparison failed: 'refused' (this account may not read one of
# the two) | 'unknown' (anything else).
function Get-CompareFailure {
    param($Exception)
    $x = $Exception; while ($x.InnerException) { $x = $x.InnerException }
    if ($x -is [UnauthorizedAccessException]) { return 'refused' }
    return 'unknown'
}

# PURE. All the comparisons of one file. An equal file decides; else any
# failure that is not a refusal is a gap; else a refusal is the token's.
function Get-CompareVerdict {
    param($Answers)
    $c = @{ SameAs = ''; NotCompared = ''; Denied = $false }
    $refused = ''
    foreach ($x in $Answers) {
        switch ([string]$x.Got) {
            'same' { $c.SameAs = [string]$x.With }
            'different' { }
            'refused' { $refused = [string]$x.With }
            default { $c.NotCompared = [string]$x.With }
        }
    }
    if (-not $c.NotCompared -and $refused) { $c.NotCompared = $refused; $c.Denied = $true }
    return $c
}

# Live. Are two files equal? 'same' | 'different' | 'refused' | 'unknown' (one
# of them is a link or could not be read).
function Test-SameBytes {
    param([string]$A, [string]$B)
    try {
        foreach ($x in $A, $B) { if (([IO.File]::GetAttributes($x) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return 'unknown' } }
        if ((New-Object IO.FileInfo($A)).Length -ne (New-Object IO.FileInfo($B)).Length) { return 'different' }
        $h = @(foreach ($x in $A, $B) {
                $sha = [Security.Cryptography.SHA256]::Create(); $fs = $null
                try {
                    $fs = New-Object IO.FileStream($x, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
                    [BitConverter]::ToString($sha.ComputeHash($fs))
                } finally { if ($fs) { $fs.Dispose() }; $sha.Dispose() }
            })
        if ($h.Count -ne 2) { return 'unknown' }
        if ([string]::Equals($h[0], $h[1], 'Ordinal')) { return 'same' }
        return 'different'
    } catch { return (Get-CompareFailure $_.Exception) }
}

# Live. Does the folder, asked again, still list this name? Only a folder that
# answers without it makes a file gone; no answer means it is still there.
function Test-StillListed {
    param([string]$Dir, [string]$Name)
    try { return (@(Get-ChildItem -LiteralPath $Dir -Force -ErrorAction Stop | Where-Object { [string]::Equals([string]$_.Name, $Name, 'Ordinal') }).Count -gt 0) } catch { return $true }
}

# Live. One folder's programs. $SkipSignIn: Section 17 grades those.
function Read-SwapFolder {
    param([string]$Dir, [bool]$SkipSignIn, $Watch, $NamelessHosts)
    $d = @{ Dir = $Dir; State = 'ok'; Error = ''; Denied = $false; Left = 0; Files = @() }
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
        if ($SkipSignIn -and $script:SignIn.Contains((Get-FileKey $n))) { continue }
        if ($Watch.Elapsed.TotalSeconds -gt $BudgetSeconds) { $d.Left++; continue }
        $p = $Dir + '\' + $n
        $f = @{ Name = $n; Path = $p; Link = $false; Target = ''; EndsOdd = $false; SameAs = ''; NotCompared = ''; CompareDenied = $false; State = ''; Orig = ''; Internal = ''; Error = ''; Denied = $false; Sig = ''; Signer = '' }
        if ($n -cmatch '[ .]\z') { $f.EndsOdd = $true; [void]$files.Add($f); continue }
        if (($it.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            # Read from the link itself; the file it names is never opened.
            $f.Link = $true
            try { if ([string]$it.LinkType -ceq 'SymbolicLink') { $f.Target = [string](@($it.Target)[0]) } } catch { $f.Error = $_.Exception.Message }
            [void]$files.Add($f); continue
        }
        $o = Read-OwnName $p
        $f.State = $o.State; $f.Orig = $o.Orig; $f.Internal = $o.Internal; $f.Error = $o.Error
        if ($o.State -ceq 'error') {
            # Which refusal it was: the reader keeps only the message.
            try { $fs = New-Object IO.FileStream($p, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)); $fs.Dispose() }
            catch {
                $x = $_.Exception; while ($x.InnerException) { $x = $x.InnerException }
                $f.Denied = ($x -is [UnauthorizedAccessException])
                # Replaced while the audit ran: ordinary, and not a gap.
                if ($x -is [IO.FileNotFoundException] -and -not (Test-StillListed $Dir $n)) { continue }
            }
        }
        $g = Get-SwapGrade $f
        if ($g -ceq 'nameless') {
            $answers = New-Object System.Collections.ArrayList
            foreach ($q in $NamelessHosts) {
                if ([string]::Equals((Get-FileKey $p), (Get-FileKey $q), 'Ordinal') -or [string]::Equals((Get-FileKey $n), (Get-FileKey ([IO.Path]::GetFileName($q))), 'Ordinal')) { continue }
                [void]$answers.Add(@{ With = $q; Got = (Test-SameBytes $p $q) })
            }
            $c = Get-CompareVerdict $answers
            $f.SameAs = $c.SameAs; $f.NotCompared = $c.NotCompared; $f.CompareDenied = $c.Denied
        }
        if ($g -ceq 'host') {
            try {
                $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
                $f.Sig = [string]$s.Status; if ($s.SignerCertificate) { $f.Signer = [string]$s.SignerCertificate.Subject }
            } catch { $f.Sig = 'could not be read' }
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
    $msWin = 'CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'
    function P { param([string]$Name, [string]$Orig, [string]$Int = '', [string]$State = 'ok', [string]$Sig = 'Valid', [string]$Signer = $msWin, [string]$Err = '', [bool]$Denied = $false, [string]$To = '-')
        @{ Name = $Name; Path = ('C:\Windows\System32\' + $Name); Link = ($To -cne '-'); Target = $To; State = $State; Orig = $Orig; Internal = $Int; Error = $Err; Denied = $Denied; Sig = $Sig; Signer = $Signer } }
    $pl = @{ Bare = @('C:\Windows\System32\pcalua.exe'); Direct = @('c:\windows\system32\', 'c:\windows\syswow64\'); Under = @('c:\program files\', '') }
    function V { param($Files, [bool]$El = $true, [string]$State = 'ok', [string]$Err = '', [bool]$Denied = $false, [int]$Left = 0)
        $q = Get-SwapVerdict @(@{ Dir = 'C:\Windows\System32'; State = $State; Error = $Err; Denied = $Denied; Left = $Left; Files = @($Files) }) $El $pl
        $q.Text = ($q.Lines -join "`n"); return $q }
    function Clean { param($q) return (-not ($q.Hit -or $q.Odd -or $q.Gap -or $q.Deferred)) }
    $genuine = P 'calc.exe' 'CALC.EXE' 'CALC'

    # The ordinary machine. Every pair verbatim from the runner.
    foreach ($c in @(@('cmd.exe', 'Cmd.Exe', 'cmd'), @('mshta.exe', 'MSHTA.EXE', 'MSHTA.EXE'), @('rundll32.exe', 'RUNDLL32.EXE', 'rundll'), @('Taskmgr.exe', 'Taskmgr.exe', 'Task Manager'), @('bash.exe', 'Bash.exe', 'Bash.exe'),
            @('explorer.exe', 'EXPLORER.EXE', 'explorer'), @('systeminfo.exe', 'sysinfo.exe', 'systeminfo.exe'), @('cleanmgr.exe', 'CLEANMGR.DLL', 'CLEANMGR'), @('tar.exe', 'bsdtar', 'bsdtar'), @('w32tm.exe', 'w32time.dll', 'w32time.dll'),
            @('MicrosoftEdgeBCHost.exe', 'MicrosoftEdgeCP.exe', 'MicrosoftEdgeCP'), @('DeviceCredentialDeployment.exe', '"DeviceCredentialDeployment.exe"', '"DeviceCredentialDeployment.exe"'), @('mavinject.exe', 'mavinject64.exe', 'mavinject64.exe'),
            @('regedt32.exe', 'regedt32.exe', 'regedt32.exe'))) {
        $v = V @((P $c[0] $c[1] $c[2]))
        T ('a clean Windows keeps ' + $c[0] + ' built as [' + $c[1] + ']: nothing raised, nothing listed') ((Clean $v) -and $v.Text -cnotmatch 'listed, not cleared') $v.Text
    }
    $v = V @($genuine, (P 'cmd.exe' 'Cmd.Exe' 'cmd'))
    T 'an ordinary folder: [OK] counting what was read' ((Clean $v) -and $v.Text -cmatch '(?m)^\[OK\] No shell or script runner was found under another name \(2 programs read; the sign-in screen''s are graded in Section 17\)') $v.Text
    # The whole table: a name dropped from it must fail here.
    $want = 'at bash bitsadmin certutil cmd cmstp conhost control cscript explorer forfiles ftp hh installutil mmc msbuild mshta msiexec powershell powershell_ise regasm regedit regsvcs regsvr32 rundll32 runas schtasks scriptrunner taskmgr winrs wmic wscript wsl'
    $miss = @($want.Split(' ') | Where-Object { -not (V @((P 'wermgr.exe' ($_ + '.exe') ''))).Hit -or -not (Clean (V @((P ($_ + '.exe') ($_ + '.exe') '')))) })
    T 'every shell and script runner on the list is CRITICAL under another name and clean under its own' ($miss.Count -eq 0) ($miss -join ' ')

    # The swap.
    foreach ($c in @(@('Cmd.Exe', 'cmd'), @('PowerShell.EXE', 'POWERSHELL'), @('pwsh.dll', 'pwsh.dll'), @('MSHTA.EXE', 'MSHTA.EXE'), @('RUNDLL32.EXE', 'rundll'), @('wscript.exe', 'wscript.exe'), @('Taskmgr.exe', 'Task Manager'), @('MSBuild.exe', 'MSBuild.exe'))) {
        $v = V @($genuine, (P 'wermgr.exe' $c[0] $c[1]))
        T ($c[0] + ' under the name wermgr.exe, validly signed: CRITICAL naming both, no [OK]') ($v.Hit -and -not $v.Odd -and $v.Text -cmatch ('(?m)^\[CRITICAL\] C:\\Windows\\System32\\wermgr\.exe was built as ' + [regex]::Escape($c[0]) + ':') -and $v.Text -cnotmatch '\[OK\]') $v.Text
    }
    T 'one script runner under another''s name (cmd.exe as mshta.exe): CRITICAL' ((V @((P 'mshta.exe' 'Cmd.Exe' 'cmd'))).Hit) ''
    foreach ($c in @(@('Valid', $msWin, $true), @('NotSigned', '', $false), @('HashMismatch', $msWin, $false))) {
        $v = V @((P 'wermgr.exe' 'wermgr.exe' 'cmd' 'ok' $c[0] $c[1]))
        T ('only the second built-in name is a shell''s, signature ' + $c[0] + ': ' + $(if ($c[2]) { 'CRITICAL' } else { 'a WARNING' }) + ' naming that one') ($v.Hit -eq $c[2] -and $v.Odd -ne $c[2] -and $v.Text -cnotmatch 'was built as wermgr' -and $v.Text -cmatch '(was built as|and) cmd') $v.Text
    }
    T 'an unsigned file whose one built-in name is a shell''s: CRITICAL' ((V @((P 'wermgr.exe' '' 'cmd' 'ok' 'NotSigned' ''))).Hit) ''
    foreach ($c in 'Microsoft Windows Hardware Compatibility Publisher', 'Microsoft 3rd Party Application Component') {
        $v = V @((P 'AcmeCpl.exe' 'AcmeCpl.exe' 'Control' 'ok' 'Valid' ('CN=' + $c + ', O=Microsoft Corporation, L=Redmond, S=Washington, C=US')))
        T ('a vendor''s control panel, signed by ' + $c + ': a WARNING, not CRITICAL') ($v.Odd -and -not $v.Hit -and $v.Text -cmatch 'signed as another company''s program, under a name Microsoft uses to sign other companies'' files') $v.Text
    }
    T 'a shell with only its second built-in name left: CRITICAL' ((V @((P 'wermgr.exe' '' 'cmd'))).Hit) ''
    T 'a shell over a program whose own mismatch is on the list (tar.exe): CRITICAL' ((V @((P 'tar.exe' 'Cmd.Exe' 'cmd'))).Hit) ''
    foreach ($s in 'NotSigned', 'HashMismatch', 'UnknownError', 'could not be read', '') {
        $v = V @((P 'wermgr.exe' 'Cmd.Exe' 'cmd' 'ok' $s ''))
        T ('a shell under another name, signature [' + $s + ']: CRITICAL, the signature said') ($v.Hit -and $v.Text -cmatch 'signature: ') $v.Text
    }
    $v = V @((P 'busy.exe' 'bash.exe' 'bash' 'ok' 'Valid' 'CN=Acme, O=Acme Ltd, C=US'))
    T 'another company''s validly signed bash.exe: a WARNING, not CRITICAL' ($v.Odd -and -not $v.Hit -and $v.Text -cmatch '(?m)^\[WARNING\] .*signed as another company') $v.Text
    T 'another company''s own certificate is not called a Microsoft one' ($v.Text -cnotmatch 'Microsoft uses to sign') $v.Text
    $v = V @((P 'busy.exe' 'cmd.exe' '' 'ok' 'Valid' 'CN=x, O=Microsoft Corporation Fake, C=US'))
    T 'O=Microsoft Corporation Fake is another company' ($v.Odd -and -not $v.Hit) $v.Text

    # Listed, not cleared, not raised.
    $v = V @($genuine, (P 'newtool.exe' 'othertool.exe' 'othertool'))
    T 'an unknown mismatch: named as [INFO], nothing raised' ((Clean $v) -and $v.Text -cmatch '(?m)^\[INFO\] Built under another name .*newtool\.exe \(built as othertool\.exe\)') $v.Text
    foreach ($c in @(@('edit.exe', 'ok'), @('SbUpdateWorker.exe', 'nores'), @('wermgr.exe', 'ok'), @('old.com', 'notpe'))) {
        $v = V @($genuine, (P $c[0] '' '' $c[1]))
        T ('no built-in name (' + $c[0] + ', ' + $c[1] + '): always listed, whatever the file is called, nothing raised') ((Clean $v) -and $v.Text -cmatch ('(?m)^\[INFO\] Carry no built-in name.*' + [regex]::Escape($c[0]))) $v.Text
    }
    $x = P 'edit.exe' '' ''; $x.SameAs = 'C:\Windows\System32\pcalua.exe'; $v = V @($x)
    T 'the list of nameless programs names what they were compared with' ((V @((P 'edit.exe' '' ''))).Text -cmatch 'compared with this PC''s C:\\Windows\\System32\\pcalua\.exe, and none is a copy') ''
    $y = P 'edit.exe' '' ''; $y.NotCompared = 'C:\Windows\System32\pcalua.exe'; $w = V @($genuine, $y)
    T 'a nameless program that could not be compared: a gap, not listed as compared, no [OK]' ($w.Gap -and $w.Text -cnotmatch 'none is a copy|\[OK\]' -and $w.Text -cmatch 'edit\.exe \(it carries no built-in name') $w.Text
    $w = V @($genuine, $y) $false
    T 'a comparison that failed for another reason, standard user: still a raised gap' ($w.Gap -and -not $w.Deferred) $w.Text
    $y.CompareDenied = $true; $w = V @($genuine, $y) $false
    T 'a standard user refused the comparison: deferred, not raised, no [OK]' ($w.Deferred -and -not $w.Gap -and $w.Text -cmatch 'DEFERRED.*edit\.exe' -and $w.Text -cnotmatch 'none is a copy|\[OK\]') $w.Text
    $w = V @($genuine, $y) $true
    T 'an administrator refused the comparison: a raised gap' ($w.Gap -and -not $w.Deferred) $w.Text
    # Every pair of answers, in both orders, on both tokens.
    $bad = @(foreach ($q1 in 'same', 'different', 'refused', 'unknown') { foreach ($q2 in 'same', 'different', 'refused', 'unknown') { foreach ($el in $true, $false) {
                    $c = Get-CompareVerdict @(@{ With = 'one'; Got = $q1 }, @{ With = 'two'; Got = $q2 })
                    $y = P 'edit.exe' '' ''; $y.SameAs = $c.SameAs; $y.NotCompared = $c.NotCompared; $y.CompareDenied = $c.Denied
                    $w = V @($genuine, $y) $el
                    $two = @($q1, $q2)
                    $is = $(if ($w.Hit) { 'hit' } elseif ($w.Gap) { 'gap' } elseif ($w.Deferred) { 'deferred' } else { 'clean' })
                    $must = $(if ($two -ccontains 'same') { 'hit' } elseif ($two -ccontains 'unknown') { 'gap' } elseif ($two -ccontains 'refused') { $(if ($el) { 'gap' } else { 'deferred' }) } else { 'clean' })
                    if ($is -cne $must) { "$q1/$q2/admin=$el gave $is, not $must" }
                } } })
    T 'two comparisons, every pair of answers on both tokens: equal is CRITICAL, a failure a gap, only a refusal deferred' ($bad.Count -eq 0) ($bad -join '; ')
    T 'only a refusal is a refusal, also inside another error' ((Get-CompareFailure (New-Object Exception('x', (New-Object UnauthorizedAccessException('no'))))) -ceq 'refused' -and (Get-CompareFailure (New-Object IO.IOException('in use'))) -ceq 'unknown') ''
    $td = Join-Path ([IO.Path]::GetTempPath()) ('dz_swap_st_' + $PID); [void][IO.Directory]::CreateDirectory($td)
    try {
        $a1 = Join-Path $td 'a.exe'; $b1 = Join-Path $td 'b.exe'; $c1 = Join-Path $td 'c.exe'
        [IO.File]::WriteAllText($a1, 'one'); [IO.File]::WriteAllText($b1, 'one'); [IO.File]::WriteAllText($c1, 'two')
        T 'equal files are the same, others of one length are different' ((Test-SameBytes $a1 $b1) -ceq 'same' -and (Test-SameBytes $a1 $c1) -ceq 'different') ''
        T 'a file that is not there cannot be compared: unknown, not different' ((Test-SameBytes $a1 (Join-Path $td 'gone.exe')) -ceq 'unknown') ''
        T 'a file is gone only when its folder answers without it' ((Test-StillListed $td 'a.exe') -and -not (Test-StillListed $td 'gone.exe') -and (Test-StillListed (Join-Path $td 'nowhere') 'a.exe')) ''
    } finally { [IO.Directory]::Delete($td, $true) }
    T 'a copy of pcalua.exe, which carries no name: CRITICAL naming it' ($v.Hit -and $v.Text -cmatch '(?m)^\[CRITICAL\] C:\\Windows\\System32\\edit\.exe is a copy of C:\\Windows\\System32\\pcalua\.exe:') $v.Text
    $x = P 'wermgr.exe ' '' '' ''; $x.EndsOdd = $true; $v = V @($genuine, $x)
    T 'a name ending in a space: a WARNING of its own, not read as the file beside it' ($v.Odd -and -not $v.Gap -and $v.Text -cmatch '(?m)^\[WARNING\] "C:\\Windows\\System32\\wermgr\.exe " has a name ending') $v.Text
    $v = V @((P 'tar.exe' 'sysinfo.exe' 'x'))
    T 'a listed pair is a pair: another program''s built-in name is not excused' ($v.Text -cmatch 'tar\.exe \(built as sysinfo\.exe\)') $v.Text
    $k = [string][char]0x212A
    $v = V @((P 'wermgr.exe' ('tas' + $k + 'mgr.exe') ''))
    T 'a look-alike character in a built-in name is printed by its number' ($v.Text -cmatch 'tas<U\+212A>mgr\.exe') $v.Text
    $v = V @((P ('tas' + $k + 'mgr.exe') 'Taskmgr.exe' 'Task Manager'))
    T 'a look-alike character in the FILE name does not make it Task Manager''s own' ($v.Hit) $v.Text
    function L { param([string]$Name, [string]$To) return (V @($genuine, (P $Name '' '' '' 'Valid' '' '' $false $To))) }
    $v = L 'docker.exe' 'C:\Windows\System32\docker.exe'
    T 'Docker''s own link from one system folder to the other (verbatim from the runner): said, nothing raised' ((Clean $v) -and $v.Text -cmatch '(?m)^\[INFO\] Links to a file of the same name .*NOT checked\): .*docker\.exe -> C:\\Windows\\System32\\docker\.exe' -and $v.Text -cmatch '\(1 programs read.*1 link\(s\) not followed\)') $v.Text
    foreach ($t in 'C:\Program Files\PowerShell\7\pwsh.exe', 'pwsh.exe', '\??\C:\Windows\System32\pwsh.exe', '..\System32\pwsh.exe', 'C:/Windows/System32/pwsh.exe') { T ('a link to a file of the same name at ' + $t + ': nothing raised') (Clean (L 'pwsh.exe' $t)) '' }
    foreach ($t in 'C:\Windows\System32\cmd.exe', 'cmd.exe', 'C:\Windows\System32\CMD.EXE. ', '\\srv\x\powershell.exe', '..\System32\WindowsPowerShell\v1.0\powershell.exe') {
        $v = L 'wermgr.exe' $t
        T ('a link to a shell under another name, ' + $t + ': CRITICAL') ($v.Hit -and $v.Text -cmatch '(?m)^\[CRITICAL\] C:\\Windows\\System32\\wermgr\.exe is a link to ') $v.Text
    }
    foreach ($t in 'C:\Users\Public\wermgr.exe', '\\srv\x\wermgr.exe', 'C:\Program Files\..\Users\Public\wermgr.exe', '..\..\Users\Public\wermgr.exe', '\Users\Public\wermgr.exe', 'C:\Program Files\x.\wermgr.exe', 'C:\Program Files\VENDOR~1\wermgr.exe', 'C:\Windows\Temp\wermgr.exe', 'C:\Program Filesx\wermgr.exe', 'C:\Windows\System32\calc.exe') {
        $v = L 'wermgr.exe' $t
        T ('a link to ' + $t + ': a WARNING') ($v.Odd -and -not $v.Hit -and $v.Text -cmatch '(?m)^\[WARNING\] .*wermgr\.exe is a link to ') $v.Text
    }
    $v = L 'wermgr.exe' ''
    T 'a link whose target could not be read (another kind of reparse point): a raised gap' ($v.Gap -and $v.Text -cnotmatch '\[OK\]') $v.Text
    $many = @(1..70 | ForEach-Object { P ('n' + $_ + '.exe') 'zz.exe' '' })
    $v = V $many
    T 'a long list says how many it left out' ($v.Text -cmatch '; and 10 more') ''

    # What could not be read.
    foreach ($s in 'error', 'badres', 'badver', '') {
        $v = V @($genuine, (P 'locked.exe' '' '' $s 'Valid' $msWin 'IOException: in use'))
        T ('a program read as [' + $s + ']: a raised gap naming it, no [OK]') ($v.Gap -and -not $v.Hit -and $v.Text -cmatch '(?m)^\[WARNING\] Swapped-program check NOT performed in full -- 1 could not be read: .*locked\.exe' -and $v.Text -cnotmatch '\[OK\]') $v.Text
    }
    $refused = P 'locked.exe' '' '' 'error' 'Valid' $msWin 'Access denied' $true
    $v = V @($genuine, $refused) $true
    T 'a refusal on an administrator token: a raised gap' ($v.Gap -and -not $v.Deferred) $v.Text
    $v = V @($genuine, $refused) $false
    T 'a refusal on a standard-user token: deferred and counted, never a row' ($v.Deferred -and -not $v.Gap -and $v.Text -cmatch '(?m)^\[DEFERRED - ADMIN REQUIRED\] 1 could not be read' -and $v.Text -cnotmatch '\[OK\]') $v.Text
    $v = V @($genuine, (P 'locked.exe' '' '' 'error' 'Valid' $msWin 'in use')) $false
    T 'a file in use on a standard-user token: still a raised gap' ($v.Gap -and -not $v.Deferred) $v.Text
    $v = V @() $true 'unreadable' 'Access denied' $true
    T 'a folder that could not be listed: a gap, not "in full"' ($v.Gap -and $v.Text -cmatch 'NOT performed -- 1 could') $v.Text
    $v = V @() $false 'unreadable' 'IOException: a device error'
    T 'a folder that failed for another reason than a refusal, standard user: a raised gap' ($v.Gap -and -not $v.Deferred) $v.Text
    T 'a folder a standard user is refused: deferred' ((V @() $false 'unreadable' 'Access denied' $true).Deferred) ''
    T 'a folder that lists no program: a gap, never "0 programs read"' ((V @()).Gap) ''
    $v = V @($genuine) $true 'ok' '' $false 12
    T 'the time budget ran out: a gap saying how many were left' ($v.Gap -and $v.Text -cmatch '12 program\(s\) not looked at') $v.Text
    $v = Get-SwapVerdict @(@{ Dir = 'C:\Windows\System32'; State = 'missing' }) $true
    T 'no folder answered at all: a gap' ($v.Gap) ($v.Lines -join ' | ')
    $v = Get-SwapVerdict @(@{ Dir = 'C:\Windows\System32'; State = 'missing'; Required = $true }, @{ Dir = 'C:\Windows\SysWOW64'; State = 'ok'; Files = @($genuine) }) $true
    T 'System32 itself not found: a gap, whatever SysWOW64 answered' ($v.Gap -and ($v.Lines -join ' ') -cnotmatch '\[OK\]') ($v.Lines -join ' | ')
    $v = V @((P 'cmd.exe ' 'Cmd.Exe' 'cmd'))
    T 'cmd.exe under "cmd.exe " (a trailing space): another name, CRITICAL' ($v.Hit) $v.Text
    T 'a sign-in program''s name with a trailing space is not one Section 17 reads' (-not $script:SignIn.Contains((Get-FileKey 'sethc.exe '))) ''
    $v = Get-SwapVerdict @(@{ Dir = 'C:\Windows\System32'; State = 'ok'; Files = @($genuine) }, @{ Dir = 'C:\Windows\SysWOW64'; State = 'missing' }) $true
    T 'no SysWOW64 (32-bit Windows): said, not raised' ((Clean $v) -and ($v.Lines -join ' ') -cmatch 'SysWOW64 is not on this Windows') ($v.Lines -join ' | ')
    $v = V @((P 'wermgr.exe' 'Cmd.Exe' 'cmd'), (P 'locked.exe' '' '' 'badres'))
    T 'a swap beside an unreadable file: both raised' ($v.Hit -and $v.Gap) $v.Text
    $v = V @((P ('a' + [char]10 + '[OK] x.exe') 'Cmd.Exe' 'cmd'))
    T 'a line break in a name cannot forge a line' (@($v.Text -split "`n" | Where-Object { $_ -cmatch '^\[OK\]' }).Count -eq 0) $v.Text
    # Text is compared by character code under every regional format.
    $keep = [Threading.Thread]::CurrentThread.CurrentCulture
    try {
        [Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::GetCultureInfo('tr-TR')
        T 'Turkish regional format: MSIEXEC.EXE is still msiexec.exe' (Clean (V @((P 'MSIEXEC.EXE' 'msiexec.exe' 'msiexec')))) ''
        T 'Turkish regional format: WSCRIPT.EXE under another name is still CRITICAL' ((V @((P 'wermgr.exe' 'WSCRIPT.EXE' ''))).Hit) ''
    } finally { [Threading.Thread]::CurrentThread.CurrentCulture = $keep }
    if ($fails) { Write-Output "[FAIL] $fails system_swap_check self-test expectation(s) unmet"; exit 1 }
    Write-Output '[OK] system_swap_check self-test: a shell under another program''s name is CRITICAL whatever its signature says, a mismatch a clean Windows has raises nothing, and a file that could not be read is never [OK].'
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
    $base = $env:SystemRoot + '\' + $(if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { 'Sysnative' } else { 'System32' })
    $bare = @($base + '\pcalua.exe')
    # OpenSSH is an optional part of Windows: left out only when it is not there.
    $ssh = $true
    try { $ssh = (@(Get-ChildItem -LiteralPath ($base + '\OpenSSH') -Force -ErrorAction Stop | Where-Object { [string]::Equals([string]$_.Name, 'ssh.exe', 'OrdinalIgnoreCase') }).Count -gt 0) }
    catch [System.Management.Automation.ItemNotFoundException] { $ssh = $false } catch { $ssh = $true }
    if ($ssh) { $bare += ($base + '\OpenSSH\ssh.exe') }
    $got = New-Object System.Collections.ArrayList
    for ($i = 0; $i -lt $Dirs.Count; $i++) { $one = Read-SwapFolder ([string]$Dirs[$i]) ($realSystem -and $i -eq 0) $watch $bare
        $one.Required = ($i -eq 0); [void]$got.Add($one) }
    $sys = $env:SystemRoot + '\System32\'; $wow = $env:SystemRoot + '\SysWOW64\'
    $places = @{ Bare = $bare; Direct = @((Get-FileKey $sys), (Get-FileKey $wow), (Get-FileKey ($base + '\'))); Under = @('windowspowershell\', 'openssh\', 'wbem\', 'driverstore\filerepository\' | ForEach-Object { (Get-FileKey $sys) + $_ }) }
    foreach ($x in 'ProgramFiles', 'ProgramFilesX86') { $q = [Environment]::GetFolderPath($x, 'DoNotVerify'); if ($q) { $places.Under += (Get-FileKey ($q.TrimEnd([char]'\') + '\')) } }
    $v = Get-SwapVerdict @($got.ToArray()) $isAdmin $places
} catch { $v = $null; $why = ConvertTo-PrintableText $_.Exception.Message }
if ($null -eq $v -or @($v.Lines).Count -eq 0) {
    '[WARNING] Swapped-program check NOT performed -- the check failed before it produced a verdict (' + $why + ') (T1036).'
    $v = @{ Lines = @(); Hit = $false; Odd = $false; Gap = $true; Deferred = $false }
}
foreach ($l in $v.Lines) { $l }
try {
    if ($v.Hit) { Write-Marker -Name 'sysswap_hit' -Sev 'CRITICAL' }
    if ($v.Odd) { Write-Marker -Name 'sysswap_odd' -Sev 'WARNING' }
    if ($v.Gap) { Write-Marker -Name 'sysswap_gap' -Sev 'WARNING' }
    if ($v.Deferred) { Write-Marker -Name 'sysswap_deferred' -Sev '1' }
    Write-Marker -Name 'sysswap_done' -Sev 'done'
} catch { ('system_swap_check: the verdict above could not be saved for the bat (' + (ConvertTo-PrintableText $_.Exception.Message) + ').'); exit 1 }
exit 0
