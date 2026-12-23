# boot_activesetup_mutations.ps1 -- every rule of tools\boot_activesetup_check.ps1,
# weakened one at a time, must FAIL that tool's own self-test.
#
# WHY: that check was wrong three times with a green self-test (PR #317: 11 of
# 17 hostile lines read [OK]; its rework: eleven more classes; the third
# version: comparisons by language rules, [OK] by folder and file name, and a
# default-allow tier for other vendors' programs). A test that still passes
# when the rule it names is removed is not testing the rule. Writing these
# found such tests in each version before it was pushed, and the two reviews
# of the third found eighteen more, all of which are entries here now.
#
# Each entry replaces ONE exact piece of the tool's source with a weaker one,
# writes the copy to a scratch folder, and runs its -SelfTest. The copy must
# exit non-zero with at least one [FAIL]. An entry whose text is no longer in
# the tool exactly once fails too: whoever rewrites a rule rewrites its
# mutation, which is the point.
#   X  exact comparisons     T  the readings of an unquoted line
#   P  paths and the door    W  the walk down a path
#   R  finding the program   C  what a program is
#   A  arguments             H  what a program is handed
#   G  grading a line        V  the entry and the report
#   S  Startup folders (-Part Startup): shortcuts, placed files, .url, folders
#   U  Run and RunOnce (-Part Run): its table, its two listed tiers, its
#      report, and Active Setup's defaults beside them
#   B  BootExecute           L  the syntax-tree proof itself: each adds a
#                               forbidden thing to a pure function, or opens
#                               a door from the wrong place
#
# -Canary adds a change that weakens nothing (a comment); the run must then
# report it as a survivor and exit 1. lint.yml runs that on every push, so
# this file is shown to fail when a weakened rule goes unnoticed. It runs
# -AnchorsOnly on every push too, and the full set when the tool or this file
# changed.
#
# Reads the tool, writes only under the temp folder, runs the copies'
# self-tests (pure: a pretend disk). Windows PowerShell 5.1 and pwsh. About
# 15 seconds of one processor per entry.
[CmdletBinding()]
param(
    [switch]$Canary,
    [string[]]$Only = @(),
    [int]$Throttle = 0,
    # Only check that every entry's text is in the tool exactly once (seconds,
    # no copy is run): lint.yml does this on every push, and the full run when
    # the tool or this file changed.
    [switch]$AnchorsOnly
)
$ErrorActionPreference = 'Stop'
$tool = Join-Path (Split-Path -Parent $PSScriptRoot) 'tools\boot_activesetup_check.ps1'
if (-not (Test-Path -LiteralPath $tool)) { $tool = Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'tools') 'boot_activesetup_check.ps1' }
$src = ([IO.File]::ReadAllText($tool)) -replace "`r`n", "`n"

# (Named apart from the loop variable below: PowerShell names are
# case-insensitive, and `foreach ($m in $M)` leaves $M holding its last item.)
$Mutations = @(
    @{ Id = 'X01'; What = 'case is folded by language rules, not for A-Z only'; Old = @'
function Get-AsciiFold { param([string]$Text) return [regex]::Replace([string]$Text, '[A-Z]+', $script:FoldEval) }
'@; New = @'
function Get-AsciiFold { param([string]$Text) return ([string]$Text).ToLower() }
'@ },
    @{ Id = 'X02'; What = 'two texts are compared the way a dictionary does (a soft hyphen weighs nothing)'; Old = @'
function Test-Same { param([string]$A, [string]$B) return [string]::Equals([string]$A, [string]$B, [StringComparison]::Ordinal) }
'@; New = @'
function Test-Same { param([string]$A, [string]$B) return (([string]$A) -ceq ([string]$B)) }
'@ },
    @{ Id = 'X03'; What = 'a list is searched the way a dictionary does'; Old = @'
    foreach ($x in $List) { if ([string]::Equals([string]$Item, [string]$x, [StringComparison]::Ordinal)) { return $true } }
    return $false
'@; New = @'
    return ($List -ccontains $Item)
'@ },
    @{ Id = 'X04'; What = 'the end of a text is compared the way a dictionary does'; Old = @'
return ([string]$Text).EndsWith([string]$Suffix, [StringComparison]::Ordinal) }
'@; New = @'
return ([string]$Text).EndsWith([string]$Suffix) }
'@ },
    @{ Id = 'X05'; What = 'the start of a text is compared the way a dictionary does'; Old = @'
return ([string]$Text).StartsWith([string]$Prefix, [StringComparison]::Ordinal) }
'@; New = @'
return ([string]$Text).StartsWith([string]$Prefix) }
'@ },
    @{ Id = 'X06'; What = 'a name on disk is compared with its case'; Old = @'
function Test-SameName { param([string]$A, [string]$B) return [string]::Equals([string]$A, [string]$B, [StringComparison]::OrdinalIgnoreCase) }
'@; New = @'
function Test-SameName { param([string]$A, [string]$B) return [string]::Equals([string]$A, [string]$B, [StringComparison]::Ordinal) }
'@ },
    @{ Id = 'T01'; What = 'a tab does not separate the program from its arguments'; Old = @'
        if (($s[$i] -ceq [char]32 -or $s[$i] -ceq [char]9) -and $s[$i - 1] -cne [char]32 -and $s[$i - 1] -cne [char]9) { [void]$ends.Add($i) }
'@; New = @'
        if (($s[$i] -ceq [char]32) -and $s[$i - 1] -cne [char]32) { [void]$ends.Add($i) }
'@ },
    @{ Id = 'T02'; What = 'the number of readings of a line is not bounded'; Old = @'
        if ($out.Count -ge $script:MaxTries) { break }
'@; New = @'
        if ($false) { break }
'@ },
    @{ Id = 'T03'; What = 'a try that ends in a backslash is kept'; Old = @'
        if ($pre[$pre.Length - 1] -ceq [char]92) { continue }
'@; New = @'
        if ($false) { continue }
'@ },
    @{ Id = 'P01'; What = '''.'' in a path is not collapsed'; Old = @'
        if ($seg.Length -eq 0 -or (Test-Same $seg '.')) { continue }
        if (Test-Same $seg '..')
'@; New = @'
        if ($seg.Length -eq 0) { continue }
        if (Test-Same $seg '..')
'@ },
    @{ Id = 'P02'; What = '''..'' in a path is not resolved'; Old = @'
        if (Test-Same $seg '..') { if ($keep.Count) { $keep.RemoveAt($keep.Count - 1) }; continue }
'@; New = @'
        if ($false) { if ($keep.Count) { $keep.RemoveAt($keep.Count - 1) }; continue }
'@ },
    @{ Id = 'P03'; What = 'a trailing period on a folder name is kept'; Old = @'
            elseif ((Test-Ends $seg '.') -and -not (Test-Ends $seg '..')) { $seg = $seg.Substring(0, $seg.Length - 1) }
'@; New = @'
            elseif ($false) { $seg = $seg.Substring(0, $seg.Length - 1) }
'@ },
    @{ Id = 'P04'; What = 'the last name keeps its trailing periods and spaces'; Old = @'
            if ($i -eq $segs.Count - 1) { $seg = $seg.TrimEnd('.', ' ') }
'@; New = @'
            if ($false) { $seg = $seg.TrimEnd('.', ' ') }
'@ },
    @{ Id = 'P05'; What = 'a device name may be looked up on the search path'; Old = @'
    if ((Get-AsciiFold $n) -cmatch $script:DeviceNameRx) { return $false }
    return $true
'@; New = @'
    return $true
'@ },
    @{ Id = 'P06'; What = 'a name with a drive, a separator or a stream may be looked up'; Old = @'
    if ($n -cmatch '[\\/:*?"<>|\x00-\x1F]') { return $false }
'@; New = @'
    if ($false) { return $false }
'@ },
    @{ Id = 'P07'; What = 'a device name may be opened'; Old = @'
        if ($seg -cmatch $script:DeviceNameRx) { return $false }
    }
    $k = ''
'@; New = @'
        if ($false) { return $false }
    }
    $k = ''
'@ },
    @{ Id = 'P08'; What = 'a file on any kind of drive may be opened'; Old = @'
    return (Test-Same $k 'Fixed')
'@; New = @'
    return $true
'@ },
    @{ Id = 'P09'; What = 'a stream or a name no file can have may be opened'; Old = @'
    if ($p.Substring(2) -cmatch '[:*?"<>|\x00-\x1F]') { return $false }
'@; New = @'
    if ($false) { return $false }
'@ },
    @{ Id = 'P10'; What = 'a path longer than CreateProcess takes may be opened'; Old = @'
    if ($p.Length -gt $script:MaxPath) { return $false }
'@; New = @'
    if ($false) { return $false }
'@ },
    @{ Id = 'P11'; What = 'the door opens whatever it is given'; Old = @'
    if (-not (Test-OpenablePath $p $DriveKind)) { return @{ State = 'notlocal'; RealPath = $p } }
'@; New = @'
    if ($false) { return @{ State = 'notlocal'; RealPath = $p } }
'@ },
    @{ Id = 'P12'; What = 'a file probe that throws reads as "not there"'; Old = @'
catch { $f = @{ State = 'unread'; Why = (Get-OneLine $_.Exception.Message) } }
'@; New = @'
catch { $f = @{ State = 'absent' } }
'@ },
    @{ Id = 'P13'; What = 'a file probe that gives no answer reads as "not there"'; Old = @'
    $g = @{ State = 'unread'; Why = 'the file probe gave no answer'; RealPath = $p }
'@; New = @'
    $g = @{ State = 'absent'; Why = 'the file probe gave no answer'; RealPath = $p }
'@ },
    @{ Id = 'P14'; What = 'the path the disk reports is not normalised'; Old = @'
    $g.RealPath = Get-NormalWinPath ([string]$g.RealPath)
'@; New = @'
    $g.RealPath = [string]$g.RealPath
'@ },
    @{ Id = 'P15'; What = 'the search-path lookup takes any name'; Old = @'
    if (-not (Test-PlainName $Name)) { return '' }
'@; New = @'
    if ($false) { return '' }
'@ },
    @{ Id = 'P16'; What = 'the folders under Windows that users can write to count as administrator-only'; Old = @'
        return (($q + '\') -cnotmatch $script:UserWritableWindowsRx)
'@; New = @'
        return $true
'@ },
    @{ Id = 'P17'; What = 'a name outside plain ASCII under the Windows folder is judged by its spelling'; Old = @'
        if ($q -cmatch '[^\x20-\x7E]') { return $false }
'@; New = @'
        if ($false) { return $false }
'@ },
    @{ Id = 'P18'; What = 'Program Files on any drive counts as administrator-only'; Old = @'
    $drive = $root.Substring(0, 2)
    foreach ($pf in @('\program files\', '\program files (x86)\')) {
'@; New = @'
    $drive = $q.Substring(0, 2)
    foreach ($pf in @('\program files\', '\program files (x86)\')) {
'@ },
    @{ Id = 'P19'; What = 'a subfolder of System32 counts as System32'; Old = @'
        if ((Test-Starts $q $pre) -and $q.Length -gt $pre.Length -and -not $q.Substring($pre.Length).Contains('\')) { return $true }
'@; New = @'
        if ((Test-Starts $q $pre) -and $q.Length -gt $pre.Length) { return $true }
'@ },
    @{ Id = 'P20'; What = 'a staging folder is looked for in the text as written, not as Windows reads it'; Old = @'
    for ($i = 0; $i -lt 32; $i++) {
        $u = $t -creplace
'@; New = @'
    for ($i = 0; $i -lt 0; $i++) {
        $u = $t -creplace
'@ },
    @{ Id = 'P21'; What = 'a staging folder named with forward slashes is not seen'; Old = @'
    if ($Skip) { $t = $t.Replace((Get-AsciiFold $Skip), ' ') }
    $t = $t.Replace('/', '\')
'@; New = @'
    if ($Skip) { $t = $t.Replace((Get-AsciiFold $Skip), ' ') }
'@ },
    @{ Id = 'P22'; What = 'the staging folder itself, named last, is not seen'; Old = @'
    return ($t -cmatch '\\(?:temp|downloads|users\\public)(?:"|\z)')
'@; New = @'
    return $false
'@ },
    @{ Id = 'P23'; What = 'a forward slash is not a separator in a reading of the line'; Old = @'
    $t = ([string]$Prefix).Replace('/', '\')
    if (-not (Get-WinLeaf $t).Contains('.')) { $t = $t + '.exe' }
'@; New = @'
    $t = ([string]$Prefix)
    if (-not (Get-WinLeaf $t).Contains('.')) { $t = $t + '.exe' }
'@ },
    @{ Id = 'P24'; What = 'a character outside plain ASCII is printed as it is'; Old = @'
    if ($c -lt 32 -or ($c -ge 127 -and $c -le 159) -or $c -eq 8232 -or $c -eq 8233) { ' ' } else { '<U+{0:X4}>' -f $c }
'@; New = @'
    if ($c -lt 32 -or ($c -ge 127 -and $c -le 159) -or $c -eq 8232 -or $c -eq 8233) { ' ' } else { $m.Value }
'@ },
    @{ Id = 'P25'; What = 'a line break in registry text is printed'; Old = @'
    return ([regex]::Replace([string]$Text, '[^\x20-\x7E]', $script:ShowEval)).Trim(' ')
'@; New = @'
    return ([regex]::Replace([string]$Text, '[^\x00-\x7E]', $script:ShowEval)).Trim(' ')
'@ },
    @{ Id = 'W01'; What = 'a link on the path is followed'; Old = @'
            if ($null -eq $t -or [uint32]$t -ne [uint32]2147483671) { return @{ State = 'reparse'; Link = $acc; Have = $have } }
'@; New = @'
            if ($false) { return @{ State = 'reparse'; Link = $acc; Have = $have } }
'@ },
    @{ Id = 'W02'; What = 'a reparse point whose tag could not be read is not taken for a link'; Old = @'
            if ($null -eq $t -or [uint32]$t -ne [uint32]2147483671) {
'@; New = @'
            if ($null -ne $t -and [uint32]$t -ne [uint32]2147483671) {
'@ },
    @{ Id = 'W03'; What = 'a folder whose attributes could not be read ends the walk as if all were well'; Old = @'
        if (-not $a.Ok) { return @{ State = 'unread'; Why = [string]$a.Why; Denied = [bool]$a.Denied; Have = $have } }
'@; New = @'
        if (-not $a.Ok) { return @{ State = 'go'; Have = $have; Leaf = 'present' } }
'@ },
    @{ Id = 'W04'; What = 'a folder whose name ends in a space, and is there, reads as absent'; Old = @'
                    return @{ State = 'unread'; Why = 'it lies under a folder whose name ends in a space or a period, which this audit does not open'; Have = $have }
'@; New = @'
                    return @{ State = 'absent'; Have = $have }
'@ },
    @{ Id = 'W05'; What = 'a folder that could not be listed reads as absent'; Old = @'
            if (-not $l.Ok) { return @{ State = 'unread'; Why = [string]$l.Why; Denied = [bool]$l.Denied; Have = $have } }
'@; New = @'
            if (-not $l.Ok) { return @{ State = 'absent'; Have = $have } }
'@ },
    @{ Id = 'W06'; What = 'a file where a folder is needed does not end the walk'; Old = @'
        if ($i -lt $segs.Count - 1 -and ($v -band 0x10) -eq 0) { return @{ State = 'absent'; Have = $have } }
'@; New = @'
        if ($false) { return @{ State = 'absent'; Have = $have } }
'@ },
    @{ Id = 'W07'; What = 'a folder name ending in periods is matched only letter for letter'; Old = @'
                if ((Test-SameName ([string]$n) $seg) -or ((Test-Ends $seg '.') -and (Test-StartsName ([string]$n) $base))) {
'@; New = @'
                if (Test-SameName ([string]$n) $seg) {
'@ },
    @{ Id = 'W09'; What = 'every refusal on the way is called "access denied"'; Old = @'
        if (-not $a.Ok) { return @{ State = 'unread'; Why = [string]$a.Why; Denied = [bool]$a.Denied; Have = $have } }
'@; New = @'
        if (-not $a.Ok) { return @{ State = 'unread'; Why = [string]$a.Why; Denied = $true; Have = $have } }
'@ },
    @{ Id = 'W10'; What = 'a refused listing is not said as a refusal'; Old = @'
            if (-not $l.Ok) { return @{ State = 'unread'; Why = [string]$l.Why; Denied = [bool]$l.Denied; Have = $have } }
'@; New = @'
            if (-not $l.Ok) { return @{ State = 'unread'; Why = [string]$l.Why; Denied = $false; Have = $have } }
'@ },
    @{ Id = 'W08'; What = 'a folder whose name ends in a space is opened like any other'; Old = @'
        if ($i -lt $segs.Count - 1 -and ((Test-Ends $seg ' ') -or (Test-Ends $seg '.'))) {
            $l = & $List ($acc + '\')
'@; New = @'
        if ($false) {
            $l = & $List ($acc + '\')
'@ },
    @{ Id = 'R01'; What = 'a reading that looks like an argument ends the search'; Old = @'
        if ($c.ArgLike) { $sawArg = $true }
'@; New = @'
        if ($c.ArgLike) { $sawArg = $true; if ($i -gt 0) { break } }
'@ },
    @{ Id = 'R02'; What = 'every later reading that may not be opened is called impossible'; Old = @'
            if (Test-ImpossibleName $real) { break }
'@; New = @'
            if ($true) { break }
'@ },
    @{ Id = 'R03'; What = 'a file by the name as written (no .exe added) is not looked for'; Old = @'
                if ((Test-Present $fb) -and $out.Unsure.Length -eq 0) { $out.Unsure = [string]$fb.RealPath; $out.UnsureIsFile = $true }
'@; New = @'
                if ($false) { $out.Unsure = [string]$fb.RealPath; $out.UnsureIsFile = $true }
'@ },
    @{ Id = 'R04'; What = 'the same name in the Windows folder and in System32 is not noticed'; Old = @'
                    if (Test-Present $fo) { $out.Twin = [string]$fo.RealPath }
'@; New = @'
                    if ($false) { $out.Twin = [string]$fo.RealPath }
'@ },
    @{ Id = 'R05'; What = 'the reading without a folder name''s trailing space is not tried'; Old = @'
            if (-not (Test-Same $alt $real)) {
                $fa = Get-FileFacts $alt $Probe $DriveKind
'@; New = @'
            if ($false) {
                $fa = Get-FileFacts $alt $Probe $DriveKind
'@ },
    @{ Id = 'R06'; What = 'a relative path is looked up as if it had no folder'; Old = @'
        elseif ($text.Contains('\')) {
            # A relative path with a folder lands wherever Windows starts the
'@; New = @'
        elseif ($false) {
            # A relative path with a folder lands wherever Windows starts the
'@ },
    @{ Id = 'R07'; What = 'a program written without its drive or its extension counts as fully written'; Old = @'
        $out.Full = (($written -cmatch '^[A-Za-z]:\\') -and (Test-Same $written $text))
'@; New = @'
        $out.Full = $true
'@ },
    @{ Id = 'R08'; What = 'a program found at a later reading of the line counts as plainly written'; Old = @'
    $plain = (($r.Quoted -or $r.At -eq 0) -and [bool]$r.Full)
'@; New = @'
    $plain = [bool]$r.Full
'@ },
    @{ Id = 'R09'; What = 'a line with more words than are read can still be called stale'; Old = @'
        if ($tries.Count -ge $script:MaxTries) { $out.Truncated = $true }
'@; New = @'
        if ($false) { $out.Truncated = $true }
'@ },
    @{ Id = 'C01'; What = 'a signer counts as Microsoft when its name begins with Microsoft'; Old = @'
    return (Test-InList ([string]$CN) $script:MicrosoftSigners)
'@; New = @'
    return (([string]$CN) -cmatch '^Microsoft')
'@ },
    @{ Id = 'C02'; What = 'a Microsoft program under another name is not noticed'; Old = @'
        $out.Renamed = $true
    }
    if ((Test-InList $leaf $script:ScriptHostNames)
'@; New = @'
        $out.Renamed = $false
    }
    if ((Test-InList $leaf $script:ScriptHostNames)
'@ },
    @{ Id = 'C03'; What = 'a System32 program is taken for itself without its built-in name'; Old = @'
        $out.Sure = $nameOk
        return $out
    }
    if ($isEdge -or $isMail)
'@; New = @'
        $out.Sure = $true
        return $out
    }
    if ($isEdge -or $isMail)
'@ },
    @{ Id = 'C04'; What = 'Edge''s and Windows Mail''s file is taken for itself without its built-in name'; Old = @'
    if ($isEdge -or $isMail) { $out.Kind = 'stock-inert'; $out.Sure = $nameOk }
'@; New = @'
    if ($isEdge -or $isMail) { $out.Kind = 'stock-inert'; $out.Sure = $true }
'@ },
    @{ Id = 'C05'; What = 'any Google program at Chrome''s installer path is taken for it'; Old = @'
            if (Test-InList $orig @('', 'chrmstp.exe', 'setup.exe')) { $out.Kind = 'stock-inert'; $out.Sure = $true }
'@; New = @'
            if ($true) { $out.Kind = 'stock-inert'; $out.Sure = $true }
'@ },
    @{ Id = 'C06'; What = 'any signer''s file at Chrome''s installer path is taken for it'; Old = @'
        if ($isChrome -and (Test-Same ([string]$Facts.CN) 'Google LLC')) {
'@; New = @'
        if ($isChrome) {
'@ },
    @{ Id = 'C07'; What = 'a setup.exe anywhere is Edge''s installer'; Old = @'
    $isEdge = ($under -cmatch '^microsoft\\edge(?: beta| dev)?\\application\\[0-9.]+\\installer\\setup\.exe\z')
'@; New = @'
    $isEdge = (Test-Same $leaf 'setup.exe')
'@ },
    @{ Id = 'C08'; What = 'a WinMail.exe anywhere is Windows Mail'; Old = @'
    $isMail = (Test-Same $under 'windows mail\winmail.exe')
'@; New = @'
    $isMail = (Test-Same $leaf 'winmail.exe')
'@ },
    @{ Id = 'C09'; What = 'a chrmstp.exe anywhere is Chrome''s installer'; Old = @'
    $isChrome = ($under -cmatch '^google\\chrome\\application\\[0-9.]+\\installer\\chrmstp\.exe\z')
'@; New = @'
    $isChrome = (Test-Same $leaf 'chrmstp.exe')
'@ },
    @{ Id = 'C10'; What = 'any other Microsoft program is graded like another vendor''s'; Old = @'
    $out.Kind = 'ms-other'
    if ($inSys) {
'@; New = @'
    $out.Kind = 'vendor'
    if ($inSys) {
'@ },
    @{ Id = 'C11'; What = 'an interpreter is known by its file name only, not by the name it was built with'; Old = @'
        if (($leaf -cmatch $script:InterpreterRx) -or ($orig -cmatch $script:InterpreterRx)) { $out.Kind = 'interpreter'; return $out }
'@; New = @'
        if ($leaf -cmatch $script:InterpreterRx) { $out.Kind = 'interpreter'; return $out }
'@ },
    @{ Id = 'C12'; What = 'a script host is known by its file name only, not by the name it was built with'; Old = @'
    if ((Test-InList $leaf $script:ScriptHostNames) -or (Test-InList $orig $script:ScriptHostNames)) {
'@; New = @'
    if (Test-InList $leaf $script:ScriptHostNames) {
'@ },
    @{ Id = 'C13'; What = 'a host program under another name is noticed only in the known places'; Old = @'
 -and ($inSys -or $isEdge -or $isMail -or (Test-InList $orig $script:HostLeaves))) {
'@; New = @'
 -and ($inSys -or $isEdge -or $isMail)) {
'@ },
    @{ Id = 'C14'; What = 'the name a file was built with keeps its .mui'; Old = @'
    if (Test-Ends $o '.mui') { $o = $o.Substring(0, $o.Length - 4) }
'@; New = @'
    if ($false) { $o = $o.Substring(0, $o.Length - 4) }
'@ },
    @{ Id = 'A01'; What = 'a known setup program takes any argument'; Old = @'
        if ($bad.Length -gt 0) { $out.Ok = $false; $out.Why = $bad; return $out }
        $known = @(Get-KnownArgs $Leaf)
'@; New = @'
        if ($false) { $out.Ok = $false; $out.Why = $bad; return $out }
        $known = @(Get-KnownArgs $Leaf)
'@ },
    @{ Id = 'A02'; What = 'any plain switch makes a known line'; Old = @'
        foreach ($k in $tokens) { if (-not (Test-InList (Get-AsciiFold ([string]$k.Text)) $known)) { $all = $false } }
'@; New = @'
        foreach ($k in $tokens) { if ($false) { $all = $false } }
'@ },
    @{ Id = 'A03'; What = 'a known program with no argument at all is a known line'; Old = @'
        $all = ($tokens.Count -gt 0)
'@; New = @'
        $all = $true
'@ },
    @{ Id = 'A04'; What = 'text after a rundll32 entry point is allowed'; Old = @'
        if (([string]$d.Tail).Length -gt 0 -and -not $out.Known) { $out.Ok = $false; $out.Why = [string]$d.Tail; return $out }
'@; New = @'
        if ($false) { $out.Ok = $false; $out.Why = [string]$d.Tail; return $out }
'@ },
    @{ Id = 'A05'; What = 'every rundll32 call is a known one'; Old = @'
        $out.Known = (Test-InList $key $script:KnownDllCalls)
'@; New = @'
        $out.Known = $true
'@ },
    @{ Id = 'A06'; What = 'an entry point is matched without its case'; Old = @'
        $key = $dllLeaf + '|' + [string]$d.Export + '|' +
'@; New = @'
        $key = $dllLeaf + '|' + ([string]$d.Export).Replace('iehardenuser', 'IEHardenUser').Replace('signup', 'SIGNUP') + '|' +
'@ },
    @{ Id = 'A07'; What = 'regsvr32 may hand any text to a DLL with /i:'; Old = @'
        if ($valued.Length -gt 0 -and -not $out.Known) { $out.Ok = $false; $out.Why = $valued; return $out }
'@; New = @'
        if ($false) { $out.Ok = $false; $out.Why = $valued; return $out }
'@ },
    @{ Id = 'A08'; What = 'msiexec may be handed a PROPERTY=value'; Old = @'
            $out.Ok = $false; $out.Why = $x; return $out
        }
        if ($files.Count -eq 0 -and -not $out.ByCode)
'@; New = @'
            if ($x -cmatch '^[A-Z][A-Z0-9_]*=') { continue }
            $out.Ok = $false; $out.Why = $x; return $out
        }
        if ($files.Count -eq 0 -and -not $out.ByCode)
'@ },
    @{ Id = 'A09'; What = 'msiexec may be handed a transform'; Old = @'
(Get-AsciiFold $x) -cmatch '\.(msi|msp)\z') {
'@; New = @'
(Get-AsciiFold $x) -cmatch '\.(msi|msp|mst)\z') {
'@ },
    @{ Id = 'A10'; What = 'msiexec with no package at all is accounted for'; Old = @'
        if ($files.Count -eq 0 -and -not $out.ByCode) { $out.Ok = $false;
'@; New = @'
        if ($false) { $out.Ok = $false;
'@ },
    @{ Id = 'A11'; What = 'a log switch with no file after it is accounted for'; Old = @'
                if ($i + 1 -ge $tokens.Count -or $out.Log.Length -gt 0) { $out.Ok = $false; $out.Why = $x; return $out }
'@; New = @'
                if ($false) { $out.Ok = $false; $out.Why = $x; return $out }
'@ },
    @{ Id = 'A12'; What = 'another vendor''s program may be handed anything'; Old = @'
        if ($switchesOnly) { $bad = Get-NonPlainSwitch ([string]$r.Rest) }
        if ($bad.Length -gt 0) {
'@; New = @'
        if ($switchesOnly) { $bad = Get-NonPlainSwitch ([string]$r.Rest) }
        if ($false) {
'@ },
    @{ Id = 'A19'; What = 'a word after a switch that already has its value is read as a value too'; Old = @'
        if (-not $k.Quoted -and $x -cmatch $script:RxSwitch) { $afterBare = ($x -cmatch $script:RxPlainSwitch); continue }
'@; New = @'
        if (-not $k.Quoted -and $x -cmatch $script:RxSwitch) { $afterBare = $true; continue }
'@ },
    @{ Id = 'A13'; What = 'a word on its own is accounted for on another vendor''s program'; Old = @'
        if (-not $k.Quoted -and $afterBare -and $x -cmatch $script:RxWord) { $afterBare = $false; continue }
'@; New = @'
        if (-not $k.Quoted -and $x -cmatch $script:RxWord) { continue }
'@ },
    @{ Id = 'A14'; What = 'a quote that is never closed is accounted for'; Old = @'
    if ((($r.Length - $r.Replace('"', '').Length) % 2) -ne 0) { $out.Ok = $false; $out.Why = 'a quote that is never closed'; return $out }
'@; New = @'
    if ($false) { $out.Ok = $false; $out.Why = 'a quote that is never closed'; return $out }
'@ },
    @{ Id = 'A15'; What = 'any number of arguments is read'; Old = @'
        if ($list.Count -gt $script:MaxArgTokens) { $out.Ok = $false;
'@; New = @'
        if ($false) { $out.Ok = $false;
'@ },
    @{ Id = 'A16'; What = 'an entry point named by its number is accounted for'; Old = @'
    if ($m.Groups[2].Value -cnotmatch $script:RxExport) { return $out }
'@; New = @'
    if ($false) { return $out }
'@ },
    @{ Id = 'A17'; What = 'an unquoted DLL path may hold a space'; Old = @'
    if (-not $m.Success) { $m = [regex]::Match($s, '^([^ \t,"]+),[ \t]*([^ \t,]+)[ \t]*(.*)\z') }
'@; New = @'
    if (-not $m.Success) { $m = [regex]::Match($s, '^([^,"]+),[ \t]*([^ \t,]+)[ \t]*(.*)\z') }
'@ },
    @{ Id = 'A18'; What = 'a regsvr32 switch that is not a plain one is accounted for'; Old = @'
            if ($x -cmatch '^[-/]') { $out.Ok = $false; $out.Why = $x; return $out }
            $files.Add(@{ Text = $x; Dll = $true; Must = $false })
'@; New = @'
            if ($x -cmatch '^[-/]') { continue }
            $files.Add(@{ Text = $x; Dll = $true; Must = $false })
'@ },
    @{ Id = 'H01'; What = 'a DLL named without its extension is judged as the file by the bare name'; Old = @'
    if ($Dll -and -not (Get-WinLeaf $t).Contains('.')) { $name = $t + '.dll' }
'@; New = @'
    if ($false) { $name = $t + '.dll' }
'@ },
    @{ Id = 'H02'; What = 'a DLL named without a folder and found nowhere is stale'; Old = @'
    if ($bare) { return @{ State = 'unplaced'; RealPath = $name } }
'@; New = @'
    if ($false) { return @{ State = 'unplaced'; RealPath = $name } }
'@ },
    @{ Id = 'H03'; What = 'a relative path handed to a program is looked up as a bare name'; Old = @'
    elseif ($t.Contains('\')) { return @{ State = 'relative'; RealPath = $t } }
'@; New = @'
    elseif ($false) { return @{ State = 'relative'; RealPath = $t } }
'@ },
    @{ Id = 'H04'; What = 'a network path handed to a program is read as a relative one'; Old = @'
    if ($t -cmatch '^\\') { return @{ State = 'notlocal'; RealPath = $t } }
'@; New = @'
    if ($false) { return @{ State = 'notlocal'; RealPath = $t } }
'@ },
    @{ Id = 'H05'; What = 'a handed file that could not be read is not said'; Old = @'
        if ($g.State -eq 'unread') { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf hands $lv a file that could not be read
'@; New = @'
        if ($false) { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf hands $lv a file that could not be read
'@ },
    @{ Id = 'H06'; What = 'a handed file that is not validly signed is fine'; Old = @'
        if ($g.State -ne 'signed') { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf hands $lv a file that is not validly signed
'@; New = @'
        if ($false) { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf hands $lv a file that is not validly signed
'@ },
    @{ Id = 'H07'; What = 'a signed file handed from a folder users can write to is fine'; Old = @'
        if (-not (Test-AdminOnlyPath ([string]$g.RealPath) $SystemRoot)) { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf hands $lv a file (signed by $gcn) in a folder
'@; New = @'
        if ($false) { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf hands $lv a file (signed by $gcn) in a folder
'@ },
    @{ Id = 'H08'; What = 'a handed file''s real folder is not tested for staging'; Old = @'
        if (Test-StagingText ([string]$g.RealPath)) { return @{ Sev = 'CRITICAL';
'@; New = @'
        if ($false) { return @{ Sev = 'CRITICAL';
'@ },
    @{ Id = 'H09'; What = 'a folder handed where a file belongs is not said'; Old = @'
        if ($g.State -eq 'dir') { return @{ Sev = 'WARNING';
'@; New = @'
        if ($false) { return @{ Sev = 'WARNING';
'@ },
    @{ Id = 'H10'; What = 'a handed file missing from a folder users can write to is stale'; Old = @'
            if (Test-AdminOnlyPath ([string]$g.RealPath) $SystemRoot) { if ($stale.Length -eq 0) { $stale = $gp }; continue }
'@; New = @'
            if ($true) { if ($stale.Length -eq 0) { $stale = $gp }; continue }
'@ },
    @{ Id = 'H11'; What = 'a Microsoft DLL under another name is not noticed'; Old = @'
        if ($gms -and $gorig.Length -gt 0 -and -not (Test-Same $gorig $gleaf)) {
'@; New = @'
        if ($false) {
'@ },
    @{ Id = 'H12'; What = 'a known DLL call is [OK] whoever signed the DLL and wherever it is'; Old = @'
        if ($h.Dll -and -not ($gms -and $gorig.Length -gt 0 -and (Test-InSystemDir ([string]$g.RealPath) $SystemRoot))) {
'@; New = @'
        if ($false) {
'@ },
    @{ Id = 'H13'; What = 'text handed to a DLL that is not Windows'' own is only not [OK]'; Old = @'
            if ($h.Must) { return @{ Sev = 'WARNING';
'@; New = @'
            if ($false) { return @{ Sev = 'WARNING';
'@ },
    @{ Id = 'H14'; What = '"nothing runs" is said although one of the handed files is there'; Old = @'
    if ($stale.Length -gt 0 -and $loaded -eq 0) {
'@; New = @'
    if ($stale.Length -gt 0) {
'@ },
    @{ Id = 'H15'; What = 'a file in each user''s own profile handed to a program is graded on this account''s copy'; Old = @'
        if ((Test-PerUserText ([string]$h.Text) $pu) -or (Test-PerUserText ([string]$g.RealPath) $pu)) {
'@; New = @'
        if ($false) {
'@ },
    @{ Id = 'H16'; What = 'a handed file''s own built-in name may be missing for a known call'; Old = @'
        if ($h.Dll -and -not ($gms -and $gorig.Length -gt 0 -and (Test-InSystemDir
'@; New = @'
        if ($h.Dll -and -not ($gms -and (Test-InSystemDir
'@ },
    @{ Id = 'G01'; What = 'Windows'' argument-only entries are matched without their case'; Old = @'
    if ($argOnly -and $Depth -eq 0 -and (Test-InList $raw $script:StockArgOnly)) {
'@; New = @'
    if ($Depth -eq 0 -and (Test-InList (Get-AsciiFold $raw) @('/userinstall', 'u'))) {
'@ },
    @{ Id = 'G02'; What = 'a file that shadows an argument-only entry is not looked for'; Old = @'
        if ($null -ne $g -and (Test-Present $g)) {
            return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $lf names no program, only arguments
'@; New = @'
        if ($false) {
            return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $lf names no program, only arguments
'@ },
    @{ Id = 'G03'; What = 'content that names the tool it abuses is not looked for'; Old = @'
    foreach ($rx in $script:ToolContent) {
        if ($xf -cmatch $rx)
'@; New = @'
    foreach ($rx in @()) {
        if ($xf -cmatch $rx)
'@ },
    @{ Id = 'G04'; What = 'PowerShell''s attack shapes are not looked for'; Old = @'
        foreach ($rx in $script:PowerShellContent) {
'@; New = @'
        foreach ($rx in @()) {
'@ },
    @{ Id = 'G05'; What = 'PowerShell''s attack shapes are looked for on every program''s line'; Old = @'
    if ($xf -cmatch '(?<![a-z0-9_])(powershell|pwsh)(?![a-z0-9_])') {
'@; New = @'
    if ($true) {
'@ },
    @{ Id = 'G06'; What = 'a staging folder in the line is not CRITICAL'; Old = @'
    if (Test-StagingText $x $skip) {
'@; New = @'
    if ($false) {
'@ },
    @{ Id = 'G07'; What = 'msiexec''s log file counts as a file in a staging path'; Old = @'
        if ($acct.Ok) { $skip = [string]$acct.Log }
'@; New = @'
        if ($false) { $skip = [string]$acct.Log }
'@ },
    @{ Id = 'G08'; What = 'an address where a program belongs is not said'; Old = @'
    if ((Get-AsciiFold (Get-FirstToken $x)) -cmatch '^[a-z][a-z0-9+-]{1,15}:(?://|[^\\/])') {
'@; New = @'
    if ($false) {
'@ },
    @{ Id = 'G09'; What = 'a StubPath with a line break in it is parsed'; Old = @'
    if ($x -cmatch '[\x00-\x08\x0A-\x1F\x7F]') {
'@; New = @'
    if ($false) {
'@ },
    @{ Id = 'G10'; What = 'an over-long StubPath is parsed'; Old = @'
    if ($raw.Length -gt $script:MaxStubLength) {
'@; New = @'
    if ($false) {
'@ },
    @{ Id = 'G11'; What = 'a StubPath that grows past the limit when expanded is parsed'; Old = @'
    if ($x.Length -gt $script:MaxStubLength) {
'@; New = @'
    if ($false) {
'@ },
    @{ Id = 'G12'; What = 'a StubPath that names no file is listed, not raised'; Old = @'
    if ($r.Shape -eq 'none') { return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $lf names no file
'@; New = @'
    if ($r.Shape -eq 'none') { return @{ Sev = 'OK'; Tier = 'listed'; File = ''; Line = "[INFO] $lf names no file
'@ },
    @{ Id = 'G13'; What = 'a program named without its folder and found nowhere is not said as such'; Old = @'
        if ($r.Bare) { return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $lf names a program without its folder
'@; New = @'
        if ($false) { return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $lf names a program without its folder
'@ },
    @{ Id = 'G14'; What = 'a missing program''s real folder is not tested for staging'; Old = @'
        $stg = @($tried | Where-Object { Test-StagingText $_ })
        if ($stg.Count) {
'@; New = @'
        $stg = @($tried | Where-Object { Test-StagingText $_ })
        if ($false) {
'@ },
    @{ Id = 'G15'; What = 'a missing program with another reading that may be there is stale'; Old = @'
        if (([string]$r.Unsure).Length -gt 0) { return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label names $named, which is not on disk, and the line can also be read as
'@; New = @'
        if ($false) { return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label names $named, which is not on disk, and the line can also be read as
'@ },
    @{ Id = 'G16'; What = 'a missing program in a folder users can write to is stale'; Old = @'
        if ($tried.Count -eq 0 -or $outside.Count) {
'@; New = @'
        if ($false) {
'@ },
    @{ Id = 'G17'; What = 'a program''s real folder is not tested for staging'; Old = @'
    if (Test-StagingText $p) { return @{ Sev = 'CRITICAL'; Tier = 'raised'; File = ''; Line = "[CRITICAL] $lf runs $pv from a staging path ${tail}: $s $tech" } }
    if (-not $perUserOk -and ((Test-PerUserText $p $pu)
'@; New = @'
    if (-not $perUserOk -and ((Test-PerUserText $p $pu)
'@ },
    @{ Id = 'G18'; What = 'a program in each user''s own profile is graded on this account''s copy'; Old = @'
    if (-not $perUserOk -and ((Test-PerUserText $p $pu) -or (Test-PerUserText (Get-FirstToken $x) $pu))) {
'@; New = @'
    if ($false) {
'@ },
    @{ Id = 'G19'; What = 'a name Windows holds twice is graded on the one found first'; Old = @'
    if (([string]$r.Twin).Length -gt 0) {
'@; New = @'
    if ($false) {
'@ },
    @{ Id = 'G20'; What = 'a script file is graded like a program'; Old = @'
    if (Test-InList ([regex]::Match($leaf, '\.[^.]*\z').Value) $script:ScriptExt) {
'@; New = @'
    if ($false) {
'@ },
    @{ Id = 'G21'; What = 'a program that could not be read is not said as such'; Old = @'
    if ($st -eq 'unread') { return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label names $pv, whose file could not be read
'@; New = @'
    if ($false) { return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label names $pv, whose file could not be read
'@ },
    @{ Id = 'G22'; What = 'a program whose signature could not be verified is listed, not raised'; Old = @'
    if ($st -eq 'unverified') { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $label runs $pv $tail, and its signature could not be verified
'@; New = @'
    if ($st -eq 'unverified') { return @{ Sev = 'OK'; Tier = 'listed'; File = $p; Line = "[INFO] $label runs $pv $tail, and its signature could not be verified
'@ },
    @{ Id = 'G23'; What = 'a program that is not validly signed is listed, not raised'; Old = @'
    if ($st -ne 'signed') { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $label runs $pv $tail, and it is not validly signed
'@; New = @'
    if ($st -ne 'signed') { return @{ Sev = 'OK'; Tier = 'listed'; File = $p; Line = "[INFO] $label runs $pv $tail, and it is not validly signed
'@ },
    @{ Id = 'G24'; What = 'an earlier reading of the line that may be there is ignored once a program is found'; Old = @'
    if (([string]$r.Unsure).Length -gt 0) {
        $what = 'a path this audit may not open'
'@; New = @'
    if ($false) {
        $what = 'a path this audit may not open'
'@ },
    @{ Id = 'G25'; What = 'cmd /D /C start is read through for a cmd.exe that is not Windows'' own'; Old = @'
        if ($Depth -eq 0 -and $plain -and $cls.Sure -and (Test-Same $leaf 'cmd.exe')
'@; New = @'
        if ($Depth -eq 0 -and $plain -and (Test-Same $leaf 'cmd.exe')
'@ },
    @{ Id = 'G26'; What = 'cmd /D /C start is read through for a cmd.exe written without its folder'; Old = @'
        if ($Depth -eq 0 -and $plain -and $cls.Sure -and
'@; New = @'
        if ($Depth -eq 0 -and $cls.Sure -and
'@ },
    @{ Id = 'G27'; What = 'cmd /D /C start is read through whatever else the line holds'; Old = @'
 -and $x -cnotmatch '[&|<>^%!"()@]') {
'@; New = @'
) {
'@ },
    @{ Id = 'G28'; What = 'cmd /D /C start is read through more than once'; Old = @'
        if ($Depth -eq 0 -and $plain
'@; New = @'
        if ($Depth -lt 5 -and $plain
'@ },
    @{ Id = 'G29'; What = 'cmd /D /C start is read through for a program that is not there'; Old = @'
                if (Test-Present $inner) {
'@; New = @'
                if ($true) {
'@ },
    @{ Id = 'G30'; What = 'cmd /C start is read through without /D'; Old = @'
'^[ \t]*/d[ \t]+/c[ \t]+start[ \t]+([a-z]:\\[^ \t,;=]*\.exe)((?:[ \t].*)?)\z'
'@; New = @'
'^[ \t]*(?:/d[ \t]+)?/c[ \t]+start[ \t]+([a-z]:\\[^ \t,;=]*\.exe)((?:[ \t].*)?)\z'
'@ },
    @{ Id = 'G31'; What = 'cmd /D /C start is read through for a name without .exe'; Old = @'
/c[ \t]+start[ \t]+([a-z]:\\[^ \t,;=]*\.exe)((?:[ \t].*)?)\z'
'@; New = @'
/c[ \t]+start[ \t]+([a-z]:\\[^ \t,;=]*)((?:[ \t].*)?)\z'
'@ },
    @{ Id = 'G32'; What = 'another vendor''s signed program in a folder users can write to is fine'; Old = @'
        if (-not (Test-AdminOnlyPath $p $SystemRoot) -and -not ($perUserOk -and (Test-OwnAppData $p $ownProfile))) {
            return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf runs $pv (signed by $cn) from a folder
'@; New = @'
        if ($false) {
            return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf runs $pv (signed by $cn) from a folder
'@ },
    @{ Id = 'G33'; What = 'an argument a known setup program cannot account for is fine'; Old = @'
    if (-not $acct.Ok) {
        return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf hands $lv something this check cannot account for
'@; New = @'
    if ($false) {
        return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf hands $lv something this check cannot account for
'@ },
    @{ Id = 'G34'; What = '[OK] is given without the file being the program its name says'; Old = @'
    $known = ([bool]$acct.Known -and [bool]$cls.Sure -and $plain)
'@; New = @'
    $known = ([bool]$acct.Known -and $plain)
'@ },
    @{ Id = 'G35'; What = '[OK] is given to a program that is not written with its full path'; Old = @'
    $known = ([bool]$acct.Known -and [bool]$cls.Sure -and $plain)
'@; New = @'
    $known = ([bool]$acct.Known -and [bool]$cls.Sure)
'@ },
    @{ Id = 'G36'; What = 'a signed line that is not on record is called [OK]'; Old = @'
    if ($known) { return @{ Sev = 'OK'; Tier = 'known';
'@; New = @'
    if ($true) { return @{ Sev = 'OK'; Tier = 'known';
'@ },
    @{ Id = 'G37'; What = 'another vendor''s program counts among the known lines'; Old = @'
        return @{ Sev = 'OK'; Tier = 'listed'; File = $p; Line = "[INFO] $label runs $pv (signed by $cn), another vendor's program
'@; New = @'
        return @{ Sev = 'OK'; Tier = 'known'; File = $p; Line = "[INFO] $label runs $pv (signed by $cn), another vendor's program
'@ },
    @{ Id = 'G38'; What = 'a Microsoft program with no Active Setup use is graded like a known one'; Old = @'
    if ($cls.Kind -eq 'ms-other') {
        # A Run entry may name one of Microsoft's applications
'@; New = @'
    if ($false) {
        # A Run entry may name one of Microsoft's applications
'@ },
    @{ Id = 'G39'; What = 'an interpreter is graded like any signed program'; Old = @'
    if ($cls.Kind -eq 'interpreter') {
        return
'@; New = @'
    if ($false) {
        return
'@ },
    @{ Id = 'G40'; What = 'a path that runs through a link is called a path that is not local'; Old = @'
        if ($null -ne $f -and $f.State -eq 'reparse') { return @{ Sev = 'WARNING';
'@; New = @'
        if ($false) { return @{ Sev = 'WARNING';
'@ },
    @{ Id = 'V01'; What = 'a StubPath of another kind than text is read as text'; Old = @'
    if ($Kind.Length -gt 0 -and -not (Test-InList $Kind @('String', 'ExpandString'))) {
        return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label StubPath is not text
'@; New = @'
    if ($false) {
        return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label StubPath is not text
'@ },
    @{ Id = 'V02'; What = 'a switched-off entry is INFO whatever command it holds'; Old = @'
    if ($g.Sev -eq 'OK') { return @{ Sev = 'OK'; Tier = 'off';
'@; New = @'
    if ($true) { return @{ Sev = 'OK'; Tier = 'off';
'@ },
    @{ Id = 'V03'; What = 'an IsInstalled that is not a DWORD 0 switches an entry off'; Old = @'
    if (-not (Test-Same ([string]$IsInstalled) '0')) { return $g }
'@; New = @'
    if (-not (([string]$IsInstalled).Contains('0'))) { return $g }
'@ },
    @{ Id = 'V04'; What = 'more components than the limit are graded without a word'; Old = @'
            if ($seen -gt $script:MaxEntries) { continue }
            $n++
            # A component's key
'@; New = @'
            if ($false) { continue }
            $n++
            # A component's key
'@ },
    @{ Id = 'V05'; What = 'components that were never opened are not counted'; Old = @'
        $more = ($seen - [Math]::Min($seen, $script:MaxEntries)) + [int]$r.More
'@; New = @'
        $more = ($seen - [Math]::Min($seen, $script:MaxEntries))
'@ },
    @{ Id = 'V06'; What = 'the closing line is printed over a gap'; Old = @'
    if ($sev -eq 'OK' -and $gap -eq 'OK') {
        if ($n -eq 0) { $lines.Add("[INFO] Active Setup:
'@; New = @'
    if ($sev -eq 'OK') {
        if ($n -eq 0) { $lines.Add("[INFO] Active Setup:
'@ },
    @{ Id = 'V07'; What = 'no StubPath at all reads as "0 graded, none raised"'; Old = @'
        if ($n -eq 0) { $lines.Add("[INFO] Active Setup: no StubPath command was found.
'@; New = @'
        if ($false) { $lines.Add("[INFO] Active Setup: no StubPath command was found.
'@ },
    @{ Id = 'V08'; What = 'a missing Installed Components key is not a gap'; Old = @'
            if ($r.Required) { $lines.Add("[WARNING] Active Setup check NOT performed -- $($r.Root) is not there.
'@; New = @'
            if ($false) { $lines.Add("[WARNING] Active Setup check NOT performed -- $($r.Root) is not there.
'@ },
    @{ Id = 'V09'; What = 'a StubPath that is not text is skipped as empty'; Old = @'
            if ((Test-InList $kind @('String', 'ExpandString')) -and ([string]$e.Stub).Trim(' ', "`t", "`r", "`n").Length -eq 0) { continue }
'@; New = @'
            if (([string]$e.Stub).Trim(' ', "`t", "`r", "`n").Length -eq 0) { continue }
'@ },
    @{ Id = 'V10'; What = 'an apostrophe in a component''s name ends its label early'; Old = @'
            $comp = $comp.Replace("'", '')
'@; New = @'
            $comp = $comp
'@ },
    @{ Id = 'V11'; What = 'components that could not be read are not a gap'; Old = @'
            $lines.Add(("[WARNING] Active Setup check NOT performed for {0} component(s) under {1} that could not be read: {2} -- a StubPath there cannot be audited, and a restricted key is how one would be hidden (T1547.014)." -f $u.Count, $r.Root, (($u | Select-Object -First 20) -join ', ')))
            $gap = 'WARNING'
'@; New = @'
            $lines.Add(("[WARNING] Active Setup check NOT performed for {0} component(s) under {1} that could not be read: {2} -- a StubPath there cannot be audited, and a restricted key is how one would be hidden (T1547.014)." -f $u.Count, $r.Root, (($u | Select-Object -First 20) -join ', ')))
            $gap = 'OK'
'@ },
    @{ Id = 'B01'; What = 'any kind of space separates autochk''s arguments'; Old = @'
'^[ \t]*(autocheck[ \t]+)?autochk(\.exe)?([ \t]+(\*|/[a-z]+(:[a-z0-9]{1,8})?|\\\?\?\\([a-z]:|volume\{[0-9a-f-]+\})\\?))*[ \t]*\z'
'@; New = @'
'^\s*(autocheck\s+)?autochk(\.exe)?(\s+(\*|/[a-z]+(:[a-z0-9]{1,8})?|\\\?\?\\([a-z]:|volume\{[0-9a-f-]+\})\\?))*\s*\z'
'@ },
    @{ Id = 'B02'; What = 'autochk with any argument is the stock entry'; Old = @'
(\.exe)?([ \t]+(\*|/[a-z]+(:[a-z0-9]{1,8})?|\\\?\?\\([a-z]:|volume\{[0-9a-f-]+\})\\?))*[ \t]*\z'
'@; New = @'
(\.exe)?([ \t]+[^ \t]+)*[ \t]*\z'
'@ },
    @{ Id = 'B03'; What = 'autochk.exe itself is not looked at'; Old = @'
            if (Test-AutochkEntry $e) { $img = $autochk; $facts = Get-FileFacts $img $Probe $DriveKind }
'@; New = @'
            if (Test-AutochkEntry $e) { $img = $autochk; $facts = @{ State = 'signed'; CN = 'Microsoft Windows' } }
'@ },
    @{ Id = 'B04'; What = 'an autochk.exe signed by anyone is the disk check'; Old = @'
        if ($st -eq 'signed' -and (Test-MicrosoftSigner ([string]$Facts.CN))) {
            # Microsoft's own file -- but is it autochk?
'@; New = @'
        if ($st -eq 'signed') {
            # Microsoft's own file -- but is it autochk?
'@ },
    @{ Id = 'B05'; What = 'another Microsoft tool under the name autochk.exe is the disk check'; Old = @'
            if ($built.Length -gt 0 -and -not (Test-Same $built 'autochk.exe')) {
'@; New = @'
            if ($false) {
'@ },
    @{ Id = 'B06'; What = 'a Microsoft native tool in BootExecute is listed, not raised'; Old = @'
        return @{ Sev = 'WARNING'; Line = "[WARNING] $run -- signed by $cn, but it is not the disk check.
'@; New = @'
        return @{ Sev = 'OK'; Line = "[INFO] $run -- signed by $cn, but it is not the disk check.
'@ },
    @{ Id = 'B07'; What = 'any poqexec entry gets the pending-update explanation'; Old = @'
        if ((Test-Same $Value 'SetupExecute') -and (Test-Same (Get-AsciiFold ([string]$Entry).Trim(' ', "`t")) $servicing)) {
'@; New = @'
        if ((Get-AsciiFold ([string]$Entry)).Contains('poqexec')) {
'@ },
    @{ Id = 'B08'; What = 'a boot program that is not validly signed is only a WARNING'; Old = @'
    if ($st -ne 'signed') { return @{ Sev = 'CRITICAL'; Line = "[CRITICAL] $run, and it is not validly signed
'@; New = @'
    if ($st -ne 'signed') { return @{ Sev = 'WARNING'; Line = "[WARNING] $run, and it is not validly signed
'@ },
    @{ Id = 'B09'; What = 'a boot program''s real folder is not tested for staging'; Old = @'
    if (Test-StagingText $real) { return @{ Sev = 'CRITICAL'; Line = "[CRITICAL] $run, from a staging path ($(Get-CleanText $real)) $tech." } }
'@; New = @'

'@ },
    @{ Id = 'B10'; What = 'a boot program that could not be read is listed, not raised'; Old = @'
    if ($st -eq 'unread') { return @{ Sev = 'WARNING'; Line = "[WARNING] $Value entry '$e' names $img, whose file could not be read
'@; New = @'
    if ($st -eq 'unread') { return @{ Sev = 'OK'; Line = "[INFO] $Value entry '$e' names $img, whose file could not be read
'@ },
    @{ Id = 'B11'; What = 'a boot program whose signature could not be verified is listed, not raised'; Old = @'
    if ($st -eq 'unverified') { return @{ Sev = 'WARNING'; Line = "[WARNING] $run, and its signature could not be verified
'@; New = @'
    if ($st -eq 'unverified') { return @{ Sev = 'OK'; Line = "[INFO] $run, and its signature could not be verified
'@ },
    @{ Id = 'B12'; What = 'a boot program on a network path is graded like a local one'; Old = @'
    if ($st -eq 'notlocal' -or $st -eq 'reparse') { return @{ Sev = 'WARNING'; Line = "[WARNING] $Value entry '$e' names $img, which is not a plain file
'@; New = @'
    if ($false) { return @{ Sev = 'WARNING'; Line = "[WARNING] $Value entry '$e' names $img, which is not a plain file
'@ },
    @{ Id = 'B13'; What = 'a boot value of another kind than text is read as text'; Old = @'
        if ($kind.Length -gt 0 -and -not (Test-InList $kind @('MultiString', 'String', 'ExpandString'))) {
'@; New = @'
        if ($false) {
'@ },
    @{ Id = 'B14'; What = 'any number of boot entries is graded without a word'; Old = @'
        if ($entries.Count -gt $script:MaxBootEntries) {
'@; New = @'
        if ($false) {
'@ },
    @{ Id = 'B15'; What = 'the boot all-clear is printed over no entry at all'; Old = @'
    if ($sev -eq 'OK' -and $gap -eq 'OK' -and $n -gt 0) {
'@; New = @'
    if ($sev -eq 'OK' -and $gap -eq 'OK') {
'@ },
    @{ Id = 'B16'; What = 'the boot all-clear is printed over a gap'; Old = @'
    if ($sev -eq 'OK' -and $gap -eq 'OK' -and $n -gt 0) {
'@; New = @'
    if ($sev -eq 'OK' -and $n -gt 0) {
'@ },
    @{ Id = 'B17'; What = 'a missing Session Manager key is not a gap'; Old = @'
            if (Test-Same $v 'BootExecute') { $lines.Add("[WARNING] BootExecute check NOT performed -- the Session Manager key
'@; New = @'
            if ($false) { $lines.Add("[WARNING] BootExecute check NOT performed -- the Session Manager key
'@ },
    @{ Id = 'B18'; What = 'an over-long boot entry is parsed'; Old = @'
    if (([string]$Entry).Length -gt $script:MaxBootEntryLength) { return @{ Sev = 'WARNING';
'@; New = @'
    if ($false) { return @{ Sev = 'WARNING';
'@ },
    @{ Id = 'B19'; What = 'a boot entry that names no program is graded as if it named one'; Old = @'
    if (([string]$Image).Length -eq 0) { return @{ Sev = 'WARNING';
'@; New = @'
    if ($false) { return @{ Sev = 'WARNING';
'@ },
    @{ Id = 'B20'; What = 'Session Manager''s keywords are taken for the program'; Old = @'
    $e = $e0.Substring($k.Length)
'@; New = @'
    $e = $e0
'@ },
    @{ Id = 'B21'; What = 'a boot program''s path is not normalised'; Old = @'
    if (-not (Get-WinLeaf $tok).Contains('.')) { $tok = $tok + '.exe' }
    return (Get-NormalWinPath $tok)
'@; New = @'
    if (-not (Get-WinLeaf $tok).Contains('.')) { $tok = $tok + '.exe' }
    return $tok
'@ },
    @{ Id = 'B22'; What = 'another native path is read as a name in System32'; Old = @'
    elseif ($tok -cmatch '^[\\/]') { return $tok }
'@; New = @'
    elseif ($false) { return $tok }
'@ },
    @{ Id = 'B23'; What = 'Execute and S0InitialCommand are not read'; Old = @'
'SetupExecuteNoPnpSync', 'PlatformExecute', 'Execute', 'S0InitialCommand')
'@; New = @'
'SetupExecuteNoPnpSync', 'PlatformExecute')
'@ },
    @{ Id = 'B24'; What = 'a boot value that could not be read is not a gap'; Old = @'
            $gap = 'WARNING'; continue
        }
        if ($r.State -eq 'absent') {
'@; New = @'
            continue
        }
        if ($r.State -eq 'absent') {
'@ },
    @{ Id = 'B26'; What = 'a Microsoft boot program outside System32 is worded like one inside it'; Old = @'
        if (-not $inSys) { $where = ' It does not sit in System32, where Windows keeps its own boot programs.' }
'@; New = @'
        if ($false) { $where = ' It does not sit in System32, where Windows keeps its own boot programs.' }
'@ },
    @{ Id = 'B27'; What = 'a Microsoft boot program is worded like an antivirus scanner'; Old = @'
    if (Test-MicrosoftSigner ([string]$Facts.CN)) {
        $inSys = Test-InSystemDir $real $SystemRoot
'@; New = @'
    if ($false) {
        $inSys = Test-InSystemDir $real $SystemRoot
'@ },
    @{ Id = 'B28'; What = 'the boot report does not explain a character printed by its number'; Old = @'
    if ($cp.Length -gt 0) { $lines.Add($cp) }
    if ($sev -eq 'OK' -and $gap -eq 'OK' -and $n -gt 0) {
'@; New = @'
    if ($false) { $lines.Add($cp) }
    if ($sev -eq 'OK' -and $gap -eq 'OK' -and $n -gt 0) {
'@ },
    @{ Id = 'V12'; What = 'the Active Setup report does not explain a character printed by its number'; Old = @'
    if ($cp.Length -gt 0) { $lines.Add($cp) }
    if ($sev -eq 'OK' -and $gap -eq 'OK') {
        if ($n -eq 0) { $lines.Add("[INFO] Active Setup:
'@; New = @'
    if ($false) { $lines.Add($cp) }
    if ($sev -eq 'OK' -and $gap -eq 'OK') {
        if ($n -eq 0) { $lines.Add("[INFO] Active Setup:
'@ },
    @{ Id = 'B29'; What = 'a fault while grading a boot value is swallowed'; Old = @'
            $lines.Add("[WARNING] $v entry list could not be graded -- this check failed on it ($(Get-CleanText (Get-OneLine ([string]$_.Exception.Message)))); read the value by hand (T1547.001).")
            $sev = Get-MaxSev $sev 'WARNING'
'@; New = @'
            $sev = $sev
'@ },
    @{ Id = 'V13'; What = 'a fault while grading an entry leaves the entry out'; Old = @'
            catch { $x = $null; $fault = Get-OneLine ([string]$_.Exception.Message) }
            if (-not ($x -is [hashtable])
'@; New = @'
            catch { continue }
            if (-not ($x -is [hashtable])
'@ },
    # The token is asked when -Elevated is not stated. Until 2026-12-10 the
    # live half wrote its answer into the parameter itself ($script:elevated
    # IS $Elevated), so -1 became 0 first and every elevated audit deferred
    # a refused folder instead of raising it. That collision is in the live
    # half (lint_ps_traps and the I4b run with no -Elevated catch it); these
    # two are the judgement it now goes through.
    @{ Id = 'V14'; What = 'a token that was not stated is taken as a standard user''s'; Old = @'
    if ($Requested -eq 0) { return $false }
'@; New = @'
    if ($Requested -le 0) { return $false }
'@ },
    @{ Id = 'V15'; What = 'a token that cannot be asked counts as a standard user''s'; Old = @'
    try { return [bool](& $IsAdmin) } catch { return $true }
'@; New = @'
    try { return [bool](& $IsAdmin) } catch { return $false }
'@ },
    @{ Id = 'B25'; What = 'a boot program in a staging folder is only looked up, not called out'; Old = @'
    if (Test-StagingText $Image) { return @{ Sev = 'CRITICAL'; Line = "[CRITICAL] $run, from a staging path $tech." } }
'@; New = @'

'@ },
    @{ Id = 'L01'; What = 'a pure function calls a file command'; Old = @'
function Get-TryPath {
    param([string]$Prefix)

'@; New = @'
function Get-TryPath {
    param([string]$Prefix)
    $null = Test-Path -LiteralPath $Prefix

'@ },
    @{ Id = 'L02'; What = 'a pure function uses a .NET file type'; Old = @'
function Get-TryPath {
    param([string]$Prefix)

'@; New = @'
function Get-TryPath {
    param([string]$Prefix)
    $null = [IO.File]::Exists($Prefix)

'@ },
    @{ Id = 'L03'; What = 'a pure function calls the file probe past the door'; Old = @'
function Get-ProgramClass {
    param([string]$Path, $Facts, [string]$SystemRoot)

'@; New = @'
function Get-ProgramClass {
    param([string]$Path, $Facts, [string]$SystemRoot)
    $null = & $Probe 'C:\Windows\System32\cmd.exe'

'@ },
    @{ Id = 'L04'; What = 'a pure function compares registry text with -eq'; Old = @'
function Get-TryPath {
    param([string]$Prefix)

'@; New = @'
function Get-TryPath {
    param([string]$Prefix)
    if ($Prefix -eq 'zz') { return 'zz' }

'@ },
    @{ Id = 'L05'; What = 'a pure function calls a command by its alias'; Old = @'
function Get-TryPath {
    param([string]$Prefix)

'@; New = @'
function Get-TryPath {
    param([string]$Prefix)
    if ($Prefix -ceq [char]0) { $null = gi $Prefix }

'@ },
    @{ Id = 'L06'; What = 'a pure function trims every kind of space'; Old = @'
function Get-TryPath {
    param([string]$Prefix)

'@; New = @'
function Get-TryPath {
    param([string]$Prefix)
    $null = $Prefix.Trim()

'@ },
    @{ Id = 'L07'; What = 'a pure function reaches a member through a built name'; Old = @'
function Get-TryPath {
    param([string]$Prefix)

'@; New = @'
function Get-TryPath {
    param([string]$Prefix)
    $null = $Prefix.('Len' + 'gth')

'@ },
    @{ Id = 'L08'; What = 'a pure function makes an object of a type that is not a list'; Old = @'
function Get-TryPath {
    param([string]$Prefix)

'@; New = @'
function Get-TryPath {
    param([string]$Prefix)
    if ($Prefix -ceq [char]0) { $null = New-Object System.Net.WebClient }

'@ },
    @{ Id = 'L09'; What = 'a pure function reaches a type through a string'; Old = @'
function Get-TryPath {
    param([string]$Prefix)

'@; New = @'
function Get-TryPath {
    param([string]$Prefix)
    $null = [type]'System.IO.File'

'@ },
    @{ Id = 'L10'; What = 'a pure function calls a command whose name is built at run time'; Old = @'
function Get-TryPath {
    param([string]$Prefix)

'@; New = @'
function Get-TryPath {
    param([string]$Prefix)
    if ($Prefix -ceq [char]0) { $null = & ('Get-' + 'Item') $Prefix }

'@ },
    @{ Id = 'L11'; What = 'a pure function matches a pattern that ignores case'; Old = @'
function Get-TryPath {
    param([string]$Prefix)

'@; New = @'
function Get-TryPath {
    param([string]$Prefix)
    $null = ($Prefix -cmatch '(?i)zz')

'@ },
    @{ Id = 'L12'; What = 'a pure function uses a pattern class that means any script'; Old = @'
function Get-TryPath {
    param([string]$Prefix)

'@; New = @'
function Get-TryPath {
    param([string]$Prefix)
    $null = ($Prefix -cmatch '^\w+\z')

'@ },
    @{ Id = 'L13'; What = 'the file reader is called from outside the cached probe'; Old = @'
$sysRoot = [string]$env:SystemRoot

'@; New = @'
$sysRoot = [string]$env:SystemRoot
$zz = Read-ImageFacts $sysRoot

'@ },
    @{ Id = 'L14'; What = 'the live half runs a file command that is not on its list'; Old = @'
$sysRoot = [string]$env:SystemRoot

'@; New = @'
$sysRoot = [string]$env:SystemRoot
$zz = Get-Item -LiteralPath $sysRoot

'@ },
    @{ Id = 'L15'; What = 'a function is on neither list'; Old = @'
function Get-TryPath {
    param([string]$Prefix)

'@; New = @'
function Get-Extra { param([string]$x) return $x }
function Get-TryPath {
    param([string]$Prefix)

'@ },
    @{ Id = 'L16'; What = 'a pure function compares by a method outside the function that makes it exact'; Old = @'
function Get-TryPath {
    param([string]$Prefix)

'@; New = @'
function Get-TryPath {
    param([string]$Prefix)
    $null = $Prefix.EndsWith('zz')

'@ },
    @{ Id = 'U01'; What = 'a measured Run row clears its program from any place'; Old = @'
        if (-not (Test-KnownRowPath $p ([string]$kr.Rel) $SystemRoot $SystemDrive)) { continue }

'@; New = @'

'@ },
    @{ Id = 'U02'; What = 'a measured Run row clears its program under any signer'; Old = @'
        if (-not (Test-Same ([string]$f.CN) ([string]$kr.Signer))) { continue }

'@; New = @'

'@ },
    @{ Id = 'U03'; What = 'a measured Run row clears its program whatever it is handed'; Old = @'
        if (-not (Test-Same (Get-AsciiFold (([string]$r.Rest).Trim(' ', "`t"))) (Get-AsciiFold ([string]$kr.Args)))) { continue }

'@; New = @'

'@ },
    @{ Id = 'U04'; What = 'a measured Run row clears a file built under another name'; Old = @'
        if (Test-Same (Get-AsciiFold $korig) (Get-AsciiFold ([string]$kr.Orig))) {
            # A vendor's measured line
'@; New = @'
        if ($true) {
            # A vendor's measured line
'@ },
    @{ Id = 'U05'; What = 'a measured row whose file carries no built-in name clears it'; Old = @'
            if ($korig.Length -eq 0) { return @{ Sev = 'OK'; Tier = 'listed'; File = $p; Line = "[INFO] $label runs $pv (signed by $cn) from the place a clean Windows keeps it
'@; New = @'
            if ($korig.Length -eq 0) { return @{ Sev = 'OK'; Tier = 'known'; File = $p; Line = "[OK] $label runs $pv (signed by $cn) from the place a clean Windows keeps it
'@ },
    @{ Id = 'U06'; What = 'a measured row clears a program found by search, not by its place'; Old = @'
        if (-not $plain) { break }

'@; New = @'

'@ },
    @{ Id = 'U07'; What = 'HKLM''s Run key may name one user''s own AppData like that user''s own key'; Old = @'
Known = $script:RunKnown; PerUserOk = (-not $hklm); MsListed = $true
'@; New = @'
Known = $script:RunKnown; PerUserOk = $true; MsListed = $true
'@ },
    @{ Id = 'U08'; What = 'anywhere in the profile counts as its own AppData'; Old = @'
    return ((Test-Starts $q ($base + '\appdata\local\')) -or (Test-Starts $q ($base + '\appdata\roaming\')))
'@; New = @'
    return (Test-Starts $q ($base + '\'))
'@ },
    @{ Id = 'U09'; What = 'a profile folder too short to be one owns an AppData'; Old = @'
    if ($ProfileFolded.Length -lt 6) { return $false }

'@; New = @'

'@ },
    @{ Id = 'U10'; What = 'any Microsoft signer counts as one of Microsoft''s applications'; Old = @'
        if ($msListed -and $mayList -and (Test-Same ([string]$f.CN) 'Microsoft Corporation') -and -not $underWin
'@; New = @'
        if ($msListed -and $mayList -and -not $underWin
'@ },
    @{ Id = 'U11'; What = 'a Microsoft application inside the Windows folder is listed too'; Old = @'
-not $underWin -and ((Test-AdminOnlyPath $p $SystemRoot) -or ($perUserOk -and (Test-OwnAppData $p $ownProfile))) -and (Get-NonPlainSwitch ([string]$r.Rest)).Length -eq 0) {
'@; New = @'
((Test-AdminOnlyPath $p $SystemRoot) -or ($perUserOk -and (Test-OwnAppData $p $ownProfile))) -and (Get-NonPlainSwitch ([string]$r.Rest)).Length -eq 0) {
'@ },
    @{ Id = 'U12'; What = 'a Microsoft application is listed whatever it is handed'; Old = @'
(Test-OwnAppData $p $ownProfile))) -and (Get-NonPlainSwitch ([string]$r.Rest)).Length -eq 0) {
            return @{ Sev = 'OK'; Tier = 'listed'; File = $p; Line = "[INFO] $label runs $pv (signed by $cn), one of Microsoft's
'@; New = @'
(Test-OwnAppData $p $ownProfile)))) {
            return @{ Sev = 'OK'; Tier = 'listed'; File = $p; Line = "[INFO] $label runs $pv (signed by $cn), one of Microsoft's
'@ },
    @{ Id = 'U13'; What = 'a Microsoft application is listed from any folder'; Old = @'
-not $underWin -and ((Test-AdminOnlyPath $p $SystemRoot) -or ($perUserOk -and (Test-OwnAppData $p $ownProfile))) -and (Get-NonPlainSwitch ([string]$r.Rest)).Length -eq 0) {
'@; New = @'
-not $underWin -and (Get-NonPlainSwitch ([string]$r.Rest)).Length -eq 0) {
'@ },
    @{ Id = 'U14'; What = 'another vendor''s program in one user''s AppData is spared in HKLM too'; Old = @'
        if (-not (Test-AdminOnlyPath $p $SystemRoot) -and -not ($perUserOk -and (Test-OwnAppData $p $ownProfile))) {
'@; New = @'
        if (-not (Test-AdminOnlyPath $p $SystemRoot) -and -not (Test-OwnAppData $p $ownProfile)) {
'@ },
    @{ Id = 'U15'; What = 'an administrator refused a Run key is deferred, not raised'; Old = @'
            if ((Test-Same ([string]$k.State) 'denied') -and -not $Elevated -and $hklm) {
'@; New = @'
            if ((Test-Same ([string]$k.State) 'denied') -and $hklm) {
'@ },
    @{ Id = 'U16'; What = 'a standard user refused its own Run key is deferred, not raised'; Old = @'
            if ((Test-Same ([string]$k.State) 'denied') -and -not $Elevated -and $hklm) {
'@; New = @'
            if ((Test-Same ([string]$k.State) 'denied') -and -not $Elevated) {
'@ },
    @{ Id = 'U17'; What = 'a Run key that answered with an error is skipped as absent'; Old = @'
        if ($k.State -eq 'nokey') { continue }
        if (-not (Test-Same ([string]$k.State) 'ok')) {
'@; New = @'
        if ($k.State -ne 'ok' -and $k.State -ne 'denied') { continue }
        if (-not (Test-Same ([string]$k.State) 'ok')) {
'@ },
    @{ Id = 'U18'; What = 'a Run value that is not text is graded as text'; Old = @'
            } elseif (-not (Test-InList $kind @('String', 'ExpandString'))) {
                $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label is not text
'@; New = @'
            } elseif ($false) {
                $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label is not text
'@ },
    @{ Id = 'U19'; What = 'Run values past the limit are dropped without a gap'; Old = @'
$kn, $script:MaxEntries))
            $gap = 'WARNING'

'@; New = @'
$kn, $script:MaxEntries))

'@ },
    @{ Id = 'U20'; What = 'a Run value''s name may end its quoted label'; Old = @'
            $name = (Get-CleanText ([string]$v.Name)).Replace("'", '')
'@; New = @'
            $name = (Get-CleanText ([string]$v.Name))
'@ },
    @{ Id = 'U21'; What = 'the Run all-clear is said over a gap'; Old = @'
    if ($sev -eq 'OK' -and $gap -eq 'OK') {
        if ($n -eq 0) { $lines.Add('[INFO] Run keys:
'@; New = @'
    if ($sev -eq 'OK') {
        if ($n -eq 0) { $lines.Add('[INFO] Run keys:
'@ },
    @{ Id = 'U22'; What = 'a fault on a Run value reads as whatever it returned'; Old = @'
            if (-not ($x -is [hashtable]) -or ([string]$x.Line).Length -eq 0 -or -not (Test-InList ([string]$x.Sev) @('OK', 'WARNING', 'CRITICAL'))) {
                if ($fault.Length -eq 0) { $fault = 'it gave no verdict' }
                $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label could not be graded -- this check failed on it ($(Get-CleanText $fault)); read the value by hand (T1547.001)." }
'@; New = @'
            if ($false) {
                if ($fault.Length -eq 0) { $fault = 'it gave no verdict' }
                $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label could not be graded -- this check failed on it ($(Get-CleanText $fault)); read the value by hand (T1547.001)." }
'@ },
    @{ Id = 'U23'; What = 'Active Setup lists Microsoft''s applications the way Run does'; Old = @'
    $argOnly = $true; $srcKnown = @(); $perUserOk = $false; $msListed = $false; $ownProfile = ''
'@; New = @'
    $argOnly = $true; $srcKnown = @(); $perUserOk = $false; $msListed = $true; $ownProfile = ''
'@ },
    @{ Id = 'U24'; What = 'Active Setup spares a program in each user''s own profile the way HKCU Run does'; Old = @'
    $argOnly = $true; $srcKnown = @(); $perUserOk = $false; $msListed = $false; $ownProfile = ''
'@; New = @'
    $argOnly = $true; $srcKnown = @(); $perUserOk = $true; $msListed = $false; $ownProfile = ''
'@ },
    @{ Id = 'U25'; What = 'a Run value reads Active Setup''s argument-only forms as Windows'' own'; Old = @'
        $argOnly = $false; $srcKnown = @($Source.Known)
'@; New = @'
        $argOnly = $true; $srcKnown = @($Source.Known)
'@ },
    @{ Id = 'U26'; What = 'any value holding a quotation mark reads as only quotation marks'; Old = @'
$quotesOnly = $isText -and $raw.Contains('"') -and $raw.Replace('"', '').Trim(' ', "`t").Length -eq 0
'@; New = @'
$quotesOnly = $isText -and $raw.Contains('"')
'@ },
    @{ Id = 'U27'; What = 'the audit''s own entry is matched without its command'; Old = @'
                if ((Test-Same ([string]$ow.Hive) ([string]$k.Hive)) -and (Test-Same ([string][bool]$ow.Once) ([string][bool]$k.Once)) -and (Test-Same ([string]$ow.Name) ([string]$v.Name)) -and (Test-Same $kind 'String') -and (Test-InList $raw @($ow.Raws))) { $isOwn = $true }
'@; New = @'
                if ((Test-Same ([string]$ow.Hive) ([string]$k.Hive)) -and (Test-Same ([string][bool]$ow.Once) ([string][bool]$k.Once)) -and (Test-Same ([string]$ow.Name) ([string]$v.Name)) -and (Test-Same $kind 'String')) { $isOwn = $true }
'@ },
    @{ Id = 'U28'; What = 'the audit''s own entry is matched without its name'; Old = @'
                if ((Test-Same ([string]$ow.Hive) ([string]$k.Hive)) -and (Test-Same ([string][bool]$ow.Once) ([string][bool]$k.Once)) -and (Test-Same ([string]$ow.Name) ([string]$v.Name)) -and (Test-Same $kind 'String') -and (Test-InList $raw @($ow.Raws))) { $isOwn = $true }
'@; New = @'
                if ((Test-Same ([string]$ow.Hive) ([string]$k.Hive)) -and (Test-Same ([string][bool]$ow.Once) ([string][bool]$k.Once)) -and (Test-Same $kind 'String') -and (Test-InList $raw @($ow.Raws))) { $isOwn = $true }
'@ },
    @{ Id = 'U29'; What = 'the audit''s own entry is matched in any hive'; Old = @'
                if ((Test-Same ([string]$ow.Hive) ([string]$k.Hive)) -and (Test-Same ([string][bool]$ow.Once) ([string][bool]$k.Once)) -and (Test-Same ([string]$ow.Name) ([string]$v.Name)) -and (Test-Same $kind 'String') -and (Test-InList $raw @($ow.Raws))) { $isOwn = $true }
'@; New = @'
                if ((Test-Same ([string][bool]$ow.Once) ([string][bool]$k.Once)) -and (Test-Same ([string]$ow.Name) ([string]$v.Name)) -and (Test-Same $kind 'String') -and (Test-InList $raw @($ow.Raws))) { $isOwn = $true }
'@ },
    @{ Id = 'U30'; What = 'the audit''s own entry is matched in Run as well as RunOnce'; Old = @'
                if ((Test-Same ([string]$ow.Hive) ([string]$k.Hive)) -and (Test-Same ([string][bool]$ow.Once) ([string][bool]$k.Once)) -and (Test-Same ([string]$ow.Name) ([string]$v.Name)) -and (Test-Same $kind 'String') -and (Test-InList $raw @($ow.Raws))) { $isOwn = $true }
'@; New = @'
                if ((Test-Same ([string]$ow.Hive) ([string]$k.Hive)) -and (Test-Same ([string]$ow.Name) ([string]$v.Name)) -and (Test-Same $kind 'String') -and (Test-InList $raw @($ow.Raws))) { $isOwn = $true }
'@ },
    @{ Id = 'U31'; What = 'a switch that weakens a browser counts as plain'; Old = @'
        if (Test-InList $name $script:RunDeniedSwitches) { return $x }

'@; New = @'

'@ },
    @{ Id = 'U32'; What = 'a switch with a value counts as plain'; Old = @'
        if ($x -cnotmatch $script:RxPlainSwitch) { return $x }
'@; New = @'
        if ($x -cnotmatch $script:RxSwitch) { return $x }
'@ },
    @{ Id = 'U33'; What = 'another vendor''s program in a Run key may be handed what Active Setup accepts'; Old = @'
        if ($switchesOnly) { $bad = Get-NonPlainSwitch ([string]$r.Rest) }

'@; New = @'

'@ },
    @{ Id = 'U34'; What = 'Active Setup''s stock programs keep their table in a Run key'; Old = @'
    if (-not $ownTable -and $null -ne $cls -and (Test-Starts ([string]$cls.Kind) 'stock-')) {
'@; New = @'
    if ($false -and -not $ownTable -and $null -ne $cls -and (Test-Starts ([string]$cls.Kind) 'stock-')) {
'@ },
    @{ Id = 'U35'; What = 'a stock Microsoft program in a Run key is graded as another vendor''s'; Old = @'
        if (Test-MicrosoftSigner ([string]$f.CN)) { $cls.Kind = 'ms-other' } else { $cls.Kind = 'vendor' }
'@; New = @'
        $cls.Kind = 'vendor'
'@ },
    @{ Id = 'U36'; What = 'one of Microsoft''s applications may carry another built-in name'; Old = @'
        $mayList = ((Test-Same $built $leaf) -and -not (Test-InList $leaf $script:RunNotListed))
'@; New = @'
        $mayList = (-not (Test-InList $leaf $script:RunNotListed))
'@ },
    @{ Id = 'U37'; What = 'Office and the build tools are listed like Microsoft''s other applications'; Old = @'
        $mayList = ((Test-Same $built $leaf) -and -not (Test-InList $leaf $script:RunNotListed))
'@; New = @'
        $mayList = (Test-Same $built $leaf)
'@ },
    @{ Id = 'U38'; What = 'a program in a cache folder in AppData counts as this account''s software'; Old = @'
        if (Test-Starts $q ($base + $cache)) { return $false }
'@; New = @'
        if ($false) { return $false }
'@ },
    @{ Id = 'U39'; What = 'a plain-text value holding a %variable% is graded as if Windows filled it in'; Old = @'
            } elseif ((Test-Same $kind 'String') -and $vars.Count -gt 0) {
'@; New = @'
            } elseif ($false) {
'@ },
    @{ Id = 'U40'; What = 'a %variable% the audit''s own environment holds is filled in'; Old = @'
            } elseif ($oddVar.Length -gt 0) {
                $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label names %$(Get-CleanText $oddVar)%, which is not a variable Windows sets for every account, so this check does not fill it in -- read it by hand: $(Get-CleanText $raw) (T1547.001)." }
'@; New = @'
            } elseif ($false) {
                $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label names %$(Get-CleanText $oddVar)%, which is not a variable Windows sets for every account, so this check does not fill it in -- read it by hand: $(Get-CleanText $raw) (T1547.001)." }
'@ },
    @{ Id = 'U41'; What = 'HKLM''s RunOnce is said to run at any sign-in'; Old = @'
            if ($k.Once -and $hklm) { $tail = 'once, at the next sign-in by an administrator' }
'@; New = @'
            if ($k.Once -and $hklm) { $tail = "once, at this account's next sign-in as an administrator" }
'@ },
    @{ Id = 'U42'; What = 'a copy of PowerShell 7 under another name is not a script host'; Old = @'
$script:ScriptHostNames = @('powershell.exe', 'pwsh.exe', 'pwsh.dll', 'cmd.exe',
'@; New = @'
$script:ScriptHostNames = @('powershell.exe', 'pwsh.exe', 'cmd.exe',
'@ },
    @{ Id = 'U43'; What = 'Git''s bash windows are not interpreters'; Old = @'
|deno|bun|bash|sh|git-bash|mintty)\.exe\z'
'@; New = @'
|deno|bun|bash|sh)\.exe\z'
'@ },
    @{ Id = 'U44'; What = 'anything after /prefetch: counts as a plain switch'; Old = @'
        if ($x -cmatch '^/prefetch:[0-9]\z') { continue }
'@; New = @'
        if ($x -cmatch '^/prefetch:') { continue }
'@ },
    @{ Id = 'U45'; What = 'the audit''s own entry is matched whatever kind of value holds it'; Old = @'
 -and (Test-Same $kind 'String') -and (Test-InList $raw @($ow.Raws))) { $isOwn = $true }
'@; New = @'
 -and (Test-InList $raw @($ow.Raws))) { $isOwn = $true }
'@ },
    @{ Id = 'U46'; What = 'Firefox''s remote-control switch counts as plain'; Old = @'
    'remote-debugging-port', 'silent-debugger-extension-api', 'enable-automation', 'marionette', 'start-debugger-server',
'@; New = @'
    'silent-debugger-extension-api', 'enable-automation', 'marionette', 'start-debugger-server',
'@ },
    @{ Id = 'U47'; What = 'new Outlook''s attachment folder counts as this account''s software'; Old = @'
'\appdata\local\microsoft\olk\attachments\', 
'@; New = @'

'@ },
    @{ Id = 'S01'; What = 'a signed program placed directly in a Startup folder is graded like a shortcut to it'; Old = @'
                    else { $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = $ip; Line = "[WARNING] $label is a program or script placed directly in a Startup folder
'@; New = @'
                    elseif ($false) { $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = $ip; Line = "[WARNING] $label is a program or script placed directly in a Startup folder
'@ },
    @{ Id = 'S02'; What = 'a placed file under a staging path is not CRITICAL'; Old = @'
                    $g = Get-StubGrade -Component $name -Stub ('"' + $ip + '"') -Probe $Probe -DriveKind $DriveKind -Which $Which -SystemRoot $SystemRoot -SystemDrive $SystemDrive -Source $src
                    if ($g -is [hashtable] -and (Test-Same ([string]$g.Sev) 'CRITICAL')) { $x = $g }
'@; New = @'
                    $g = Get-StubGrade -Component $name -Stub ('"' + $ip + '"') -Probe $Probe -DriveKind $DriveKind -Which $Which -SystemRoot $SystemRoot -SystemDrive $SystemDrive -Source $src
                    if ($false) { $x = $g }
'@ },
    @{ Id = 'S03'; What = 'an Internet shortcut is listed, not named'; Old = @'
                    $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label is an Internet shortcut
'@; New = @'
                    $x = @{ Sev = 'OK'; Tier = 'listed'; File = ''; Line = "[INFO] $label is an Internet shortcut
'@ },
    @{ Id = 'S04'; What = 'an Internet shortcut to a file is not graded as that path'; Old = @'
                    if ($pp.Length -gt 0) {
                        $g = Get-StubGrade
'@; New = @'
                    if ($false) {
                        $g = Get-StubGrade
'@ },
    @{ Id = 'S05'; What = 'a shortcut with no target is graded as an empty command'; Old = @'
                    if ($tg.Length -eq 0) {
                        $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label is a shortcut whose target
'@; New = @'
                    if ($false) {
                        $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label is a shortcut whose target
'@ },
    @{ Id = 'S06'; What = 'this account refused its own Startup folder is deferred'; Old = @'
            if ((Test-Same $st 'denied') -and $common -and -not $Elevated) {
                $lines.Add("[DEFERRED - ADMIN REQUIRED] Startup folders:
'@; New = @'
            if ((Test-Same $st 'denied') -and -not $Elevated) {
                $lines.Add("[DEFERRED - ADMIN REQUIRED] Startup folders:
'@ },
    @{ Id = 'S07'; What = 'an administrator refused the all-users Startup folder is deferred'; Old = @'
            if ((Test-Same $st 'denied') -and $common -and -not $Elevated) {
                $lines.Add("[DEFERRED - ADMIN REQUIRED] Startup folders:
'@; New = @'
            if ((Test-Same $st 'denied') -and $common) {
                $lines.Add("[DEFERRED - ADMIN REQUIRED] Startup folders:
'@ },
    @{ Id = 'S08'; What = 'a Startup folder that could not be opened is skipped as absent'; Old = @'
        if (Test-Same $st 'nokey') { continue }
        if (-not (Test-Same $st 'ok')) {
            if ((Test-Same $st 'denied') -and $common
'@; New = @'
        if (-not (Test-Same $st 'ok') -and -not (Test-Same $st 'denied')) { continue }
        if (-not (Test-Same $st 'ok')) {
            if ((Test-Same $st 'denied') -and $common
'@ },
    @{ Id = 'S09'; What = 'the all-users Startup folder may name one user''s AppData like that user''s own folder'; Old = @'
Known = @(); PerUserOk = (-not $common); MsListed = $true
'@; New = @'
Known = @(); PerUserOk = $true; MsListed = $true
'@ },
    @{ Id = 'S10'; What = 'the Startup folder counts as this account''s own AppData'; Old = @'
, '\appdata\roaming\microsoft\windows\start menu\programs\startup\')) {
'@; New = @'
)) {
'@ },
    @{ Id = 'S11'; What = 'desktop.ini is graded as an item'; Old = @'
'desktop.ini') -and [bool]$it.HiddenSystem) { continue }
'@; New = @'
'desktop.ini')) { continue }
'@ },
    @{ Id = 'S12'; What = 'Startup items past the limit are dropped without a gap'; Old = @'
$fp, $script:MaxEntries))
            $gap = 'WARNING'
'@; New = @'
$fp, $script:MaxEntries))
'@ },
    @{ Id = 'S13'; What = 'the Startup all-clear is said over a gap'; Old = @'
    if ($sev -eq 'OK' -and $gap -eq 'OK') {
        if ($n -eq 0) { $lines.Add('[INFO] Startup folders:
'@; New = @'
    if ($sev -eq 'OK') {
        if ($n -eq 0) { $lines.Add('[INFO] Startup folders:
'@ },
    @{ Id = 'S14'; What = 'a Startup item''s name may end its quoted label'; Old = @'
            $name = (Get-CleanText ([string]$it.Name)).Replace("'", '')
'@; New = @'
            $name = (Get-CleanText ([string]$it.Name))
'@ },
    @{ Id = 'S15'; What = 'a fault on a Startup item reads as whatever it returned'; Old = @'
                $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label could not be graded -- this check failed on it ($(Get-CleanText $fault)); read it by hand (T1547.001)." }
'@; New = @'
                $x = @{ Sev = 'OK'; Tier = 'listed'; File = ''; Line = "[INFO] $label could not be graded -- this check failed on it ($(Get-CleanText $fault)); read it by hand (T1547.001)." }
'@ },
    @{ Id = 'S16'; What = 'desktop.ini is matched on the cleaned display name'; Old = @'
if ((Test-Same (Get-AsciiFold ([string]$it.Name)) 'desktop.ini') -and
'@; New = @'
if ((Test-Same (Get-AsciiFold $name) 'desktop.ini') -and
'@ },
    @{ Id = 'S17'; What = 'a file: address is graded without decoding %XX'; Old = @'
if (Test-Starts $uf 'file:///') { $pp = Get-PercentDecoded ($u.Substring(8)) }
'@; New = @'
if (Test-Starts $uf 'file:///') { $pp = $u.Substring(8) }
'@ },
    @{ Id = 'S18'; What = 'an Internet shortcut holding a plain path is not graded as one'; Old = @'
elseif ((Test-Starts $u '\\') -or ($uf -cmatch '^[a-z]:[\\/]')) { $pp = $u }
'@; New = @'
elseif (Test-Starts $u '\\') { $pp = $u }
'@ },
    @{ Id = 'S19'; What = 'a shortcut to something that is not a program is listed like a program'; Old = @'
if ($plainVerdict -and -not (Test-Ends $tgf '.exe') -and -not (Test-InList $tExt $script:ScriptExt)) {
'@; New = @'
if ($false) {
'@ },
    @{ Id = 'S20'; What = 'a shortcut handed a %variable% the audit''s environment holds is filled in'; Old = @'
                        } elseif ($oddVar.Length -gt 0) {
                            $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label names %$(Get-CleanText $oddVar)%, which is not a variable Windows sets for every account, so this check does not fill it in -- read it by hand: $(Get-CleanText $cmd) (T1547.001)." }
'@; New = @'
                        } elseif ($false) {
                            $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label names %$(Get-CleanText $oddVar)%, which is not a variable Windows sets for every account, so this check does not fill it in -- read it by hand: $(Get-CleanText $cmd) (T1547.001)." }
'@ },
    @{ Id = 'S21'; What = 'a program kept inside the Startup folder being read counts as own AppData'; Old = @'
                        } elseif ($inFolder) {
'@; New = @'
                        } elseif ($false) {
'@ },
    @{ Id = 'S22'; What = 'a staging working folder is not raised'; Old = @'
                                if ((Test-StagingText $wd) -or (Test-StagingText $wdIn)) {
'@; New = @'
                                if ($false) {
'@ },
    @{ Id = 'S23'; What = 'a working folder a standard user may write to is not raised'; Old = @'
} elseif ((Test-Same ([string]$x.Sev) 'OK') -and ($wdOdd -or (-not (Test-AdminOnlyPath $wdIn $SystemRoot)
'@; New = @'
} elseif ($false -and ($wdOdd -or (-not (Test-AdminOnlyPath $wdIn $SystemRoot)
'@ },
    @{ Id = 'S24'; What = 'an icon on a network path is not raised'; Old = @'
if ($x -is [hashtable] -and (Test-Same ([string]$x.Sev) 'OK') -and $icNet) {
'@; New = @'
if ($false) {
'@ },
    @{ Id = 'S25'; What = 'a moved Startup folder is not named'; Old = @'
            if (-not (Test-InList $shf $defPaths)) {
'@; New = @'
            if ($false) {
'@ },
    @{ Id = 'S26'; What = 'an installer''s advertised shortcut is graded as the icon file it names'; Old = @'
if (Test-Starts $tgf ((Get-AsciiFold $SystemRoot).TrimEnd('\') + '\installer\')) {
'@; New = @'
if ($false) {
'@ },
    @{ Id = 'S27'; What = 'a folder the reader stopped early in is not a gap'; Old = @'
        if ($seen -gt $script:MaxEntries -or [bool]$fo.More) {
'@; New = @'
        if ($seen -gt $script:MaxEntries) {
'@ },
    @{ Id = 'S28'; What = 'a shortcut''s unset %variable% check runs before its grade, so it can lower a CRITICAL'; Old = @'
                        if ($g -is [hashtable] -and (Test-Same ([string]$g.Sev) 'CRITICAL')) {
                            $x = $g
                        } elseif (Test-Starts $tgf
'@; New = @'
                        if ($false) {
                            $x = $g
                        } elseif (Test-Starts $tgf
'@ },
    @{ Id = 'U48'; What = 'a Run value''s %variable% checks run before its grade, so they can lower a CRITICAL'; Old = @'
            } elseif ($g -is [hashtable] -and (Test-Same ([string]$g.Sev) 'CRITICAL')) {
                $x = $g
            } elseif ((Test-Same $kind 'String') -and $vars.Count -gt 0) {
'@; New = @'
            } elseif ($false) {
                $x = $g
            } elseif ((Test-Same $kind 'String') -and $vars.Count -gt 0) {
'@ },
    @{ Id = 'S29'; What = 'a working folder is tested as raw text (quotes and variables left in)'; Old = @'
                                $wde = Expand-StubText $wd
'@; New = @'
                                $wde = $wd
'@ },
    @{ Id = 'S30'; What = 'an icon is a network path only when its raw text begins \\'; Old = @'
                            $icNet = (Test-Starts $ic '\\') -or ((Get-AsciiFold $ic).Contains('%logonserver%')) -or (Test-Starts (Expand-StubText $ic) '\\')
'@; New = @'
                            $icNet = (Test-Starts $ic '\\')
'@ },
    @{ Id = 'S31'; What = 'a moved folder is compared as raw text'; Old = @'
            $shf = (Get-AsciiFold (Get-NormalWinPath (Expand-StubText $shv.Trim('"')))).TrimEnd('\')
'@; New = @'
            $shf = (Get-AsciiFold $shv)
'@ },
    @{ Id = 'S32'; What = 'the file-association wording replaces any line, a more specific one included'; Old = @'
                            $plainVerdict = ($x -is [hashtable]) -and ((Test-Same ([string]$x.Sev) 'OK') -or ((([string]$x.File).Length -gt 0) -and ([string]$x.Line -cmatch ', and (it is not validly signed|its signature could not be verified) \(')))
'@; New = @'
                            $plainVerdict = ($x -is [hashtable])
'@ },
    @{ Id = 'L17'; What = 'a pure function writes a file by redirection'; Old = @'
function Get-TryPath {
    param([string]$Prefix)

'@; New = @'
function Get-TryPath {
    param([string]$Prefix)
    if ($Prefix -ceq [char]0) { Get-AsciiFold $Prefix > $null }

'@ },
    # D  services (-Part Service, 2026-12-20): the svchost and lsass DLL
    #    rules, the groups, the counts, the MSIX deferral, the words
    @{ Id = 'D01'; What = 'a version folder in a measured row matches any text'; Old = @'
    return ($mid -cmatch '^[0-9]+(?:[._-][0-9]+)*\z')
'@; New = @'
    return $true
'@ },
    @{ Id = 'D02'; What = 'svchost''s -s may name another service'; Old = @'
    if ($m.Groups[2].Success -and -not (Test-Same (Get-AsciiFold ([string]$m.Groups[2].Value)) (Get-AsciiFold $Name))) { return '' }
'@; New = @'
    if ($false) { return '' }
'@ },
    @{ Id = 'D03'; What = 'svchost handed more after its group is still read as the shared host'; Old = @'
'^-k ([A-Za-z0-9_]+)(?: -p)?(?: -s ([^ \t]+))?\z'
'@; New = @'
'^-k ([A-Za-z0-9_]+)(?: -p)?(?: -s ([^ \t]+))?'
'@ },
    @{ Id = 'D04'; What = 'a service DLL in a staging folder is not CRITICAL'; Old = @'
    if (Test-StagingText $x) { return @{ Sev = 'CRITICAL'; Tier = 'raised'; File = ''; Line = "[CRITICAL] $Label has Windows' service host
'@; New = @'
    if (Test-StagingText $x) { return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $Label has Windows' service host
'@ },
    @{ Id = 'D05'; What = 'a service DLL signed by another vendor is not raised'; Old = @'
    if (-not (Test-Same ([string]$f.CN) 'Microsoft Windows')) { return @{ Sev = 'WARNING'
'@; New = @'
    if (-not (Test-Same ([string]$f.CN) 'Microsoft Windows')) { return @{ Sev = 'OK'
'@ },
    @{ Id = 'D06'; What = 'a measured service DLL row ignores the name it was built under'; Old = @'
        if ($built.Length -gt 0 -and (Test-Same $built (Get-AsciiFold ([string]$kr.Orig)))) {
'@; New = @'
        if ($true) {
'@ },
    @{ Id = 'D07'; What = 'an unsigned service DLL is not raised'; Old = @'
    if ($f.State -ne 'signed') { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $x; Line = "[WARNING] $Label has Windows' service host
'@; New = @'
    if ($f.State -ne 'signed') { return @{ Sev = 'OK'; Tier = 'listed'; File = $x; Line = "[WARNING] $Label has Windows' service host
'@ },
    @{ Id = 'D08'; What = 'a missing service DLL in a folder users can write to is stale'; Old = @'
        return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $Label names $dp for $via, a file that is not there
'@; New = @'
        return @{ Sev = 'OK'; Tier = 'listed'; File = ''; Line = "[WARNING] $Label names $dp for $via, a file that is not there
'@ },
    @{ Id = 'D09'; What = 'a svchost group Windows does not define is not named'; Old = @'
                if ($GroupsRead -and -not (Test-InList $gk @($Groups.Keys))) {
'@; New = @'
                if ($false) {
'@ },
    @{ Id = 'D10'; What = 'a service its svchost group does not list is not named'; Old = @'
                } elseif ($GroupsRead -and -not (Test-InList $gname @($Groups[$gk]))) {
'@; New = @'
                } elseif ($false) {
'@ },
    @{ Id = 'D11'; What = 'a per-user instance is counted under any key of the same name, a driver or a key with no Type included'; Old = @'
        if (($tt -band 64) -ne 0 -and ($tt -band 128) -eq 0 -and ($tt -band 15) -eq 0) { $images[(Get-AsciiFold ([string]$e.Name))] = [string]$e.Image }
'@; New = @'
        $images[(Get-AsciiFold ([string]$e.Name))] = [string]$e.Image
'@ },
    @{ Id = 'D12'; What = 'an own-process service is counted as a key with no service'; Old = @'
        if ($t -le 0) { $noType++; continue }
'@; New = @'
        if ($t -le 16) { $noType++; continue }
'@ },
    @{ Id = 'D13'; What = 'the DLL lsass is told to load is not graded'; Old = @'
                if (($x -is [hashtable]) -and ([string]$e.DllKind).Length -gt 0 -and $hostName.Length -gt 0) {
'@; New = @'
                if (($x -is [hashtable]) -and $false) {
'@ },
    @{ Id = 'D14'; What = 'when lsass''s line and a worse DLL are both raised, the milder wins'; Old = @'
                            $ms = Get-MaxSev ([string]$x.Sev) ([string]$y.Sev)
'@; New = @'
                            $ms = [string]$x.Sev
'@ },
    @{ Id = 'D15'; What = 'an MSIX program on a standard-user token is deferred whatever it is handed'; Old = @'
                if ($null -ne $rest -and (Get-NonPlainSwitch $rest).Length -eq 0) { $pkgDeferred.Add($name); $n--; continue }
'@; New = @'
                if ($true) { $pkgDeferred.Add($name); $n--; continue }
'@ },
    @{ Id = 'D16'; What = 'an MSIX program is deferred on an administrator''s token too'; Old = @'
        if (-not $Elevated -and -not $twoDll -and ([string]$imgCut.Hidden).Length -eq 0 -and [string]$x.Sev -eq 'WARNING' -and ([string]$x.File).Length -gt 0 -and [string]$x.Line -cmatch ', and its signature could not be verified \(') {
'@; New = @'
        if (-not $twoDll -and [string]$x.Sev -eq 'WARNING' -and ([string]$x.File).Length -gt 0 -and [string]$x.Line -cmatch ', and its signature could not be verified \(') {
'@ },
    @{ Id = 'D17'; What = 'a plain-text ImagePath holding a %variable% is graded as if expanded'; Old = @'
        } elseif ((Test-Same $kind 'String') -and $pct) {
'@; New = @'
        } elseif ($false) {
'@ },
    @{ Id = 'D18'; What = 'a disabled service''s line does not say it is disabled'; Old = @'
        if ($st -eq 4) { $tail = 'only if it is switched back on (it is disabled now)' }
'@; New = @'
        if ($false) { $tail = 'only if it is switched back on (it is disabled now)' }
'@ },
    @{ Id = 'D19'; What = 'an ImagePath in a driver''s NT form is graded as if it were a Win32 path'; Old = @'
        $ntForm = (Test-Starts $f0 '\systemroot\') -or (Test-Starts $f0 '\??\')
'@; New = @'
        $ntForm = $false
'@ },
    @{ Id = 'D20'; What = 'a service key refused to an administrator is deferred'; Old = @'
            if ((Test-Same ([string]$e.State) 'denied') -and -not $Elevated) { $deferred++; continue }
'@; New = @'
            if (Test-Same ([string]$e.State) 'denied') { $deferred++; continue }
'@ },
    @{ Id = 'D21'; What = 'an unreadable svchost group list is not a gap'; Old = @'
    if (-not $GroupsRead) {
        $lines.Add("[WARNING] Service check NOT performed in full
'@; New = @'
    if ($false) {
        $lines.Add("[WARNING] Service check NOT performed in full
'@ },
    @{ Id = 'D22'; What = 'a shared-host service with no ServiceDll is not raised'; Old = @'
    if ($raw.Length -eq 0) { return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $Label runs in Windows' service host
'@; New = @'
    if ($raw.Length -eq 0) { return @{ Sev = 'OK'; Tier = 'listed'; File = ''; Line = "[WARNING] $Label runs in Windows' service host
'@ },
    @{ Id = 'D23'; What = 'a Windows-signed DLL outside System32 is listed'; Old = @'
    return @{ Sev = 'WARNING'; Tier = 'raised'; File = $x; Line = "[WARNING] $Label has $via load $dp (signed by Microsoft Windows) from outside System32
'@; New = @'
    return @{ Sev = 'OK'; Tier = 'listed'; File = $x; Line = "[WARNING] $Label has $via load $dp (signed by Microsoft Windows) from outside System32
'@ },
    @{ Id = 'D24'; What = 'a Windows-signed DLL in a folder users can write to is not named for it'; Old = @'
    if (-not (Test-AdminOnlyPath ([string]$f.RealPath) $SystemRoot)) { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $x; Line = "[WARNING] $Label has $via load $dp (signed by $cn) from a folder
'@; New = @'
    if ($false) { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $x; Line = "[WARNING] $Label has $via load $dp (signed by $cn) from a folder
'@ },
    @{ Id = 'D25'; What = 'a vendor''s measured service line reads [OK]'; Old = @'
            if ([bool]$kr.Listed) { return @{ Sev = 'OK'; Tier = 'listed'; File = $p; Line = "[INFO] $label runs $pv (signed by $cn), a line measured
'@; New = @'
            if ($false) { return @{ Sev = 'OK'; Tier = 'listed'; File = $p; Line = "[INFO] $label runs $pv (signed by $cn), a line measured
'@ },
    @{ Id = 'D26'; What = 'a ServiceDll that is not text is graded as text'; Old = @'
    if (-not (Test-InList ([string]$DllKind) @('String', 'ExpandString'))) { return
'@; New = @'
    if ($false) { return
'@ },
    @{ Id = 'D27'; What = 'a service %variable% is filled in from the auditing user''s environment'; Old = @'
            $ex = Expand-WithTable $raw $MachineEnv
'@; New = @'
            $ex = @{ Text = (Expand-StubText $raw); Unknown = @() }
'@ },
    @{ Id = 'D28'; What = 'a variable the machine does not define is graded as written'; Old = @'
        } elseif ($unk.Count -gt 0) {
'@; New = @'
        } elseif ($false) {
'@ },
    @{ Id = 'D29'; What = 'a svchost.exe that is not Windows'' own still hands its services to their DLLs'; Old = @'
            if (-not $svchostOk) { $grp = '' }
'@; New = @'
            if ($false) { $grp = '' }
'@ },
    @{ Id = 'D30'; What = 'the DLL row of a share is handed to the when-line'; Old = @'
    if ($f.State -eq 'notlocal' -or $f.State -eq 'reparse') { return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line =
'@; New = @'
    if ($f.State -eq 'notlocal' -or $f.State -eq 'reparse') { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $x; Line =
'@ },
    @{ Id = 'D31'; What = 'an unknown Windows program a service runs is listed whatever it is handed'; Old = @'
        if ($winListed -and $mayList -and $underWin -and (Test-InSystemDir $p $SystemRoot) -and -not (Test-InList $leaf $script:HostLeaves) -and -not (Test-InList $leaf $script:ServiceLaunchers) -and (Test-Same ([string]$f.CN) 'Microsoft Windows') -and (Test-AdminOnlyPath $p $SystemRoot) -and ([string]$r.Rest).Trim(' ', "`t").Length -eq 0) {
'@; New = @'
        if ($winListed -and $mayList -and $underWin -and (Test-InSystemDir $p $SystemRoot) -and -not (Test-InList $leaf $script:HostLeaves) -and -not (Test-InList $leaf $script:ServiceLaunchers) -and (Test-Same ([string]$f.CN) 'Microsoft Windows') -and (Test-AdminOnlyPath $p $SystemRoot)) {
'@ },
    @{ Id = 'D32'; What = 'a Windows-signed program a service runs is listed outside System32 (a moved copy)'; Old = @'
        if ($winListed -and $mayList -and $underWin -and (Test-InSystemDir $p $SystemRoot) -and -not (Test-InList $leaf $script:HostLeaves) -and -not (Test-InList $leaf $script:ServiceLaunchers) -and (Test-Same ([string]$f.CN) 'Microsoft Windows') -and (Test-AdminOnlyPath $p $SystemRoot) -and ([string]$r.Rest).Trim(' ', "`t").Length -eq 0) {
'@; New = @'
        if ($winListed -and $mayList -and $underWin -and -not (Test-InList $leaf $script:HostLeaves) -and -not (Test-InList $leaf $script:ServiceLaunchers) -and (Test-Same ([string]$f.CN) 'Microsoft Windows') -and (Test-AdminOnlyPath $p $SystemRoot) -and ([string]$r.Rest).Trim(' ', "`t").Length -eq 0) {
'@ },
    @{ Id = 'D33'; What = 'lsass is matched by its text as written'; Old = @'
                $prog = Get-AsciiFold (Get-NormalWinPath (Get-FirstToken $raw))
'@; New = @'
                $prog = Get-AsciiFold (Get-FirstToken $raw)
'@ },
    @{ Id = 'D34'; What = 'a deferral is granted to whichever rule raised the line'; Old = @'
        if (-not $Elevated -and -not $twoDll -and ([string]$imgCut.Hidden).Length -eq 0 -and [string]$x.Sev -eq 'WARNING' -and ([string]$x.File).Length -gt 0 -and [string]$x.Line -cmatch ', and its signature could not be verified \(') {
'@; New = @'
        if (-not $Elevated -and -not $twoDll -and ([string]$imgCut.Hidden).Length -eq 0 -and [string]$x.Sev -eq 'WARNING' -and ([string]$x.File).Length -gt 0 -and $true) {
'@ },
    @{ Id = 'D35'; What = 'a Type that is not a number is counted as no service'; Old = @'
        if ($tkind.Length -gt 0 -and -not (Test-Same $tkind 'DWord')) {
'@; New = @'
        if ($false) {
'@ },
    @{ Id = 'D36'; What = 'a launcher with no arguments is listed as a Windows program'; Old = @'
        if ($winListed -and $mayList -and $underWin -and (Test-InSystemDir $p $SystemRoot) -and -not (Test-InList $leaf $script:HostLeaves) -and -not (Test-InList $leaf $script:ServiceLaunchers) -and (Test-Same ([string]$f.CN) 'Microsoft Windows') -and (Test-AdminOnlyPath $p $SystemRoot) -and ([string]$r.Rest).Trim(' ', "`t").Length -eq 0) {
'@; New = @'
        if ($winListed -and $mayList -and $underWin -and (Test-InSystemDir $p $SystemRoot) -and -not (Test-InList $leaf $script:HostLeaves) -and (Test-Same ([string]$f.CN) 'Microsoft Windows') -and (Test-AdminOnlyPath $p $SystemRoot) -and ([string]$r.Rest).Trim(' ', "`t").Length -eq 0) {
'@ },
    @{ Id = 'D37'; What = 'a Windows DLL anywhere under the Windows folder is listed'; Old = @'
    if ((Test-Starts $dq ($wr + '\system32\')) -or (Test-Starts $dq ($wr + '\syswow64\'))) {
'@; New = @'
    if (Test-Starts $dq ($wr + '\')) {
'@ },
    @{ Id = 'D38'; What = 'more variables than the cap are passed on unexamined'; Old = @'
        if ($n -eq 64) { $unknown.Add('(more than 64 variables)'); break }
'@; New = @'
        if ($n -eq 64) { break }
'@ },
    @{ Id = 'D39'; What = 'a % left after the machine''s variables is filled in downstream'; Old = @'
            if ($unk.Count -eq 0 -and ([string]$ex.Text).Contains('%')) { $leftPct = $true }
'@; New = @'
            if ($false) { $leftPct = $true }
'@ },
    @{ Id = 'D40'; What = 'an instance with any suffix is counted under its template'; Old = @'
            if ($cut -gt 0 -and ([string]$e.Name).Substring($cut + 1) -cmatch '^[0-9a-fA-F]{3,16}\z') {
'@; New = @'
            if ($cut -gt 0) {
'@ },
    @{ Id = 'D41'; What = 'an instance carrying a DLL is checked against its group under its own name'; Old = @'
            if (($t -band 192) -eq 192 -and $icut -gt 0) { $gname = Get-AsciiFold (([string]$e.Name).Substring(0, $icut)) }
'@; New = @'
            if ($false) { $gname = Get-AsciiFold (([string]$e.Name).Substring(0, $icut)) }
'@ },
    @{ Id = 'D42'; What = 'an unknown Windows program a service runs is listed when handed plain switches'; Old = @'
        if ($winListed -and $mayList -and $underWin -and (Test-InSystemDir $p $SystemRoot) -and -not (Test-InList $leaf $script:HostLeaves) -and -not (Test-InList $leaf $script:ServiceLaunchers) -and (Test-Same ([string]$f.CN) 'Microsoft Windows') -and (Test-AdminOnlyPath $p $SystemRoot) -and ([string]$r.Rest).Trim(' ', "`t").Length -eq 0) {
'@; New = @'
        if ($winListed -and $mayList -and $underWin -and (Test-InSystemDir $p $SystemRoot) -and -not (Test-InList $leaf $script:HostLeaves) -and -not (Test-InList $leaf $script:ServiceLaunchers) -and (Test-Same ([string]$f.CN) 'Microsoft Windows') -and (Test-AdminOnlyPath $p $SystemRoot) -and (Get-NonPlainSwitch ([string]$r.Rest)).Length -eq 0) {
'@ },
    @{ Id = 'D43'; What = 'the Windows tier ignores a writable folder on the machine''s search path'; Old = @'
$winListed = [bool]$Source.WinListed -and [bool]$Source.SearchPathSafe
'@; New = @'
$winListed = [bool]$Source.WinListed
'@ },
    @{ Id = 'D44'; What = 'a svchost.exe line not in Windows'' form has its DLL ignored'; Old = @'
if (Test-Same $prog $lsassPath) { $hostName = 'lsass.exe' } elseif (Test-Same $prog $svchPath) { $hostName = 'svchost.exe' }
'@; New = @'
if (Test-Same $prog $lsassPath) { $hostName = 'lsass.exe' }
'@ },
    @{ Id = 'D45'; What = 'two different ServiceDlls are graded as the first'; Old = @'
        if (([string]$e.DllKeyKind).Length -gt 0 -and -not (Test-SameDll ([string]$e.Dll) ([string]$e.DllKind) ([string]$e.DllKey) ([string]$e.DllKeyKind) $MachineEnv)) {
'@; New = @'
        if ($false) {
'@ },
    @{ Id = 'D46'; What = 'two values for one variable are compared as written'; Old = @'
    $x = Get-AsciiFold ([string](Expand-WithTable $A $Vars).Text).TrimEnd('\')
'@; New = @'
    $x = Get-AsciiFold $A.TrimEnd('\')
'@ },
    @{ Id = 'D47'; What = 'a writable folder on the machine''s search path is not looked for'; Old = @'
        if (-not (Test-AdminFolder $pdt $SystemRoot) -and $pathSafe) { $pathSafe = $false; $pathWhy = $pdt }
'@; New = @'
        if ($false -and $pathSafe) { $pathSafe = $false; $pathWhy = $pdt }
'@ },
    @{ Id = 'D48'; What = 'two ServiceDlls are the same whenever both are present'; Old = @'
    return (Test-Same (Get-AsciiFold (Get-NormalWinPath $x.Trim(' ', "`t", '"'))) (Get-AsciiFold (Get-NormalWinPath $y.Trim(' ', "`t", '"'))))
'@; New = @'
    return $true
'@ },
    @{ Id = 'D49'; What = 'a folder directly under the drive''s root counts as an administrator''s'; Old = @'
    return (Test-AdminOnlyPath (Join-WinPath (Join-WinPath $d 'dz') 'dz') $SystemRoot)
'@; New = @'
    return (Test-AdminOnlyPath $d $SystemRoot)
'@ },
    @{ Id = 'D50'; What = 'a machine search path that was not read counts as safe'; Old = @'
    if (([string]$MachineEnv['path']).Trim(' ', "`t", ';').Length -eq 0) { $pathSafe = $false; $pathWhy = '' }
'@; New = @'
    if ($false) { $pathSafe = $false; $pathWhy = '' }
'@ },
    @{ Id = 'D51'; What = 'two different ServiceDlls are named but neither is graded'; Old = @'
                if ([string]$g.Sev -ne 'OK') { $sv2 = Get-MaxSev $sv2 ([string]$g.Sev); if (-not ([string]$x.Line).Contains(([string]$g.Line).Substring((Get-IndexOf ([string]$g.Line) ' ') + 1))) { $more = $more + ' ' + [string]$g.Line }; if ($f2.Length -eq 0) { $f2 = [string]$g.File } }
'@; New = @'
                if ($false) { $sv2 = Get-MaxSev $sv2 ([string]$g.Sev); if (-not ([string]$x.Line).Contains(([string]$g.Line).Substring((Get-IndexOf ([string]$g.Line) ' ') + 1))) { $more = $more + ' ' + [string]$g.Line }; if ($f2.Length -eq 0) { $f2 = [string]$g.File } }
'@ },
    @{ Id = 'D52'; What = 'a staging or relative folder on the search path counts as an administrator''s'; Old = @'
    if ($d.Contains('%') -or $d -cnotmatch '^[A-Za-z]:\\' -or (Test-StagingText $d)) { return $false }
'@; New = @'
    if ($d.Contains('%')) { return $false }
'@ },
    @{ Id = 'D53'; What = 'two different ServiceDlls replace the service''s own verdict'; Old = @'
            $sv2 = Get-MaxSev 'WARNING' ([string]$x.Sev); $more = ''; $f2 = ''
'@; New = @'
            $sv2 = 'WARNING'; $more = ''; $f2 = ''
'@ },
    @{ Id = 'D54'; What = 'a Windows program named for the search path does not say so'; Old = @'
            if (([string]$Source.SearchPathWhy).Length -gt 0) { $where = " It would be listed as a Windows program, but the machine's search path holds a folder a standard user may be able to write to ($(Get-CleanText ([string]$Source.SearchPathWhy))), and a program that loads a DLL from the search path would load what is placed there." }
'@; New = @'
            if ($false) { $where = '' }
'@ },
    @{ Id = 'D55'; What = 'a line that also names two different ServiceDlls can be deferred'; Old = @'
        if (-not $Elevated -and -not $twoDll -and ([string]$imgCut.Hidden).Length -eq 0 -and [string]$x.Sev -eq 'WARNING' -and ([string]$x.File).Length -gt 0 -and [string]$x.Line -cmatch ', and its signature could not be verified \(') {
'@; New = @'
        if (-not $Elevated -and ([string]$imgCut.Hidden).Length -eq 0 -and [string]$x.Sev -eq 'WARNING' -and ([string]$x.File).Length -gt 0 -and [string]$x.Line -cmatch ', and its signature could not be verified \(') {
'@ },
    @{ Id = 'D56'; What = 'an expired chain is accepted as such'; Old = @'
    return ($null -ne $Status -and $Status -eq 0)
'@; New = @'
    return ($null -ne $Status -and ($Status -eq 0 -or $Status -eq 1))
'@ },
    @{ Id = 'D57'; What = 'any chain status from Windows'' engine is accepted'; Old = @'
    return ($null -ne $Status -and $Status -eq 0)
'@; New = @'
    return $true
'@ },
    @{ Id = 'D58'; What = 'a chain that ends by peer trust is accepted'; Old = @'
    if ($null -eq $Info -or ($Info -band 0x800) -ne 0) { return $false }
'@; New = @'
    if ($null -eq $Info) { return $false }
'@ },
    @{ Id = 'D59'; What = 'a chain may end at any root, pinned or not'; Old = @'
    return (Test-InList (Get-AsciiFold $Thumb) @(foreach ($t in $script:MsRootThumbs) { Get-AsciiFold $t }))
'@; New = @'
    return $true
'@ },
    @{ Id = 'D63'; What = 'Windows'' own failure-command text is cleared whatever kind it is stored as'; Old = @'
            if ((Test-Same $nf ([string]$k[0])) -and (Test-Same $raw ([string]$k[1])) -and (Test-Same $Kind 'String')) {
'@; New = @'
            if ((Test-Same $nf ([string]$k[0])) -and (Test-Same $raw ([string]$k[1]))) {
'@ },
    @{ Id = 'D64'; What = 'Windows'' own failure-command text is cleared on any service'; Old = @'
            if ((Test-Same $nf ([string]$k[0])) -and (Test-Same $raw ([string]$k[1])) -and (Test-Same $Kind 'String')) {
'@; New = @'
            if ((Test-Same $raw ([string]$k[1])) -and (Test-Same $Kind 'String')) {
'@ },
    @{ Id = 'D65'; What = 'Windows'' own failure-command text is matched in any case'; Old = @'
            if ((Test-Same $nf ([string]$k[0])) -and (Test-Same $raw ([string]$k[1])) -and (Test-Same $Kind 'String')) {
'@; New = @'
            if ((Test-Same $nf ([string]$k[0])) -and (Test-Same (Get-AsciiFold $raw) (Get-AsciiFold ([string]$k[1]))) -and (Test-Same $Kind 'String')) {
'@ },
    @{ Id = 'D66'; What = 'a staging command no failure action runs keeps its CRITICAL'; Old = @'
    if (-not $armed -and (Test-Same ([string]$x.Sev) 'CRITICAL')) {
'@; New = @'
    if ($false) {
'@ },
    @{ Id = 'D67'; What = 'a %variable% in a failure command is filled in from this process''s environment'; Old = @'
    } elseif ($raw.Contains('%')) {
'@; New = @'
    } elseif ($false) {
'@ },
    @{ Id = 'D68'; What = 'the failure command is never graded'; Old = @'
        try { $fcg = Get-FailureCommandGrade 
'@; New = @'
        try { $fcg = $null; $null = Get-FailureCommandGrade 
'@ },
    @{ Id = 'D60'; What = 'a run-a-program failure action does not arm the command'; Old = @'
            if ($t -eq 3) { $armed = $true }
'@; New = @'
            if ($t -eq 3) { }
'@ },
    @{ Id = 'D61'; What = 'a failure action of an undocumented kind is taken as harmless'; Old = @'
            else { $armed = $true; $why = " One of its failure actions
'@; New = @'
            else { $armed = $false; $why = " One of its failure actions
'@ },
    @{ Id = 'D62'; What = 'failure actions that could not be read are taken as running nothing'; Old = @'
    } elseif (-not (Test-Same $FaState 'absent')) { $armed = $true;
'@; New = @'
    } elseif (-not (Test-Same $FaState 'absent')) { $armed = $false;
'@ },
    @{ Id = 'D69'; What = 'a failure command is never armed'; Old = @'
    if (-not $armed) {
        $nf = Get-AsciiFold $Name
'@; New = @'
    $armed = $false
    if (-not $armed) {
        $nf = Get-AsciiFold $Name
'@ },
    @{ Id = 'D70'; What = 'the Task Scheduler''s own action kind is harmless on any service'; Old = @'
            elseif ($t -eq 4 -and (Test-Same (Get-AsciiFold $Name) 'schedule')) { }
'@; New = @'
            elseif ($t -eq 4) { }
'@ },
    @{ Id = 'D71'; What = 'a failure-actions state the reader never gives counts as no actions'; Old = @'
    } elseif (-not (Test-Same $FaState 'absent')) { $armed = $true;
'@; New = @'
    } elseif (-not (Test-Same $FaState 'absent') -and -not (Test-Same $FaState '')) { $armed = $true;
'@ },
    @{ Id = 'D72'; What = 'a %variable% in a failure command is never graded as the machine would fill it in'; Old = @'
        if ($y -is [hashtable]) {
            $ms = Get-MaxSev 'WARNING' ([string]$y.Sev)
'@; New = @'
        if ($false) {
            $ms = Get-MaxSev 'WARNING' ([string]$y.Sev)
'@ },
    @{ Id = 'D73'; What = 'a %variable% the machine cannot fill in skips the grading of the rest'; Old = @'
        if ($y -is [hashtable]) {
            $ms = Get-MaxSev 'WARNING' ([string]$y.Sev)
'@; New = @'
        if ($exAll -and $y -is [hashtable]) {
            $ms = Get-MaxSev 'WARNING' ([string]$y.Sev)
'@ },
    @{ Id = 'D74'; What = 'a failure command that could not be read is described as a registry type'; Old = @'
    if (Test-Same $Kind 'Unreadable') {
'@; New = @'
    if ($false) {
'@ },
    @{ Id = 'D75'; What = 'a %variable% the machine does not define is filled in from the auditing account'; Old = @'
    if (-not [bool]$Source.FilledIn) { $x = Expand-StubText $raw }
'@; New = @'
    $x = Expand-StubText $raw
'@ },
    @{ Id = 'D76'; What = 'a % left over is made inert by changing the path, so the disk never names a short folder'; Old = @'
        $exText = [string]$ex.Text
'@; New = @'
        $exText = ([string]$ex.Text).Replace('%', '?')
'@ },
    @{ Id = 'N01'; What = 'a NUL is never where Windows stops reading'; Old = @'
    if ($i -lt 0) { return @{ Cut = $false; Head = $t; Hidden = '' } }
'@; New = @'
    if ($true) { return @{ Cut = $false; Head = $t; Hidden = '' } }
'@ },
    @{ Id = 'N02'; What = 'text hidden after a NUL does not raise the line'; Old = @'
    $ms = Get-MaxSev 'WARNING' ([string]$G.Sev)
    return @{ Sev = $ms; Tier = 'raised'; File = [string]$G.File; Line = ("[$ms] $Lf $say
'@; New = @'
    $ms = [string]$G.Sev
    return @{ Sev = $ms; Tier = 'raised'; File = [string]$G.File; Line = ("[$ms] $Lf $say
'@ },
    @{ Id = 'N03'; What = 'NULs with only spaces or control characters between them count as hiding text'; Old = @'
    if ((Get-CleanText $h).Length -eq 0) { $h = '' }
'@; New = @'
    if ($false) { $h = '' }
'@ },
    @{ Id = 'N04'; What = 'a ServiceDll is read past its first NUL'; Old = @'
    if ($cut.Cut) {
        $g = Get-ServiceDllGrade
'@; New = @'
    if ($false) {
        $g = Get-ServiceDllGrade
'@ },
    @{ Id = 'N05'; What = 'what Windows reads before a NUL is never graded'; Old = @'
        if ($hd.Length -gt 0) { $g = Get-StubGrade
'@; New = @'
        if ($false) { $g = Get-StubGrade
'@ },
    @{ Id = 'N06'; What = 'a line that begins with a NUL reads as nothing'; Old = @'
    if (-not ($G -is [hashtable])) {
        return @{ Sev = 'WARNING'
'@; New = @'
    if (-not ($G -is [hashtable])) {
        return $null
        return @{ Sev = 'WARNING'
'@ },
    @{ Id = 'N07'; What = 'a service''s ImagePath is read past its first NUL by the checks before the grade'; Old = @'
        if ($imgCut.Cut) { $raw = [string]$imgCut.Head }
'@; New = @'
        if ($false) { $raw = [string]$imgCut.Head }
'@ },
    @{ Id = 'N08'; What = 'what an ImagePath hides after a NUL is never said'; Old = @'
        if ($imgCut.Cut) { $x = Get-NulCutGrade
'@; New = @'
        if ($false) { $x = Get-NulCutGrade
'@ },
    @{ Id = 'N09'; What = 'two ServiceDlls are compared past their first NUL'; Old = @'
    $A = [string]$ca.Head; $B = [string]$cb.Head
'@; New = @'
    $A = [string]$A; $B = [string]$B
'@ },
    @{ Id = 'N10'; What = 'a value of only NULs gives no verdict'; Old = @'
        if (([string]$cut.Hidden).Length -eq 0 -and $hd.Length -eq 0) { return @{
'@; New = @'
        if (([string]$cut.Hidden).Length -eq 0 -and $hd.Length -eq 0) { return $null; return @{
'@ },
    @{ Id = 'N11'; What = 'only spaces and line breaks after a NUL count as nothing, not every character that shows as nothing'; Old = @'
    if ((Get-CleanText $h).Length -eq 0) { $h = '' }
'@; New = @'
    if ($h.Trim(' ', "`t", "`r", "`n").Length -eq 0) { $h = '' }
'@ },
    @{ Id = 'N12'; What = 'a service line with text hidden after a NUL can be deferred'; Old = @'
        if (-not $Elevated -and -not $twoDll -and ([string]$imgCut.Hidden).Length -eq 0 -and [string]$x.Sev
'@; New = @'
        if (-not $Elevated -and -not $twoDll -and [string]$x.Sev
'@ },
    @{ Id = 'N13'; What = 'a ServiceDll with hidden text counts as the same DLL as its head'; Old = @'
    if (([string]$ca.Hidden).Length -gt 0 -or ([string]$cb.Hidden).Length -gt 0) { return $false }
'@; New = @'
    if ($false) { return $false }
'@ },
    @{ Id = 'N14'; What = 'a machine environment value hiding text after a NUL says nothing'; Old = @'
    if (-not ($Cut -is [hashtable]) -or -not $Cut.Cut -or ([string]$Cut.Hidden).Length -eq 0) { return '' }
'@; New = @'
    if ($true) { return '' }
'@ },
    @{ Id = 'N15'; What = 'a Windows-folder value hiding text says a service is filled in with it'; Old = @'
    if (Test-Same $Use 'boot') { $fill =
'@; New = @'
    if ($false) { $fill =
'@ }
)
if ($Canary) {
    $Mutations += @{ Id = 'C00'; What = 'a change that weakens nothing (the canary: it must survive, and be reported)'; Old = @'
# PURE. The first word of a command line: a quoted path, or up to the space.
'@; New = @'
# PURE. The first word of a command line: a quoted path or up to the space.
'@ }
}
# `-File ... -Only A,B` hands over ONE string; split it. And a run that
# tested nothing is a failure, never "[OK] each of 0 rules".
$want = @($Only | ForEach-Object { ([string]$_) -split '[,; ]+' } | Where-Object { $_ })
$total = $Mutations.Count
if ($want.Count) { $Mutations = @($Mutations | Where-Object { $want -contains $_.Id }) }
if ($Mutations.Count -eq 0 -or ($want.Count -eq 0 -and $total -lt 150)) {
    Write-Output ("[FAIL] boot_activesetup_mutations: {0} mutation(s) selected of {1} -- nothing, or too little, would be tested" -f $Mutations.Count, $total)
    exit 1
}
if ($AnchorsOnly) {
    $off = New-Object System.Collections.Generic.List[string]
    foreach ($mu in $Mutations) {
        $old = ([string]$mu.Old) -replace "`r`n", "`n"
        $n = ([regex]::Matches($src, [regex]::Escape($old))).Count
        if ($n -ne 1) { $off.Add(("{0} ({1}): its text is in the tool {2} time(s), not once -- the rule was rewritten; rewrite its mutation" -f $mu.Id, $mu.What, $n)) }
        elseif ($old -ceq (([string]$mu.New) -replace "`r`n", "`n")) { $off.Add(("{0} ({1}): it changes nothing" -f $mu.Id, $mu.What)) }
    }
    if ($off.Count) { foreach ($x in $off) { Write-Output "[FAIL] $x" }; exit 1 }
    Write-Output ("[OK] boot_activesetup_mutations: the text of each of {0} mutations is in the tool exactly once (no copy was run)." -f $Mutations.Count)
    exit 0
}
if ($Throttle -lt 1) { $Throttle = [Math]::Max(2, [Environment]::ProcessorCount) }

$exe = (Get-Process -Id $PID).Path
$dir = Join-Path ([IO.Path]::GetTempPath()) ("dz_bas_mut_{0}" -f $PID)
New-Item -ItemType Directory -Path $dir -Force | Out-Null
$bad = New-Object System.Collections.Generic.List[string]
$jobs = New-Object System.Collections.Generic.List[object]
try {
    foreach ($mu in $Mutations) {
        $old = ([string]$mu.Old) -replace "`r`n", "`n"
        $new = ([string]$mu.New) -replace "`r`n", "`n"
        $n = ([regex]::Matches($src, [regex]::Escape($old))).Count
        if ($n -ne 1) { $bad.Add(("{0} ({1}): its text is in the tool {2} time(s), not once -- the rule was rewritten; rewrite its mutation" -f $mu.Id, $mu.What, $n)); continue }
        $f = Join-Path $dir ($mu.Id + '.ps1')
        [IO.File]::WriteAllText($f, $src.Replace($old, $new))
        $jobs.Add(@{ Mu = $mu; File = $f; Out = ($f + '.out'); Err = ($f + '.err') })
    }
    for ($i = 0; $i -lt $jobs.Count; $i += $Throttle) {
        $batch = @($jobs[$i..([Math]::Min($i + $Throttle, $jobs.Count) - 1)])
        foreach ($j in $batch) {
            # -FailFast: a copy is caught or not, and its first failed case
            # answers that (the full self-test, twice, for every copy took
            # 89 minutes of CI for 283 copies). A copy that passes still runs
            # every case, so no verdict changes.
            $j.Proc = Start-Process -FilePath $exe -ArgumentList @('-NoProfile', '-NonInteractive', '-File', ('"' + $j.File + '"'), '-SelfTest', '-FailFast') -RedirectStandardOutput $j.Out -RedirectStandardError $j.Err -PassThru -NoNewWindow
            # Without this the exit code of a finished process cannot be read on Windows.
            $null = $j.Proc.Handle
        }
        foreach ($j in $batch) {
            # A weakened rule must not make the self-test hang either.
            if (-not $j.Proc.WaitForExit(600000)) { try { $j.Proc.Kill() } catch {}; $bad.Add(("{0} ({1}): the weakened copy's self-test did not end within 10 minutes" -f $j.Mu.Id, $j.Mu.What)); continue }
            $j.Proc.WaitForExit()
            $text = ''
            try { $text = [IO.File]::ReadAllText($j.Out) } catch {}
            $fails = @($text -split "`r?`n" | Where-Object { $_ -match '^\[FAIL\] ' })
            # The summary line counts as one; a real kill has a named case too.
            if ($j.Proc.ExitCode -ne 0 -and $fails.Count -ge 2) { Write-Output ("[OK]   {0} {1} -- caught: {2}" -f $j.Mu.Id, $j.Mu.What, ([string]$fails[0]).Substring(0, [Math]::Min(110, ([string]$fails[0]).Length))) }
            else { $bad.Add(("{0} ({1}): the weakened copy still PASSES its self-test (exit {2}, {3} [FAIL] line(s)) -- no case tests this rule" -f $j.Mu.Id, $j.Mu.What, $j.Proc.ExitCode, $fails.Count)) }
        }
    }
} finally {
    Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
}
if ($bad.Count) {
    foreach ($b in $bad) { Write-Output "[FAIL] $b" }
    Write-Output ("[FAIL] {0} of {1} weakened rule(s) went unnoticed by boot_activesetup_check -SelfTest" -f $bad.Count, $Mutations.Count)
    exit 1
}
Write-Output ("[OK] boot_activesetup_mutations: each of {0} rules, weakened, fails the self-test." -f $Mutations.Count)
exit 0
