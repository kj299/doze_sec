# lint_local_paths.ps1 -- a signature is checked only on a file this PC holds.
#
# The audit reads paths out of data somebody else can write: a Run value, a
# COM registration, a task's action, the path a process reports for itself,
# an event's field. Checking the signature of such a path OPENS it. A path
# like \\host\share\x.dll -- or one on a mapped drive -- makes the audit
# connect to that computer and offer it the signed-in account's credentials,
# from an elevated process, and breaks -readonly's "no network connections".
# A survey on 2026-12-26 found 21 such places in 19 tools.
#
# Each of those tools now carries Test-LocalFilePath (a pinned copy, see
# lint_shared_copies) and asks it before it opens a path from data. This lint
# keeps a NEW signature check from arriving without it:
#
#   1. A tool that runs Get-AuthenticodeSignature must define
#      Test-LocalFilePath and call it somewhere outside that definition -- or
#      be named in $Exempt below with the reason its paths are not data.
#   2. Get-AuthenticodeSignature is never given -FilePath (or a path with no
#      parameter name): that parameter expands wildcards, so a file named
#      x[1].dll matches no file, or another one. -LiteralPath only.
#
# What it does not do: it does not prove that every open in a tool is behind
# the question -- only that the tool has it and uses it. Test-Path, Get-Item
# and the [IO.File] methods are opened in too many harmless places to list.
# It makes a new signature check visible to a reviewer; it is not a proof.
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\lint_local_paths.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\lint_local_paths.ps1 -SelfTest
# Pure ASCII, Windows PowerShell 5.1 and pwsh.

[CmdletBinding()]
param(
    [switch]$SelfTest,
    [string]$Root = ''
)

$ErrorActionPreference = 'Stop'

# A tool whose signature checks never take a path from data, and why.
$script:Exempt = @{
    'accessibility_backdoor_check.ps1' = 'the six accessibility programs, by their fixed names under the Windows folder'
    'system_dll_sig_check.ps1'         = 'files it lists itself under the Windows folder'
    'system_swap_check.ps1'            = 'programs it lists itself under the Windows folder; a link there is not opened'
    'system_sig_check.ps1'             = 'programs it lists itself under the Windows folder; a link there is not opened'
    'ttp_detect.ps1'                   = 'only a running program whose path begins with the Windows folder; file paths from a feed go through Get-PathDriveKind'
}
# Fewer tools than this with a signature check means the scan read nothing.
$script:Floor = 15

# PURE. The faults of one tool's source. $Name is its file name.
function Get-LocalPathFaults {
    param([string]$Name, [string]$Text)
    $faults = New-Object System.Collections.ArrayList
    $errs = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$null, [ref]$errs)
    if ($errs -and $errs.Count -gt 0) { [void]$faults.Add(('{0}: does not parse, so it was not checked' -f $Name)); return ,@($faults.ToArray()) }
    $cmds = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
    $sigs = @($cmds | Where-Object { [string]$_.GetCommandName() -ieq 'Get-AuthenticodeSignature' })
    foreach ($c in $sigs) {
        $literal = $false
        foreach ($e in @($c.CommandElements)) {
            if ($e -is [System.Management.Automation.Language.CommandParameterAst] -and ([string]$e.ParameterName) -imatch '\Al(i(t(e(r(a(l(p(a(t(h)?)?)?)?)?)?)?)?)?)?\z') { $literal = $true }
            # Bytes already in memory: no path is opened.
            if ($e -is [System.Management.Automation.Language.CommandParameterAst] -and ([string]$e.ParameterName) -ieq 'Content') { $literal = $true }
        }
        if (-not $literal) { [void]$faults.Add(('{0}:{1}: Get-AuthenticodeSignature without -LiteralPath (-FilePath expands wildcards: x[1].dll matches no file, or another one)' -f $Name, $c.Extent.StartLineNumber)) }
    }
    if ($sigs.Count -gt 0 -and -not $script:Exempt.ContainsKey($Name)) {
        $def = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and ([string]$n.Name) -ieq 'Test-LocalFilePath' }, $true))
        if ($def.Count -eq 0) {
            [void]$faults.Add(('{0}: checks a signature but has no Test-LocalFilePath: a path from data could be a network path, and opening it connects to that computer. Copy the pinned helper in and ask it first, or name the tool in $Exempt with the reason its paths are not data' -f $Name))
        } else {
            # Asked by either name: Test-LocalFilePath, or Get-PathLocality (its
            # four-way form) anywhere but inside Test-LocalFilePath itself.
            $used = @($cmds | Where-Object {
                $cn = [string]$_.GetCommandName()
                if ($cn -ieq 'Test-LocalFilePath') { return $true }
                if ($cn -ine 'Get-PathLocality') { return $false }
                $par = $_.Parent
                while ($par -and -not ($par -is [System.Management.Automation.Language.FunctionDefinitionAst])) { $par = $par.Parent }
                return (-not $par -or ([string]$par.Name) -ine 'Test-LocalFilePath')
            })
            if ($used.Count -eq 0) { [void]$faults.Add(('{0}: defines Test-LocalFilePath and never calls it' -f $Name)) }
        }
    }
    return ,@($faults.ToArray())
}

function Test-HasSignatureCheck {
    param([string]$Text)
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$null, [ref]$null)
    return (@($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and ([string]$n.GetCommandName()) -ieq 'Get-AuthenticodeSignature' }, $true)).Count -gt 0)
}

if ($SelfTest) {
    $script:fails = 0
    function T { param([string]$N, [bool]$Ok, [string]$Got) if ($Ok) { "[OK]   $N" } else { "[FAIL] $N -- got: $Got"; $script:fails++ } }
    $helper = 'function Test-LocalFilePath { param([string]$Path) return $true }' + "`n"
    $f = Get-LocalPathFaults 'x.ps1' ('$s = Get-AuthenticodeSignature -LiteralPath $p')
    T 'a signature check in a tool with no Test-LocalFilePath fails' ($f.Count -eq 1 -and $f[0] -match 'has no Test-LocalFilePath') ($f -join ' | ')
    $f = Get-LocalPathFaults 'x.ps1' ($helper + 'if (Test-LocalFilePath $p) { $s = Get-AuthenticodeSignature -SourcePathOrExtension ''.ps1'' -Content $b }')
    T 'bytes judged in memory open no path and need no -LiteralPath' ($f.Count -eq 0) ($f -join ' | ')
    $f = Get-LocalPathFaults 'x.ps1' ($helper + '$s = Get-AuthenticodeSignature -LiteralPath $p')
    T 'the helper defined and never called fails' ($f.Count -eq 1 -and $f[0] -match 'never calls it') ($f -join ' | ')
    $f = Get-LocalPathFaults 'x.ps1' ($helper + 'if (Test-LocalFilePath $p) { $s = Get-AuthenticodeSignature -LiteralPath $p }')
    T 'the helper defined and asked passes' ($f.Count -eq 0) ($f -join ' | ')
    $both = 'function Get-PathLocality { param([string]$Path) return ''local'' }' + "`n" + 'function Test-LocalFilePath { param([string]$Path) return ((Get-PathLocality $Path) -ceq ''local'') }' + "`n"
    $f = Get-LocalPathFaults 'x.ps1' ($both + '$s = Get-AuthenticodeSignature -LiteralPath $p')
    T 'the call inside Test-LocalFilePath itself does not count as asking' ($f.Count -eq 1 -and $f[0] -match 'never calls it') ($f -join ' | ')
    $f = Get-LocalPathFaults 'x.ps1' ($both + 'if ((Get-PathLocality $p) -ceq ''local'') { $s = Get-AuthenticodeSignature -LiteralPath $p }')
    T 'asking through Get-PathLocality passes' ($f.Count -eq 0) ($f -join ' | ')
    $f = Get-LocalPathFaults 'x.ps1' ($helper + 'if (Test-LocalFilePath $p) { $s = Get-AuthenticodeSignature -FilePath $p }')
    T '-FilePath fails even behind the question' ($f.Count -eq 1 -and $f[0] -match 'without -LiteralPath') ($f -join ' | ')
    $f = Get-LocalPathFaults 'x.ps1' ($helper + 'if (Test-LocalFilePath $p) { $s = Get-AuthenticodeSignature $p }')
    T 'a path with no parameter name fails' ($f.Count -eq 1 -and $f[0] -match 'without -LiteralPath') ($f -join ' | ')
    $f = Get-LocalPathFaults 'x.ps1' ($helper + 'if (Test-LocalFilePath $p) { $s = Get-AuthenticodeSignature -Literal $p -EA Stop }')
    T 'an abbreviated -Literal counts as -LiteralPath' ($f.Count -eq 0) ($f -join ' | ')
    $f = Get-LocalPathFaults 'system_dll_sig_check.ps1' ('$s = Get-AuthenticodeSignature -LiteralPath $it.FullName')
    T 'a tool on the exemption list needs no helper' ($f.Count -eq 0) ($f -join ' | ')
    $f = Get-LocalPathFaults 'system_dll_sig_check.ps1' ('$s = Get-AuthenticodeSignature -FilePath $it.FullName')
    T 'an exempt tool still may not use -FilePath' ($f.Count -eq 1) ($f -join ' | ')
    $f = Get-LocalPathFaults 'x.ps1' ('# Get-AuthenticodeSignature -FilePath $p' + "`n" + '$t = "Get-AuthenticodeSignature -FilePath $p"')
    T 'the words in a comment or a string are not a signature check' ($f.Count -eq 0) ($f -join ' | ')
    $f = Get-LocalPathFaults 'x.ps1' ('$probe = { param($p) Get-AuthenticodeSignature -LiteralPath $p }')
    T 'a signature check inside a script block is seen' ($f.Count -eq 1) ($f -join ' | ')
    $f = Get-LocalPathFaults 'x.ps1' ('if (')
    T 'a tool that does not parse is a fault, not a pass' ($f.Count -eq 1 -and $f[0] -match 'does not parse') ($f -join ' | ')
    T 'every exemption carries a reason' (@($script:Exempt.Keys | Where-Object { ([string]$script:Exempt[$_]).Length -lt 20 }).Count -eq 0) ''
    if ($script:fails -gt 0) { "[FAIL] $($script:fails) lint_local_paths self-test expectation(s) unmet"; exit 1 }
    '[OK] lint_local_paths self-test: a signature check with no local-drive question fails, the wildcard parameter fails, and words in comments and strings do not.'
    exit 0
}

if (-not $Root) { $Root = (Split-Path -Parent (Split-Path -Parent $PSCommandPath)) }
$toolDir = Join-Path $Root 'tools'
$files = @(Get-ChildItem -LiteralPath $toolDir -Filter '*.ps1' -File | Sort-Object Name)
$all = New-Object System.Collections.ArrayList
$withSig = 0
$seenExempt = @{}
foreach ($file in $files) {
    $text = [IO.File]::ReadAllText($file.FullName)
    if (Test-HasSignatureCheck $text) { $withSig++; if ($script:Exempt.ContainsKey($file.Name)) { $seenExempt[$file.Name] = 1 } }
    $faults = Get-LocalPathFaults $file.Name $text
    foreach ($x in $faults) { [void]$all.Add($x) }
}
foreach ($k in @($script:Exempt.Keys)) {
    if (-not $seenExempt.ContainsKey($k)) { [void]$all.Add(('{0}: is on the exemption list but checks no signature (or is gone): remove the entry' -f $k)) }
}
if ($withSig -lt $script:Floor) { [void]$all.Add(('only {0} tool(s) with a signature check were found (floor {1}): the scan is reading nothing, or checks were removed on purpose and the floor must be lowered on purpose' -f $withSig, $script:Floor)) }
if ($all.Count -gt 0) {
    foreach ($x in $all) { '[FAIL] ' + $x }
    "[FAIL] lint_local_paths: $($all.Count) fault(s)"
    exit 1
}
"[OK] lint_local_paths: $withSig tool(s) check a signature; each asks Test-LocalFilePath first or is exempt with a reason ($(@($script:Exempt.Keys).Count)), and none uses the wildcard parameter."
exit 0
