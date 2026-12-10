# lint_ps_traps.ps1 -- three PowerShell shapes that parse, run, and quietly do
# something other than what the line says. Each one shipped in this repo and
# was found by a retrospective (2026-11-28), not by any gate.
#
# 1. comma-return -- a function that returns its list behind a leading comma
#    (`return ,$list`, so an empty or one-item list survives assignment) hands
#    a PIPE one object: the whole list. Piped into a filter, or wrapped in
#    @(), it is one item however long the list is.
#      make_usb_stick -Iso:  @(Get-StoreManifests $store | Where-Object {...})
#      retired NOTHING once the laptop's store held two manifests, so an old
#      image put back went on being vouched for by its own manifest; and
#      @(Get-StoreManifests $rbStore).Count -eq 1 was a self-test assertion
#      that was always true. Assign the result first, then filter or count.
#    Flagged: a call, in the same file, to a function that comma-returns,
#    when the call is not the last stage of a pipeline or sits inside @().
#    A deliberate demonstration carries `# lint_ps_traps: allow comma-return`
#    on the line of the call.
#
# 2. plus-list -- in an array literal the comma binds BEFORE +, so
#      @('#1', '# Captured: ' + (Get-Date), '#3')
#    is ('#1', '# Captured: ') + ((Get-Date), '#3'): the label and the value
#    on two lines (baseline_diff wrote every saved baseline's header that
#    way). An Active Setup self-test table held 33 rows of the same shape that
#    tested nothing. Flagged: a + whose left or right side is a bare array
#    literal. Parenthesise the sum, or the list.
#
# 3. param-collision -- PowerShell names ignore case, so $script:elevated IS
#    the script's [int]$Elevated parameter. boot_activesetup_check stored the
#    token's state there: -1 ("ask the token") became 0 before the token was
#    asked, and every elevated audit deferred a refused folder instead of
#    raising it. CI passed because its step always passed -Elevated.
#    Flagged: at script scope (or through $script:), a write to a variable
#    named like one of the script's own [switch], [int] or [bool] parameters
#    whose value is EVIDENTLY another kind -- a comparison or $true is a bool,
#    a quoted string a string, a number an int; a call or a variable says
#    nothing, and is left alone (so `$Throttle = [Math]::Max(...)` is fine);
#    and a script-scope foreach loop variable named like any parameter (the
#    loop leaves the parameter holding its last item).
#
# NOT caught (measured by the review of 2026-12-10; none is in the tree): a
# comma-return written `return (,$x)` or `Write-Output -NoEnumerate`, a call
# inside @(if/foreach { ... }), a parameter written from a ForEach-Object or
# dot-sourced block, and a write that turns a [string]/[string[]] parameter
# into something else (the $Roots case in CLAUDE.md). A green run means these
# three shapes, as written above, are absent -- not that the class is.
#
# A file that cannot be parsed is declared, never skipped.
# Read-only. Windows PowerShell 5.1 compatible; runs under pwsh on CI.

[CmdletBinding()]
param(
    [string]$Root = '',
    [switch]$SelfTest
)
# Derived here, not as the param() default: under powershell -File,
# Windows PowerShell 5.1 leaves $PSScriptRoot and $PSCommandPath empty while
# param() is evaluated (lint_ps51_portability rule 5).
if (-not $Root) { $Root = (Split-Path -Parent $PSScriptRoot) }

$ErrorActionPreference = 'Stop'
$script:Allow = 'lint_ps_traps: allow comma-return'

function New-Defect {
    param([string]$File, [int]$Line, [string]$Rule, [string]$Detail)
    return New-Object PSObject -Property @{ File = $File; Line = $Line; Rule = $Rule; Detail = $Detail }
}

function Get-OwnScriptBlock {
    # The nearest enclosing script block: a function's body, a { } block, or
    # the file itself.
    param($Node)
    $p = $Node.Parent
    while ($null -ne $p -and -not ($p -is [System.Management.Automation.Language.ScriptBlockAst])) { $p = $p.Parent }
    return $p
}

function Get-BareName {
    # A variable's name without its scope prefix ($script:x -> x).
    # (VariablePath.UnqualifiedPath reads empty here, so it is not used.)
    param($VariablePath)
    return ([string]$VariablePath.UserPath -replace '^(?i)(global|script|local|private):', '').ToLowerInvariant()
}

function Test-CommaLiteral {
    param($Node)
    return ($Node -is [System.Management.Automation.Language.ArrayLiteralAst]) -and $Node.Elements.Count -eq 1 -and $Node.Extent.Text.TrimStart().StartsWith(',')
}

function Get-ValueKind {
    # The kind of value an expression evidently is: 'bool', 'int', 'string',
    # 'other' (null, a list, a table, a block), or '' when the syntax does
    # not say (a call, a variable) -- those are never flagged.
    param($E)
    while ($E -is [System.Management.Automation.Language.ParenExpressionAst]) {
        $pl = $E.Pipeline
        if (($pl -is [System.Management.Automation.Language.PipelineAst]) -and $pl.PipelineElements.Count -eq 1 -and ($pl.PipelineElements[0] -is [System.Management.Automation.Language.CommandExpressionAst])) { $E = $pl.PipelineElements[0].Expression }
        else { return '' }
    }
    if ($E -is [System.Management.Automation.Language.ConvertExpressionAst]) {
        $tn = $E.Type.TypeName.Name.ToLowerInvariant()
        if (@('bool', 'boolean', 'system.boolean', 'switch', 'system.management.automation.switchparameter') -contains $tn) { return 'bool' }
        if (@('int', 'int32', 'system.int32', 'long', 'int64', 'system.int64') -contains $tn) { return 'int' }
        if (@('string', 'system.string') -contains $tn) { return 'string' }
        return ''
    }
    if ($E -is [System.Management.Automation.Language.BinaryExpressionAst]) {
        $op = $E.Operator.ToString()
        if ($op -match '^(I|C)?(Equals|Ieq|Ceq|Ne|Ine|Cne|Gt|Igt|Cgt|Ge|Ige|Cge|Lt|Ilt|Clt|Le|Ile|Cle|Like|Ilike|Clike|NotLike|Inotlike|Cnotlike|Match|Imatch|Cmatch|NotMatch|Inotmatch|Cnotmatch|Contains|Icontains|Ccontains|NotContains|Inotcontains|Cnotcontains|In|Iin|Cin|NotIn|Inotin|Cnotin|And|Or|Xor|Is|IsNot)$') { return 'bool' }
        return ''
    }
    if (($E -is [System.Management.Automation.Language.UnaryExpressionAst]) -and ($E.TokenKind -eq [System.Management.Automation.Language.TokenKind]::Not -or $E.TokenKind -eq [System.Management.Automation.Language.TokenKind]::Exclaim)) { return 'bool' }
    if (($E -is [System.Management.Automation.Language.UnaryExpressionAst]) -and $E.TokenKind -eq [System.Management.Automation.Language.TokenKind]::Minus -and ($E.Child -is [System.Management.Automation.Language.ConstantExpressionAst])) { $E = $E.Child }
    if ($E -is [System.Management.Automation.Language.VariableExpressionAst]) {
        $vn = $E.VariablePath.UserPath.ToLowerInvariant()
        if ($vn -eq 'true' -or $vn -eq 'false') { return 'bool' }
        if ($vn -eq 'null') { return 'other' }
        return ''
    }
    if (($E -is [System.Management.Automation.Language.StringConstantExpressionAst]) -or ($E -is [System.Management.Automation.Language.ExpandableStringExpressionAst])) { return 'string' }
    if ($E -is [System.Management.Automation.Language.ConstantExpressionAst]) {
        if (($E.Value -is [int]) -or ($E.Value -is [long])) { return 'int' }
        return 'other'
    }
    if (($E -is [System.Management.Automation.Language.HashtableAst]) -or ($E -is [System.Management.Automation.Language.ArrayLiteralAst]) -or ($E -is [System.Management.Automation.Language.ArrayExpressionAst]) -or ($E -is [System.Management.Automation.Language.ScriptBlockExpressionAst])) { return 'other' }
    return ''
}

function Get-CommaReturnNames {
    # Functions in this file that output a list behind a leading comma, by
    # `return ,$x` or as a statement of their own body.
    param($Ast)
    $names = New-Object System.Collections.Generic.List[string]
    foreach ($fd in @($Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))) {
        $body = $fd.Body
        $hits = @($body.FindAll({
            param($n)
            (Test-CommaLiteral $n) -and
            ($n.Parent -is [System.Management.Automation.Language.CommandExpressionAst]) -and
            ($n.Parent.Parent -is [System.Management.Automation.Language.PipelineAst]) -and
            ($n.Parent.Parent.PipelineElements.Count -eq 1) -and
            (($n.Parent.Parent.Parent -is [System.Management.Automation.Language.ReturnStatementAst]) -or
             ($n.Parent.Parent.Parent -is [System.Management.Automation.Language.NamedBlockAst]) -or
             ($n.Parent.Parent.Parent -is [System.Management.Automation.Language.StatementBlockAst]))
        }, $true) | Where-Object { [object]::ReferenceEquals((Get-OwnScriptBlock $_), $body) })
        if ($hits.Count -gt 0 -and -not ($names -contains $fd.Name)) { $names.Add($fd.Name) }
    }
    return ,$names.ToArray()
}

function Get-TrapDefects {
    # Emits one object per defect: File, Line, Rule, Detail.
    param([string]$Path)
    $text = [IO.File]::ReadAllText($Path)
    $lines = $text -split "`n"
    $errs = $null; $tok = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tok, [ref]$errs)
    if ($errs -and $errs.Count -gt 0) {
        New-Defect $Path $errs[0].Extent.StartLineNumber 'unparseable' ('cannot be parsed, so it could not be checked: ' + $errs[0].Message)
        return
    }

    # --- 1. comma-return -----------------------------------------------------
    $comma = Get-CommaReturnNames $ast
    if ($comma.Count -gt 0) {
        foreach ($c in @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))) {
            $name = $c.GetCommandName()
            if (-not $name) { continue }
            $hit = $false
            foreach ($f in $comma) { if ([string]::Equals($f, $name, [StringComparison]::OrdinalIgnoreCase)) { $hit = $true } }
            if (-not $hit) { continue }
            $pipe = $c.Parent
            if (-not ($pipe -is [System.Management.Automation.Language.PipelineAst])) { continue }
            $how = ''
            $els = $pipe.PipelineElements
            if ($els.Count -gt 1 -and -not [object]::ReferenceEquals($els[$els.Count - 1], $c)) { $how = 'piped' }
            elseif (($pipe.Parent -is [System.Management.Automation.Language.StatementBlockAst]) -and ($pipe.Parent.Parent -is [System.Management.Automation.Language.ArrayExpressionAst])) { $how = 'inside @()' }
            if (-not $how) { continue }
            $ln = $c.Extent.StartLineNumber
            if ($lines[$ln - 1].IndexOf($script:Allow, [StringComparison]::Ordinal) -ge 0) { continue }
            New-Defect $Path $ln 'comma-return' ($name + ' returns its list behind a leading comma, so ' + $how + ' it is ONE object, however many items the list holds. Assign the result first ($x = ' + $name + ' ...), then filter or count $x.')
        }
    }

    # --- 2. plus-list --------------------------------------------------------
    foreach ($b in @($ast.FindAll({
        param($n)
        ($n -is [System.Management.Automation.Language.BinaryExpressionAst]) -and
        ($n.Operator -eq [System.Management.Automation.Language.TokenKind]::Plus) -and
        (($n.Left -is [System.Management.Automation.Language.ArrayLiteralAst]) -or ($n.Right -is [System.Management.Automation.Language.ArrayLiteralAst]))
    }, $true))) {
        $t = $b.Extent.Text -replace '\s+', ' '
        if ($t.Length -gt 90) { $t = $t.Substring(0, 87) + '...' }
        New-Defect $Path $b.Extent.StartLineNumber 'plus-list' ('the comma binds before +, so this adds two LISTS: ' + $t + ' -- parenthesise the sum, or the list.')
    }

    # --- 3. param-collision --------------------------------------------------
    $pb = $ast.ParamBlock
    if ($null -ne $pb) {
        $kinds = @{}
        $all = @{}
        foreach ($p in $pb.Parameters) {
            $pn = $p.Name.VariablePath.UserPath
            $all[$pn.ToLowerInvariant()] = $pn
            $st = $p.StaticType.FullName
            if ($st -eq 'System.Management.Automation.SwitchParameter' -or $st -eq 'System.Boolean') { $kinds[$pn.ToLowerInvariant()] = 'bool' }
            elseif ($st -eq 'System.Int32' -or $st -eq 'System.Int64') { $kinds[$pn.ToLowerInvariant()] = 'int' }
        }
        foreach ($a in @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true))) {
            $left = $a.Left
            while ($left -is [System.Management.Automation.Language.AttributedExpressionAst]) { $left = $left.Child }
            if (-not ($left -is [System.Management.Automation.Language.VariableExpressionAst])) { continue }
            $vp = $left.VariablePath
            $key = Get-BareName $vp
            if (-not $kinds.ContainsKey($key)) { continue }
            $atScript = $vp.IsScript -or ([object]::ReferenceEquals((Get-OwnScriptBlock $a), $ast) -and -not ($vp.IsGlobal -or $vp.IsPrivate))
            if (-not $atScript) { continue }
            $kind = $kinds[$key]
            $got = ''
            if ($a.Right -is [System.Management.Automation.Language.CommandExpressionAst]) { $got = Get-ValueKind $a.Right.Expression }
            if (-not $got -or $got -eq $kind) { continue }
            $what = $left.Extent.Text
            New-Defect $Path $a.Extent.StartLineNumber 'param-collision' ($what + ' IS this script''s parameter $' + $all[$key] + ' (names ignore case), an ' + $kind + ', and it is given a ' + $got + '. Name the state something else.')
        }
        foreach ($fe in @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ForEachStatementAst] }, $true))) {
            $key = Get-BareName $fe.Variable.VariablePath
            if (-not $all.ContainsKey($key)) { continue }
            if (-not ($fe.Variable.VariablePath.IsScript -or [object]::ReferenceEquals((Get-OwnScriptBlock $fe), $ast))) { continue }
            New-Defect $Path $fe.Extent.StartLineNumber 'param-collision' ('the loop variable ' + $fe.Variable.Extent.Text + ' IS this script''s parameter $' + $all[$key] + ' (names ignore case): after the loop the parameter holds the last item. Name the loop variable something else.')
        }
    }
}

if ($SelfTest) {
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('dz_pstraps_{0}' -f $PID)
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    $script:fail = 0
    function T { param([string]$Name, [bool]$Ok, [string]$Detail)
        if ($Ok) { "[OK]   $Name" } else { $script:fail++; "[FAIL] $Name" + $(if ($Detail) { ": $Detail" }) } }
    function W { param([string]$Name, [string[]]$Body)
        $p = Join-Path $tmp $Name
        [IO.File]::WriteAllText($p, (($Body -join "`r`n") + "`r`n"))
        $p }
    # Returned behind a comma so ONE defect stays a list: on Windows
    # PowerShell 5.1 a lone PSCustomObject has no .Count and no [0] (pwsh 7
    # gives it both), so every one-defect case below failed on 5.1 and passed
    # on Linux -- and #323 was merged with that job red (2026-12-10).
    function D { param([string]$Path) ,@(Get-TrapDefects -Path $Path) }
    function Show { param([object[]]$Defects) (@($Defects | ForEach-Object { [string]$_.Line + ':' + $_.Rule }) -join ', ') }
    $fn = 'function Get-L { param($S) $o = New-Object System.Collections.Generic.List[object]; foreach ($x in $S) { $o.Add($x) }; return ,$o.ToArray() }'

    # --- 1. comma-return ---
    $d = D (W 'c1.ps1' @($fn, '$r = @(Get-L @(1, 2) | Where-Object { $_ })'))
    T 'a comma-returning function piped into a filter is a defect (the make_usb_stick -Iso shape)' ($d.Count -eq 1 -and $d[0].Rule -eq 'comma-return' -and $d[0].Line -eq 2) (Show $d)
    $d = D (W 'c2.ps1' @($fn, 'if (@(Get-L @(1, 2)).Count -eq 1) { }'))
    T 'a comma-returning function inside @() is a defect (the vacuous .Count -eq 1)' ($d.Count -eq 1 -and $d[0].Rule -eq 'comma-return') (Show $d)
    $d = D (W 'c3.ps1' @('function Get-M { param($S) ,@($S) }', 'Get-M 1 | ForEach-Object { $_ }'))
    T 'a comma as the last statement of the body is a comma-return too' ($d.Count -eq 1 -and $d[0].Rule -eq 'comma-return') (Show $d)
    $d = D (W 'c4.ps1' @($fn, '$a = Get-L @(1, 2)', '$b = @($a | Where-Object { $_ })', 'Write-Output (Get-L 1).Count', 'foreach ($i in (Get-L 1)) { }', 'Use-It -List (Get-L 1)', '$n = (Get-L 1, 2).Count', '$z = 1 | Get-L'))
    T 'assigned first, passed as an argument, in parentheses, or as the LAST stage is not a defect' ($d.Count -eq 0) (Show $d)
    $d = D (W 'c4b.ps1' @($fn, '$z = Get-L 1 | Out-String'))
    T 'the head of ANY pipe is a defect, a formatter too: what arrives is one object' ($d.Count -eq 1) (Show $d)
    $d = D (W 'c5.ps1' @('function Get-N { param($S) $S | ForEach-Object { ,$_ } }', '$r = @(Get-N 1 | Where-Object { $_ })', 'function Get-P { $x = @(); $x += ,@(1, 2); return $x }', '$q = @(Get-P)'))
    T 'a comma inside a nested block, and the $x += ,@(...) append idiom, do not make a comma-return' ($d.Count -eq 0) (Show $d)
    $d = D (W 'c6.ps1' @($fn, '$r = @(Get-L 1).Count  # lint_ps_traps: allow comma-return'))
    T 'a call carrying the allow comment is not a defect' ($d.Count -eq 0) (Show $d)
    $d = D (W 'c7.ps1' @('$r = @(Get-L 1 | Where-Object { $_ })'))
    T 'a function of that name in ANOTHER file is not this file''s' ($d.Count -eq 0) (Show $d)

    # --- 2. plus-list ---
    $d = D (W 'p1.ps1' @('$h = @(', '    ''# a'',', '    ''# Captured: '' + (Get-Date),', '    ''# c''', ')'))
    T 'a sum inside an array literal is a defect (the baseline header)' ($d.Count -eq 1 -and $d[0].Rule -eq 'plus-list' -and $d[0].Line -eq 2) (Show $d)
    $d = D (W 'p2.ps1' @('$rows = $pre + ''x'', ''y'''))
    T 'a value plus a bare list is a defect (the table rows that tested nothing)' ($d.Count -eq 1 -and $d[0].Rule -eq 'plus-list') (Show $d)
    $d = D (W 'p3.ps1' @('$h = @(''# a'', (''# Captured: '' + (Get-Date)), ''# c'')', '$l = $pre + (''x'', ''y'')', '$m = @(''a'') + @(''b'')', '$s = ''{0} {1}'' -f $a, $b', '$t = 1 + 2', 'Write-Output (''a'' + $b), ''c'''))
    T 'a parenthesised sum or list, @() + @(), -f lists and plain sums are not defects' ($d.Count -eq 0) (Show $d)

    # --- 3. param-collision ---
    $d = D (W 'k1.ps1' @('param([int]$Elevated = -1)', '$script:elevated = ($Elevated -gt 0)'))
    T 'a bool written into an [int] parameter through $script: is a defect (boot_activesetup_check)' ($d.Count -eq 1 -and $d[0].Rule -eq 'param-collision' -and $d[0].Line -eq 2) (Show $d)
    $d = D (W 'k2.ps1' @('param([int]$Elevated = -1, [switch]$Quiet)', 'if ($x) { $elevated = $true }', 'function F { $script:Quiet = ''yes'' }'))
    T 'at script scope a differently-cased name is the parameter, and $script: reaches it from a function' ($d.Count -eq 2) (Show $d)
    $d = D (W 'k3.ps1' @('param([int]$Elevated = -1, [switch]$Quiet, [bool]$B)', '$Elevated = 0', '$Elevated = -1', '$Elevated = [int]$x', '$Quiet = $true', '$B = [bool]$y', 'function F { $elevated = ''local'' }', '$tokenElevated = $true', '$Other = ''x''', 'if ($Elevated -lt 1) { $Elevated = [Math]::Max(2, $n) }', '$Quiet = ($x -eq 1)', '$Elevated = $count'))
    T 'a number, or a value the syntax cannot type (a call, a variable), into [int]; a comparison or $true into a switch; a function''s own local; another name: none is a defect' ($d.Count -eq 0) (Show $d)
    $d = D (W 'k4.ps1' @('param([string[]]$Roots)', 'foreach ($roots in $Roots) { }', 'function F { foreach ($roots in 1) { } }'))
    T 'a script-scope loop variable named like a parameter is a defect; one inside a function is not' ($d.Count -eq 1 -and $d[0].Rule -eq 'param-collision' -and $d[0].Line -eq 2) (Show $d)

    # --- declared, never skipped ---
    $d = D (W 'u.ps1' @('function f { if ($x) {'))
    T 'an unparseable file is reported, not silently skipped' ($d.Count -ge 1 -and $d[0].Rule -eq 'unparseable') (Show $d)

    Remove-Item $tmp -Recurse -Force -EA SilentlyContinue
    if ($script:fail -gt 0) { "[FAIL] $script:fail lint_ps_traps self-test expectation(s) unmet"; exit 1 }
    '[OK] lint_ps_traps self-test: each trap is caught in the shape that shipped, and the correct forms beside it are not.'
    exit 0
}

# -Force: on Linux a dot-folder is hidden, and .github\ci holds CI bodies.
$files = @(Get-ChildItem -Path $Root -Recurse -Include '*.ps1' -File -Force |
           Where-Object { $_.FullName -notmatch '[\\/]\.git[\\/]' } |
           Sort-Object FullName)
if ($files.Count -eq 0) {
    "[FAIL] lint_ps_traps scanned no .ps1 under $Root -- a vacuous pass is not a pass."
    exit 1
}

$defects = @()
foreach ($f in $files) { $defects += @(Get-TrapDefects -Path $f.FullName) }

if ($defects.Count -gt 0) {
    foreach ($d in ($defects | Sort-Object File, Line)) {
        $rel = $d.File
        if ($rel.StartsWith($Root)) { $rel = $rel.Substring($Root.Length).TrimStart([char]0x5C, [char]0x2F) }
        '[FAIL] {0}:{1} [{2}] {3}' -f $rel, $d.Line, $d.Rule, $d.Detail
    }
    ''
    '[FAIL] {0} PowerShell trap(s) in {1} file(s): each parses and runs, and does something other than the line says.' -f $defects.Count, @($defects | Group-Object File).Count
    exit 1
}

'[OK] lint_ps_traps: {0} .ps1 file(s) -- no comma-returned list piped or wrapped in @(), no sum inside an array literal, and no write that turns a [switch]/[int]/[bool] parameter into something else.' -f $files.Count
exit 0
