# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It points this process's USERPROFILE and LOCALAPPDATA at temporary shares
# of a throwaway folder on this computer and at a mapped drive letter,
# changes USERNAME and HOMEPATH for a child, makes and removes those
# shares, and writes small batch files in the runner's temp folder; do not run it on a machine you use. It lives in .github/ so it
# never reaches a USB stick.
#
# What it proves, through each bat's OWN first lines (the bat is run with
# -help, which ends after the profile-folder check):
#   * USERPROFILE or LOCALAPPDATA on a network path or a mapped drive: the
#     bat says so, uses the folder Windows records for the account for the
#     rest of the run, and NOTHING connects to the share that was named
#     (PowerShell's own start with either value connects: the control);
#   * no candidate that is the recorded folder: nothing is audited, the
#     window's own values are left as they were, and nothing connects;
#   * a double quote in a candidate never becomes part of a command;
#   * each answer reaches the report as one WARNING that says that answer,
#     and the ledger as one row that says it too (the bats' own report block,
#     lifted out as written); "ok" reaches neither;
#   * the runner as it is: no line, no change.
# A terminating error ends this body with exit 1 (see lint.yml).
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
$ErrorActionPreference = 'Stop'
. .\.github\ci\lib\expect.ps1

$st = (& powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\tools\profile_guard.ps1 -SelfTest) -join "`n"
if ($LASTEXITCODE -ne 0) { Write-Host $st; throw 'profile_guard -SelfTest failed on Windows PowerShell 5.1' }
$nOk = @($st -split "`n" | Where-Object { $_ -match '^\[OK\]   ' }).Count
Write-Host ("profile_guard self-test on 5.1: $nOk case(s)")
if ($nOk -lt 58) { throw "profile_guard self-test ran only $nOk case(s)" }

$tag = [string]($PID % 100000)
$repo = (Get-Location).Path
$server = 'localhost'
$shareDir = Join-Path $env:ProgramData ('dz_selftest_pg_' + $tag)
$outDir = Join-Path $env:RUNNER_TEMP ('dz_pg_out_' + $tag)
$script:shareAt = 0
$script:shares = New-Object System.Collections.ArrayList
$script:share = ''
$script:unc = ''
$names = @('USERPROFILE', 'LOCALAPPDATA', 'USERNAME', 'HOMEDRIVE', 'HOMEPATH', 'DZ_PROF_STATE')
$keep = @{}
foreach ($n in $names) { $keep[$n] = [Environment]::GetEnvironmentVariable($n, 'Process') }
$realUp = [string]$keep['USERPROFILE']
$realLad = [string]$keep['LOCALAPPDATA']
$letter = ''
foreach ($c in 'R', 'T', 'V', 'W', 'Y') { if (-not (Test-Path -LiteralPath ($c + ':\'))) { $letter = $c; break } }
if (-not $letter) { throw 'no free drive letter among R T V W Y on this runner' }
$gone = ''
foreach ($c in 'Q', 'O', 'N', 'M') { if ($c -ne $letter -and -not (Test-Path -LiteralPath ($c + ':\'))) { $gone = $c; break } }
$mapped = $false

# One share per measurement: a count that is already up cannot rise.
# Touches: smbshare:dz_pg_<tag>_<n>, each removed in finally.
function Use-NextShare {
    $script:shareAt++
    $script:share = 'dz_pg_' + $tag + '_' + $script:shareAt
    New-SmbShare -Name $script:share -Path $shareDir -ErrorAction Stop | Out-Null
    [void]$script:shares.Add($script:share)
    $script:unc = '\\' + $server + '\' + $script:share
}
function Get-ConnCount {
    try { return @(Get-SmbConnection -ErrorAction Stop | Where-Object { [string]$_.ServerName -eq $server -and [string]$_.ShareName -eq $script:share }).Count } catch { Write-Host ('  Get-SmbConnection: ' + $_.Exception.Message); return -1 }
}
# Run a bat with -help in a new cmd, some variables of this process changed
# (a $null value removes the variable), and hand back what it printed, its
# exit code and what the window's own values were afterwards.
function Invoke-Bat {
    param([hashtable]$Vars, [string]$Bat)
    $script:runAt++
    $outF = Join-Path $outDir ('out_' + $script:runAt + '.txt')
    # A small batch file that calls the bat as a person's window would (no
    # delayed expansion switched on), then prints what the window holds.
    $wrapF = Join-Path $outDir ('run_' + $script:runAt + '.cmd')
    $wrap = @('@echo off', ('call "' + (Join-Path $repo $Bat) + '" -help > "' + $outF + '" 2>&1'), 'echo RC=%errorlevel%', 'set USERPROFILE', 'set LOCALAPPDATA', 'set DZ_PROF_STATE', 'exit /b 0')
    [IO.File]::WriteAllText($wrapF, (($wrap -join "`r`n") + "`r`n"), [Text.Encoding]::ASCII)
    foreach ($k in $Vars.Keys) { [Environment]::SetEnvironmentVariable($k, $Vars[$k], 'Process') }
    [Environment]::SetEnvironmentVariable('DZ_PROF_STATE', $null, 'Process')
    $eapWas = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        $after = @(& cmd.exe /d /c ('"' + $wrapF + '"') 2>&1 | ForEach-Object { [string]$_ })
    } finally {
        $ErrorActionPreference = $eapWas
        foreach ($k in $Vars.Keys) { [Environment]::SetEnvironmentVariable($k, $keep[$k], 'Process') }
    }
    $r = @{ Ms = [int]$sw.ElapsedMilliseconds; Out = ''; Rc = ''; Up = ''; Lad = ''; State = ''; Raw = ($after -join ' | ') }
    if (Test-Path -LiteralPath $outF) { $r.Out = ([IO.File]::ReadAllText($outF)) }
    foreach ($l in $after) {
        if ($l.StartsWith('RC=')) { $r.Rc = $l.Substring(3).Trim() }
        elseif ($l.StartsWith('USERPROFILE=')) { $r.Up = $l.Substring(12).Trim() }
        elseif ($l.StartsWith('LOCALAPPDATA=')) { $r.Lad = $l.Substring(13).Trim() }
        elseif ($l.StartsWith('DZ_PROF_STATE=')) { $r.State = $l.Substring(14).Trim() }
    }
    return $r
}
# The report block of a bat, lifted out as written, with a stand-in for
# :dz_finding that records what it was called with.
function Invoke-ProfReport {
    param([string]$Bat, [string]$StateIn, [string]$ToolRoot)
    $all = [IO.File]::ReadAllLines((Join-Path $repo $Bat))
    $from = -1; $to = -1
    for ($i = 0; $i -lt $all.Count; $i++) {
        if ($from -lt 0 -and $all[$i] -ceq 'if "%DZ_PROF_STATE%"=="ok" goto :prof_guard_reported') { $from = $i }
        if ($from -ge 0 -and $all[$i] -ceq ':prof_guard_reported') { $to = $i; break }
    }
    if ($from -lt 0 -or $to -lt 0) { throw "the profile-folder report block was not found in $Bat" }
    $script:runAt++
    $repF = Join-Path $outDir ('rep_' + $script:runAt + '.txt')
    $ledF = $repF + '.ledger'
    $body = @('@echo off', ('set "REPORT=' + $repF + '"'), 'set "PWSH=powershell"', ('set "SCRIPT_DIR=' + $ToolRoot + '"'), ('set "DZ_PROF_STATE=' + $StateIn + '"')) + $all[$from..$to] + @('goto :eof', ':dz_finding', ('>>"' + $ledF + '" echo %*'), 'goto :eof')
    $cmdF = Join-Path $outDir ('rb_' + $script:runAt + '.cmd')
    [IO.File]::WriteAllText($cmdF, (($body -join "`r`n") + "`r`n"), [Text.Encoding]::ASCII)
    $eapWas = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $con = @(& cmd.exe /d /c ('"' + $cmdF + '"') 2>&1 | ForEach-Object { [string]$_ }) -join "`n" } finally { $ErrorActionPreference = $eapWas }
    $repT = ''; $ledT = ''
    if (Test-Path -LiteralPath $repF) { $repT = [IO.File]::ReadAllText($repF) }
    if (Test-Path -LiteralPath $ledF) { $ledT = [IO.File]::ReadAllText($ledF) }
    return @{ Report = $repT; Ledger = $ledT; All = ("report:`n" + $repT + "`nledger:`n" + $ledT + "`nconsole:`n" + $con) }
}
function Show-Head {
    param([string]$Text)
    return ((@($Text -split "`r?`n") | Select-Object -First 14) -join "`n")
}
$script:runAt = 0

try {
    New-Item -ItemType Directory -Path $shareDir -Force | Out-Null
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null

    # ---- the controls: the count can rise, and PowerShell's own start with
    # the value raises it (so "no connection" below is a measurement)
    Use-NextShare
    $nB = Get-ConnCount
    $ctl = Test-Path -LiteralPath $unc
    $nC = Get-ConnCount
    Write-Host ("MEASURED the control (Test-Path on $unc answered $ctl): SMB connections before=$nB after=$nC")
    Expect ($ctl -and $nC -gt $nB) 'the control connects' ("answered=$ctl before=$nB after=$nC")
    foreach ($n in 'USERPROFILE', 'LOCALAPPDATA') {
        Use-NextShare
        $b = Get-ConnCount
        [Environment]::SetEnvironmentVariable($n, $unc, 'Process')
        try { & powershell -NoProfile -NonInteractive -Command 'exit 0' 2>$null | Out-Null } finally { [Environment]::SetEnvironmentVariable($n, $keep[$n], 'Process') }
        $a = Get-ConnCount
        Write-Host ("MEASURED PowerShell's own start with $n on ${unc}: connections before=$b after=$a")
        Expect ($b -ge 0 -and $a -gt $b) "PowerShell's own start with $n on a network path connects to it (what the guard is for)" ("before=$b after=$a")
    }

    foreach ($bat in 'doze_sec.bat', 'doze_sec_noAdmin.bat') {
        # ---- the runner as it is
        $r0 = Invoke-Bat @{} $bat
        Write-Host ("MEASURED $bat -help on the runner as it is: exit $($r0.Rc), $($r0.Ms) ms, state [$($r0.State)], USERPROFILE [$($r0.Up)]")
        Expect ($r0.State -eq 'ok' -and $r0.Up -eq $realUp -and $r0.Lad -eq $realLad -and $r0.Out -notmatch '\[!!\]|\[STOP\]') "${bat}: the runner as it is -- the answer is ok, nothing is changed and nothing is said" ($r0.Raw + "`n" + (Show-Head $r0.Out))
        Expect ($r0.Out -match '-readonly') "${bat}: -help still prints the help" (Show-Head $r0.Out)

        # ---- each variable on a network path
        foreach ($n in 'USERPROFILE', 'LOCALAPPDATA') {
            Use-NextShare
            $b = Get-ConnCount
            $r = Invoke-Bat @{ $n = $unc } $bat
            $a = Get-ConnCount
            Write-Host ("MEASURED $bat -help with $n on ${unc}: exit $($r.Rc), $($r.Ms) ms, state [$($r.State)], USERPROFILE [$($r.Up)], LOCALAPPDATA [$($r.Lad)], connections before=$b after=$a; it printed:`n" + (Show-Head $r.Out))
            Expect ($b -ge 0 -and $a -eq $b) "${bat}: $n on a network path -- nothing connected to the share it named" ("before=$b after=$a")
            Expect ($r.State -eq 'remote' -and $r.Up -eq $realUp -and $r.Lad -eq ($realUp + '\AppData\Local')) "${bat}: $n on a network path -- the rest of the run uses the folder Windows records" $r.Raw
            Expect ($r.Out -match 'is not a plain folder on this PC' -and $r.Out.Contains($unc) -and $r.Out -match 'This run uses that folder' -and $r.Out -notmatch '\[STOP\]') "${bat}: $n on a network path -- the console says what was found, shows the value, and says what the run uses" (Show-Head $r.Out)
            Expect ($r.Rc -eq $r0.Rc -and $r.Out -match '-readonly') "${bat}: $n on a network path -- the run goes on (the help is printed, same exit code as on the runner as it is)" ("exit $($r.Rc) vs $($r0.Rc)")
        }

        # ---- no candidate is the recorded folder: nothing is audited
        Use-NextShare
        $b = Get-ConnCount
        $r = Invoke-Bat @{ USERPROFILE = $unc; USERNAME = 'dz_nobody_here'; HOMEPATH = '\Users\dz_nobody_here' } $bat
        $a = Get-ConnCount
        Write-Host ("MEASURED $bat -help with USERPROFILE on $unc and no candidate that is the recorded folder: exit $($r.Rc), state [$($r.State)], USERPROFILE afterwards [$($r.Up)], connections before=$b after=$a; it printed:`n" + (Show-Head $r.Out))
        Expect ($r.Rc -eq '1' -and $r.Out -match '\[STOP\] Nothing was audited\.' -and $r.Out -match 'WHAT TO DO' -and $r.Out -notmatch '-readonly') "${bat}: no candidate is the recorded profile -- nothing is audited, and the console says what to do" ($r.Raw + "`n" + (Show-Head $r.Out))
        Expect ($b -ge 0 -and $a -eq $b) "${bat}: ...and nothing connected to the share" ("before=$b after=$a")
        Expect ($r.Up -eq $unc -and $r.State -eq '') "${bat}: ...and the window's own value is left as it was (never the stand-in)" $r.Raw

        # ---- no value at all
        $r = Invoke-Bat @{ USERPROFILE = $null } $bat
        Write-Host ("MEASURED $bat -help with USERPROFILE not set: exit $($r.Rc), state [$($r.State)], USERPROFILE afterwards [$($r.Up)]; it printed:`n" + (Show-Head $r.Out))
        Expect ($r.State -eq 'missing' -and $r.Up -eq $realUp -and $r.Out -match 'names a drive or a folder that is not there') "${bat}: USERPROFILE not set -- the recorded folder is used, and it is said" ($r.Raw + "`n" + (Show-Head $r.Out))
    }

    # ---- a mapped drive (the mapping itself connects, so no count here)
    Use-NextShare
    $mo = (& cmd.exe /d /c ('net use ' + $letter + ': ' + $unc + ' /persistent:no 2>&1')) -join ' '
    $mapped = ($LASTEXITCODE -eq 0)
    Expect $mapped 'a drive letter could be mapped on this runner' $mo
    foreach ($bat in 'doze_sec.bat', 'doze_sec_noAdmin.bat') {
        if ($mapped) {
            $r = Invoke-Bat @{ USERPROFILE = ($letter + ':\me') } $bat
            Write-Host ("MEASURED $bat -help with USERPROFILE on mapped drive ${letter}: state [$($r.State)], USERPROFILE afterwards [$($r.Up)]")
            Expect ($r.State -eq 'remote' -and $r.Up -eq $realUp) "${bat}: USERPROFILE on a mapped drive -- cmd alone refuses it, and the recorded folder is used" ($r.Raw + "`n" + (Show-Head $r.Out))
        }
        # ---- a drive letter that is not there is NOT this guard's: nothing
        # can be connected to, and the tools say NOT performed for it themselves
        if ($gone) {
            $r = Invoke-Bat @{ USERPROFILE = ($gone + ':\nothing\me') } $bat
            Write-Host ("MEASURED $bat -help with USERPROFILE on drive ${gone}: (not there): state [$($r.State)], USERPROFILE afterwards [$($r.Up)]")
            Expect ($r.State -eq 'ok' -and $r.Up -eq ($gone + ':\nothing\me')) "${bat}: USERPROFILE on a drive letter that is not there is left alone here (the tools raise it themselves)" $r.Raw
        } else { Write-Host '[ SKIP ] no free drive letter among Q O N M on this runner, so the drive-that-is-not-there case was not exercised.' }
        # ---- a local spelling cmd's own look refuses: a folder written
        # with forward slashes goes to the tool, which answers that nothing
        # needs doing. No WARNING for a value that is on this PC.
        $fwd = $realUp.Replace('\', '/')
        $r = Invoke-Bat @{ USERPROFILE = $fwd } $bat
        Write-Host ("MEASURED $bat -help with USERPROFILE written with forward slashes [$fwd]: exit $($r.Rc), state [$($r.State)], USERPROFILE afterwards [$($r.Up)], LOCALAPPDATA [$($r.Lad)]")
        Expect ($r.State -eq 'ok' -and $r.Up -eq $fwd -and $r.Lad -eq $realLad -and $r.Out -notmatch '\[!!\]|\[STOP\]' -and $r.Out -match '-readonly') "${bat}: a local folder cmd reads as not plain -- the tool answers that nothing needs doing: nothing is changed, nothing is said, the run goes on" ($r.Raw + "`n" + (Show-Head $r.Out))
        # ---- a double quote in a value that is otherwise a drive-letter
        # path: cmd alone must not call it plain (lines further down write
        # the value between quotes)
        $r = Invoke-Bat @{ LOCALAPPDATA = ($realLad + '" & set "DZ_PG_PWNED=1') } $bat
        Write-Host ("MEASURED $bat -help with a double quote in LOCALAPPDATA: exit $($r.Rc), state [$($r.State)], LOCALAPPDATA afterwards [$($r.Lad)]")
        Expect ($r.State -eq 'remote' -and $r.Up -eq $realUp -and $r.Lad -eq ($realUp + '\AppData\Local')) "${bat}: a double quote in LOCALAPPDATA -- cmd does not call it plain, and the recorded folder is used" ($r.Raw + "`n" + (Show-Head $r.Out))
        # ---- a double quote in the candidate that would not be chosen
        Use-NextShare
        $b = Get-ConnCount
        $r = Invoke-Bat @{ USERPROFILE = $unc; HOMEPATH = ('x" & (rem) else set "USERPROFILE=' + $unc) } $bat
        $a = Get-ConnCount
        Write-Host ("MEASURED $bat -help with USERPROFILE on $unc and a double quote in HOMEPATH: exit $($r.Rc), state [$($r.State)], connections before=$b after=$a; it printed:`n" + (Show-Head $r.Out))
        Expect ($r.Rc -eq '1' -and $r.Out -match '\[STOP\] Nothing was audited\.' -and $r.Out -notmatch '-readonly') "${bat}: a double quote in a candidate -- nothing is audited (it never becomes part of a command)" ($r.Raw + "`n" + (Show-Head $r.Out))
        Expect ($b -ge 0 -and $a -eq $b) "${bat}: ...and nothing connected to the share" ("before=$b after=$a")
    }
    # ---- the report block of each bat: printed AND raised, in its own words
    $toolRoot = $repo + '\'
    $says = @{
        'remote'          = @('was not a plain folder on this PC', 'named a network or device location')
        'missing'         = @('named a drive or a folder that is not there', 'named a drive or folder that is not there')
        'DZ_NOPROFGUARD'  = @('NOT performed', 'NOT performed')
        ''                = @('NOT performed', 'NOT performed')
        'something_else'  = @('NOT performed', 'NOT performed')
    }
    foreach ($bat in 'doze_sec.bat', 'doze_sec_noAdmin.bat') {
        $x = Invoke-ProfReport $bat 'ok' $toolRoot
        Expect ($x.Report -eq '' -and $x.Ledger -eq '') "$bat report, ok: no line and no ledger row" $x.All
        foreach ($stIn in @($says.Keys)) {
            $x = Invoke-ProfReport $bat $stIn $toolRoot
            $warn = @($x.Report -split "`n" | Where-Object { $_ -match '\[WARNING\]' })
            $rows = @($x.Ledger -split "`n" | Where-Object { $_.Trim() -ne '' })
            Expect ($warn.Count -eq 1 -and $rows.Count -eq 1 -and $rows[0] -match '^WARNING INIT AUDITGAP "') "$bat report, state [$stIn]: one WARNING line and one ledger row" $x.All
            Expect ((($warn -join ' ').Contains($says[$stIn][0])) -and (($rows -join ' ').Contains($says[$stIn][1]))) "$bat report, state [$stIn]: the line and the row both say that answer" $x.All
        }
        foreach ($stIn in 'remote', 'DZ_NOPROFGUARD') {
            $x = Invoke-ProfReport $bat $stIn ($outDir + '\nothing_here\')
            $rows = @($x.Ledger -split "`n" | Where-Object { $_.Trim() -ne '' })
            Expect ($x.Report -match '\[WARNING\].*NOT performed.*profile_guard\.ps1 is missing' -and $rows.Count -eq 1 -and $rows[0].Contains($says[$stIn][1])) "$bat report, state [$stIn], the tool missing from this copy: said, and one ledger row that says that answer" $x.All
        }
    }

    # ---- MEASURED, not asserted: a double quote after 4000 characters
    # (the control) and after 9000, past cmd's line limit of 8191. Does
    # cmd's own look still see the quote?
    foreach ($len in 4000, 9000) {
        $r = Invoke-Bat @{ LOCALAPPDATA = ('C:\' + ('a' * $len) + '"x') } 'doze_sec.bat'
        Write-Host ("MEASURED doze_sec.bat -help with a double quote after $len characters of LOCALAPPDATA: exit $($r.Rc), state [$($r.State)], LOCALAPPDATA afterwards $($r.Lad.Length) character(s), starts [$($r.Lad.Substring(0, [Math]::Min(40, $r.Lad.Length)))]")
    }

    # ---- the report lines, live
    $rep = (& powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\tools\profile_guard.ps1 -Mode Report -State remote) -join "`n"
    Write-Host ("MEASURED the report lines for 'remote' on this runner:`n" + $rep)
    Expect (@($rep -split "`n" | Where-Object { $_ -match '\[WARNING\]' }).Count -eq 1 -and $rep.Contains('profile folder as: ' + $realUp)) 'the report lines: one WARNING, and the folder Windows records is shown' $rep
} finally {
    $ErrorActionPreference = 'Continue'
    foreach ($n in $keep.Keys) { [Environment]::SetEnvironmentVariable($n, $keep[$n], 'Process') }
    if ($mapped) { & cmd.exe /d /c ('net use ' + $letter + ': /delete /y >nul 2>&1') }
    foreach ($s in @($script:shares)) { Remove-SmbShare -Name $s -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $shareDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $outDir -Recurse -Force -ErrorAction SilentlyContinue
}
Complete-Expectations 'the profile-folder guard states'
