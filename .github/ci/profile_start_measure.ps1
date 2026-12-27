# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It points this process's USERPROFILE and LOCALAPPDATA at throwaway folders,
# at a temporary share of one, and at the SYSTEM account's profile folder,
# starts PowerShell with them, plants a module in a throwaway folder, and
# maps a drive letter; do not run it on a machine you use. It lives in
# .github/ so it never reaches a USB stick.
#
# WHY: PowerShell's own start connects to a network path named by
# USERPROFILE or LOCALAPPDATA before any line of a tool runs (measured in
# walked_roots_gate). A guard in the batch files has to start PowerShell
# with stand-in values, and what a start does with a stand-in was never
# measured: what it writes there, whether it loads code from there, whether
# it starts at all when it cannot write. This step MEASURES and prints; it
# asserts only its control.
# A terminating error ends this body with exit 1 (see lint.yml).
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
$ErrorActionPreference = 'Stop'
. .\.github\ci\lib\expect.ps1

$tag = [string]($PID % 100000)
$server = 'localhost'
$base = Join-Path $env:RUNNER_TEMP ('dz_psm_' + $tag)
$shareDir = Join-Path $env:ProgramData ('dz_selftest_psm_' + $tag)
$script:shareAt = 0
$script:shares = New-Object System.Collections.ArrayList
$script:share = ''
$script:unc = ''
$keep = @{}
foreach ($n in 'APPDATA', 'LOCALAPPDATA', 'USERPROFILE', 'HOMEDRIVE', 'HOMEPATH') { $keep[$n] = [Environment]::GetEnvironmentVariable($n, 'Process') }
$letter = ''
foreach ($c in 'R', 'T', 'V', 'W', 'Y') { if (-not (Test-Path -LiteralPath ($c + ':\'))) { $letter = $c; break } }
$gone = ''
foreach ($c in 'Q', 'O', 'N', 'M') { if ($c -ne $letter -and -not (Test-Path -LiteralPath ($c + ':\'))) { $gone = $c; break } }
$mapped = $false

function Use-NextShare {
    $script:shareAt++
    $script:share = 'dz_psm_' + $tag + '_' + $script:shareAt
    New-SmbShare -Name $script:share -Path $shareDir -ErrorAction Stop | Out-Null
    [void]$script:shares.Add($script:share)
    $script:unc = '\\' + $server + '\' + $script:share
}
function Get-ConnCount {
    try { return @(Get-SmbConnection -ErrorAction Stop | Where-Object { [string]$_.ServerName -eq $server -and [string]$_.ShareName -eq $script:share }).Count } catch { Write-Host ('  Get-SmbConnection: ' + $_.Exception.Message); return -1 }
}
# Start a child PowerShell with some variables of this process changed, put
# them back, and hand back what it printed and its exit code.
function Start-Child {
    param([hashtable]$Vars, [string]$Command)
    foreach ($k in $Vars.Keys) { [Environment]::SetEnvironmentVariable($k, [string]$Vars[$k], 'Process') }
    $eapWas = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        $text = (& powershell -NoProfile -NonInteractive -Command $Command 2>&1 | ForEach-Object { [string]$_ }) -join "`n"
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $eapWas
        foreach ($k in $Vars.Keys) { [Environment]::SetEnvironmentVariable($k, $keep[$k], 'Process') }
    }
    return @{ Out = $text; Code = $code; Ms = [int]$sw.ElapsedMilliseconds }
}
function Get-Tree {
    param([string]$Dir)
    $all = @(Get-ChildItem -LiteralPath $Dir -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName.Substring($Dir.Length) + $(if ($_.PSIsContainer) { '\' } else { ' (' + $_.Length + ' bytes)' }) })
    if ($all.Count -eq 0) { return '    (nothing)' }
    return (($all | Select-Object -First 40 | ForEach-Object { '    ' + $_ }) -join "`n") + $(if ($all.Count -gt 40) { "`n    ... and " + ($all.Count - 40) + ' more' } else { '' })
}
function New-Empty {
    param([string]$Name)
    $d = Join-Path $base $Name
    New-Item -ItemType Directory -Path $d -Force | Out-Null
    return $d
}
$facts = '$m = [Environment]::GetFolderPath(''MyDocuments'', ''DoNotVerify''); $l = [Environment]::GetFolderPath(''LocalApplicationData'', ''DoNotVerify''); $u = [Environment]::GetFolderPath(''UserProfile'', ''DoNotVerify''); ''HOME='' + $HOME; ''MyDocuments='' + $m; ''LocalApplicationData='' + $l; ''UserProfile(folder)='' + $u; ''PSModulePath='' + $env:PSModulePath'

try {
    New-Item -ItemType Directory -Path $base -Force | Out-Null
    New-Item -ItemType Directory -Path $shareDir -Force | Out-Null

    # ---- control: the count can rise
    Use-NextShare
    $nB = Get-ConnCount
    $ctl = Test-Path -LiteralPath $unc
    $nC = Get-ConnCount
    Write-Host ("MEASURED the control (Test-Path on $unc answered $ctl): SMB connections before=$nB after=$nC")
    Expect ($ctl -and $nC -gt $nB) 'the control connects, so a count of 0 below is a measurement' ("answered=$ctl before=$nB after=$nC")

    # ---- the runner as it is
    $r = Start-Child @{} $facts
    Write-Host ("MEASURED a start on the runner as it is (exit $($r.Code), $($r.Ms) ms):`n" + $r.Out)
    $r = Start-Child @{} 'exit 0'
    Write-Host ("MEASURED a do-nothing start, second time: $($r.Ms) ms")

    # ---- which of the two variables makes the start connect, and does HOME matter
    foreach ($set in @(@('USERPROFILE'), @('LOCALAPPDATA'), @('USERPROFILE', 'LOCALAPPDATA'))) {
        Use-NextShare
        $v = @{}; foreach ($n in $set) { $v[$n] = $script:unc }
        $b = Get-ConnCount
        $r = Start-Child $v $facts
        $a = Get-ConnCount
        Write-Host ("MEASURED a start with " + ($set -join ' and ') + " on ${unc}: connections before=$b after=$a, exit $($r.Code), $($r.Ms) ms; it saw:`n" + $r.Out)
    }

    # ---- a local, empty stand-in for LOCALAPPDATA: what a start leaves there
    $lad = New-Empty 'lad_empty'
    $r = Start-Child @{ LOCALAPPDATA = $lad } 'exit 0'
    Write-Host ("MEASURED a do-nothing start with LOCALAPPDATA on an empty local folder (exit $($r.Code), $($r.Ms) ms) left there:`n" + (Get-Tree $lad))
    $r = Start-Child @{ LOCALAPPDATA = $lad } 'Get-CimInstance Win32_OperatingSystem | Out-Null; Get-SmbShare | Out-Null; Get-ScheduledTask | Select-Object -First 1 | Out-Null; exit 0'
    Write-Host ("MEASURED a start that loads three modules, with LOCALAPPDATA there (exit $($r.Code), $($r.Ms) ms), left:`n" + (Get-Tree $lad))

    # ---- a local, empty stand-in for USERPROFILE: what a start sees and leaves
    $up = New-Empty 'up_empty'
    $r = Start-Child @{ USERPROFILE = $up } $facts
    Write-Host ("MEASURED a start with USERPROFILE on an empty local folder (exit $($r.Code), $($r.Ms) ms) saw:`n" + $r.Out + "`n  and left there:`n" + (Get-Tree $up))

    # ---- does a start load CODE from the stand-in? A module planted where a
    # personal module would be, under the stand-in profile and under what
    # HOMEDRIVE/HOMEPATH name.
    $plant = New-Empty 'up_plant'
    $modDir = Join-Path $plant 'Documents\WindowsPowerShell\Modules\DzPsmProbe'
    New-Item -ItemType Directory -Path $modDir -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $modDir 'DzPsmProbe.psm1') -Value 'function Invoke-DzPsmProbe { ''PLANTED MODULE RAN'' }' -Encoding ASCII
    $profDir = Join-Path $plant 'Documents\WindowsPowerShell'
    Set-Content -LiteralPath (Join-Path $profDir 'profile.ps1') -Value '''PLANTED PROFILE RAN''' -Encoding ASCII
    $ask = 'try { Invoke-DzPsmProbe } catch { ''not found: '' + $_.Exception.GetType().Name }; ''PSModulePath='' + $env:PSModulePath'
    $r = Start-Child @{ USERPROFILE = $plant } $ask
    Write-Host ("MEASURED a planted module under <USERPROFILE>\Documents\WindowsPowerShell\Modules, USERPROFILE alone changed (exit $($r.Code)):`n" + $r.Out)
    $r = Start-Child @{ USERPROFILE = $plant; HOMEDRIVE = $plant.Substring(0, 2); HOMEPATH = $plant.Substring(2) } $ask
    Write-Host ("MEASURED the same with HOMEDRIVE and HOMEPATH changed too (exit $($r.Code)):`n" + $r.Out)

    # ---- a stand-in that is not there, and one that cannot be written
    $nope = Join-Path $base 'lad_not_there'
    $r = Start-Child @{ LOCALAPPDATA = $nope; USERPROFILE = (Join-Path $base 'up_not_there') } 'exit 0'
    Write-Host ("MEASURED a start with both on local folders that are not there: exit $($r.Code), $($r.Ms) ms, printed [" + $r.Out + "]; LOCALAPPDATA folder there afterwards: " + (Test-Path -LiteralPath $nope) + "; USERPROFILE folder there afterwards: " + (Test-Path -LiteralPath (Join-Path $base 'up_not_there')))
    $ro = New-Empty 'lad_readonly'
    & icacls.exe $ro /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)(RX)' '*S-1-5-18:(OI)(CI)(RX)' | Out-Null
    $r = Start-Child @{ LOCALAPPDATA = $ro } 'Get-CimInstance Win32_OperatingSystem | Out-Null; ''ran'''
    Write-Host ("MEASURED a start with LOCALAPPDATA on a local folder nothing may write to: exit $($r.Code), $($r.Ms) ms, printed [" + $r.Out + "]")
    & icacls.exe $ro /reset | Out-Null

    # ---- the SYSTEM account's profile as the stand-in (only administrators
    # can write there)
    $sysProf = Join-Path $env:SystemRoot 'System32\config\systemprofile'
    $sysLad = Join-Path $sysProf 'AppData\Local'
    $since = Get-Date
    $r = Start-Child @{ USERPROFILE = $sysProf; LOCALAPPDATA = $sysLad } ('Get-CimInstance Win32_OperatingSystem | Out-Null; ' + $facts)
    $new = @(Get-ChildItem -LiteralPath $sysProf -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer -and $_.LastWriteTime -ge $since } | ForEach-Object { $_.FullName })
    Write-Host ("MEASURED a start with USERPROFILE and LOCALAPPDATA on the SYSTEM profile (exit $($r.Code), $($r.Ms) ms) saw:`n" + $r.Out + "`n  files written there since: " + $(if ($new.Count) { "`n    " + ($new -join "`n    ") } else { '(none)' }))

    # ---- what cmd can tell by itself, with no PowerShell
    Use-NextShare
    if ($letter) {
        $mo = (& cmd.exe /d /c ('net use ' + $letter + ': ' + $unc + ' /persistent:no 2>&1')) -join ' '
        $mapped = ($LASTEXITCODE -eq 0)
        Write-Host ("MEASURED net use ${letter}: $unc -> exit $LASTEXITCODE $mo")
    }
    $sysLetter = $env:SystemDrive.Substring(0, 1)
    foreach ($d in @($letter, $sysLetter, $gone)) {
        if (-not $d) { continue }
        & cmd.exe /d /c ('net use ' + $d + ': >nul 2>&1')
        $c1 = $LASTEXITCODE
        & cmd.exe /d /c ('if exist ' + $d + ':\ (exit 0) else (exit 1)')
        $c2 = $LASTEXITCODE
        Write-Host ("MEASURED cmd alone, drive ${d}: 'net use ${d}:' exit $c1 ; 'if exist ${d}:\' exit $c2 ; drive type " + [string]([IO.DriveInfo]$d).DriveType)
    }
    $who = (& cmd.exe /d /c 'whoami /user /fo csv /nh 2>&1') -join ' | '
    Write-Host ("MEASURED whoami /user /fo csv /nh: [$who]")
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $pl = (& cmd.exe /d /c ('reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\' + $sid + '" /v ProfileImagePath 2>&1')) -join ' | '
    Write-Host ("MEASURED reg query ProfileList\<this SID> /v ProfileImagePath: [$pl]")
    Write-Host ("MEASURED this process: USERPROFILE=[$env:USERPROFILE] LOCALAPPDATA=[$env:LOCALAPPDATA] USERNAME=[$env:USERNAME] HOMEDRIVE=[$env:HOMEDRIVE] HOMEPATH=[$env:HOMEPATH]")
    $he = (& cmd.exe /d /c 'reg query HKCU\Environment 2>&1') -join ' | '
    Write-Host ("MEASURED reg query HKCU\Environment: [$he]")
    $ve = (& cmd.exe /d /c 'reg query "HKCU\Volatile Environment" 2>&1') -join ' | '
    Write-Host ("MEASURED reg query HKCU\Volatile Environment: [$ve]")
} finally {
    $ErrorActionPreference = 'Continue'
    foreach ($n in $keep.Keys) { [Environment]::SetEnvironmentVariable($n, $keep[$n], 'Process') }
    if ($mapped) { & cmd.exe /d /c ('net use ' + $letter + ': /delete /y >nul 2>&1') }
    foreach ($s in @($script:shares)) { Remove-SmbShare -Name $s -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath (Join-Path $base 'lad_readonly')) { & icacls.exe (Join-Path $base 'lad_readonly') /reset 2>$null | Out-Null }
    Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $shareDir -Recurse -Force -ErrorAction SilentlyContinue
}
Complete-Expectations 'the PowerShell-start measurement'
