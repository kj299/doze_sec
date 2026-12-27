# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It points this process's APPDATA, LOCALAPPDATA, USERPROFILE, ProgramData
# and PUBLIC at this computer's own C$ share, maps a drive letter, and for a
# moment changes this account's roaming-folder setting in the registry; do
# not run it on a machine you use. It lives in .github/ so it never reaches
# a USB stick.
#
# A folder a check walks is named by the environment or by a per-user
# setting. One that is not on this PC is not opened: the check says it was
# NOT performed (a raised gap, never a finding and never an all-clear), and
# no SMB connection to the server it named appears. The control -- asking for
# the same path directly -- makes one.
# A terminating error ends this body with exit 1 (see lint.yml).
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
$ErrorActionPreference = 'Stop'
. .\.github\ci\lib\expect.ps1

$tag = [string]($PID % 100000)
# Its own server name: the steps before this one leave connections to
# 127.0.0.1 and to the computer's name open, and a count already up cannot rise.
$server = 'localhost'
$work = Join-Path $env:ProgramData ('dz_selftest_wr_' + $tag)
$unc = '\\' + $server + '\c$\ProgramData\dz_selftest_wr_' + $tag
$md = Join-Path $env:RUNNER_TEMP ('dz_wr_markers_' + $tag)
$keep = @{}
foreach ($n in 'APPDATA', 'LOCALAPPDATA', 'USERPROFILE', 'ProgramData', 'PUBLIC') { $keep[$n] = [Environment]::GetEnvironmentVariable($n, 'Process') }
$letter = ''
foreach ($c in 'R', 'T', 'V', 'W', 'Y') { if (-not (Test-Path -LiteralPath ($c + ':\'))) { $letter = $c; break } }
if (-not $letter) { throw 'no free drive letter among R T V W Y on this runner' }
$gone = ''
foreach ($c in 'Q', 'O', 'N', 'M') { if ($c -ne $letter -and -not (Test-Path -LiteralPath ($c + ':\'))) { $gone = $c; break } }
$mapped = $false
$shellKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
$shellSet = $false
$shellOld = $null
$shellKind = 'ExpandString'

function Get-ConnCount {
    try { return @(Get-SmbConnection -ErrorAction Stop | Where-Object { [string]$_.ServerName -eq $server }).Count } catch { Write-Host ('  Get-SmbConnection: ' + $_.Exception.Message); return -1 }
}

# Run one tool with some variables of this process changed, then put them back.
function Invoke-WithEnv {
    param([hashtable]$Vars, [string]$Tool, [string[]]$ToolArgs = @())
    foreach ($k in $Vars.Keys) { [Environment]::SetEnvironmentVariable($k, [string]$Vars[$k], 'Process') }
    Get-ChildItem -LiteralPath $md -Force -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    # A line the tool writes to its error stream must come back as text:
    # under 'Stop', 5.1 turns one into a terminating error.
    $eapWas = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $all = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path '.\tools' $Tool)) + $ToolArgs + @('-MarkerDir', $md)
        $text = (& powershell @all 2>&1 | ForEach-Object { [string]$_ }) -join "`n"
    } finally {
        $ErrorActionPreference = $eapWas
        foreach ($k in $Vars.Keys) { [Environment]::SetEnvironmentVariable($k, $keep[$k], 'Process') }
    }
    $marks = @(Get-ChildItem -LiteralPath $md -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    return @{ Out = $text; Marks = $marks }
}

try {
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    New-Item -ItemType Directory -Path $md -Force | Out-Null

    # ---- APPDATA on a network path
    $n0 = Get-ConnCount
    $r = Invoke-WithEnv @{ APPDATA = $unc } 'account_files_check.ps1' @('-Check', 'PsHistory')
    Expect ($r.Out -match '(?m)^\[WARNING\] PowerShell history check NOT performed -- .*APPDATA.*was not opened' -and $r.Out -notmatch 'No PowerShell history saved' -and $r.Marks -contains 'dz_pshist_gap.txt') 'APPDATA on a network path: the history check says NOT performed, raises its gap, and prints no all-clear' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
    $r = Invoke-WithEnv @{ APPDATA = $unc } 'account_files_check.ps1' @('-Check', 'CloudCreds')
    Expect ($r.Out -match '(?m)^\[WARNING\] Cloud CLI credential check NOT performed -- .*APPDATA.*was not opened' -and $r.Out -notmatch '\[OK\]' -and $r.Marks -contains 'dz_cloudcred_gap.txt') 'APPDATA on a network path: the cloud credential check says NOT performed and raises its gap' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
    $r = Invoke-WithEnv @{ APPDATA = $unc } 'browser_extensions.ps1'
    Expect ($r.Out -match 'NOT performed for Firefox: .*APPDATA.*was not opened' -and $r.Marks -contains 'dz_browserext_gap.txt') 'APPDATA on a network path: Firefox is said to be not inventoried, and the gap is raised' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
    $n1 = Get-ConnCount
    Write-Host ("MEASURED APPDATA on $unc, three checks: SMB connections to $server before=$n0 after=$n1")
    Expect ($n0 -ge 0 -and $n1 -eq $n0) 'APPDATA on a network path: no check connected to the server it named' ("before=$n0 after=$n1")

    # ---- USERPROFILE on a network path
    $n0 = Get-ConnCount
    $r = Invoke-WithEnv @{ USERPROFILE = $unc } 'account_files_check.ps1' @('-Check', 'CloudCreds')
    Expect ($r.Out -match '(?m)^\[WARNING\] Cloud CLI credential check NOT performed -- .*USERPROFILE.*was not opened' -and $r.Marks -contains 'dz_cloudcred_gap.txt') 'USERPROFILE on a network path: the cloud credential check says NOT performed' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
    $r = Invoke-WithEnv @{ USERPROFILE = $unc } 'file_walk_check.ps1' @('-Check', 'RansomExt')
    Expect ($r.Out -match '(?m)^\[WARNING\].*NOT performed' -and $r.Out -match 'so it was not opened' -and $r.Marks -contains 'dz_ransom_gap.txt') 'USERPROFILE on a network path: the ransomware-extension walk says the profile was not opened, and raises its gap' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
    $n1 = Get-ConnCount
    Write-Host ("MEASURED USERPROFILE on $unc, two checks: SMB connections before=$n0 after=$n1")
    Expect ($n0 -ge 0 -and $n1 -eq $n0) 'USERPROFILE on a network path: no check connected to the server it named' ("before=$n0 after=$n1")

    # ---- ProgramData and PUBLIC on a network path
    $n0 = Get-ConnCount
    $r = Invoke-WithEnv @{ ProgramData = $unc } 'sshd_check.ps1'
    Write-Host ("MEASURED sshd_check with ProgramData on a network path:`n" + $r.Out + "`nmarkers: " + ($r.Marks -join ','))
    # The keys file is asked for only while the service runs; a runner
    # whose sshd is stopped or absent never reaches it, and says so here.
    $sshdState = ''
    $sf = Join-Path $md 'dz_sshd_state.txt'
    if (Test-Path -LiteralPath $sf) { $sshdState = ([string](Get-Content -LiteralPath $sf -TotalCount 1)).Trim() }
    if ($sshdState -ceq 'sshd=running') { Expect ($r.Out -match 'was not opened') 'ProgramData on a network path: the keys file of a running sshd is not opened' $r.Out }
    else { Write-Host ("[ SKIP ] sshd is not running on this runner (state: [$sshdState]), so its keys file is never asked for and the ProgramData case was not exercised for it.") }
    $r = Invoke-WithEnv @{ ProgramData = $unc; PUBLIC = $unc } 'archive_staging.ps1'
    $notOpened = @([regex]::Matches($r.Out, 'so it was not opened')).Count
    Write-Host ("MEASURED archive_staging with ProgramData and PUBLIC on a network path: 'not opened' said $notOpened time(s); markers: " + ($r.Marks -join ','))
    Expect ($notOpened -ge 1 -and $r.Out -match '(?m)^\s*\[WARNING\] Staging folder .* was not searched -- archives there were NOT checked' -and $r.Out -match [regex]::Escape($unc) -and $r.Marks -contains 'dz_archstage_gap.txt') 'ProgramData and PUBLIC on a network path: the archive search lists the folder as not searched, with the reason, and raises its gap' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
    $n1 = Get-ConnCount
    Write-Host ("MEASURED ProgramData/PUBLIC on $unc, two checks: SMB connections before=$n0 after=$n1")
    Expect ($n0 -ge 0 -and $n1 -eq $n0) 'ProgramData and PUBLIC on a network path: no check connected to the server it named' ("before=$n0 after=$n1")

    # ---- the control: asking for the same path directly DOES connect.
    # Here, before anything below opens a connection to this server (the
    # LOCALAPPDATA case may, the mapped drive does): a count already up cannot rise.
    $nB = Get-ConnCount
    $ctl = Test-Path -LiteralPath $unc
    $nC = Get-ConnCount
    Write-Host ("MEASURED the control (Test-Path on $unc answered $ctl): SMB connections before=$nB after=$nC")
    Expect ($nC -gt $nB) 'the control connects, so "no connection" above is a measurement and not a blind table' ("before=$nB after=$nC")

    # ---- LOCALAPPDATA on a network path. PowerShell itself keeps a cache
    # under LOCALAPPDATA and reads it as it starts, so the connection count
    # here is printed, not asserted (docs/design/backlog.md).
    $n0 = Get-ConnCount
    $r = Invoke-WithEnv @{ LOCALAPPDATA = $unc } 'browser_extensions.ps1'
    $n1 = Get-ConnCount
    Write-Host ("MEASURED LOCALAPPDATA on $unc (PowerShell's own start uses this folder): SMB connections before=$n0 after=$n1")
    Expect ($r.Out -match 'NOT performed for Chrome, Edge, Brave and Vivaldi: .*LOCALAPPDATA.*was not opened' -and $r.Marks -contains 'dz_browserext_gap.txt') 'LOCALAPPDATA on a network path: the Chromium browsers are said to be not inventoried, and the gap is raised' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))

    # ---- a mapped drive, and a drive letter that is not there
    $mo = (& cmd.exe /d /c ('net use ' + $letter + ': \\' + $server + '\c$ /persistent:no 2>&1')) -join ' '
    $mapped = ($LASTEXITCODE -eq 0)
    Write-Host ("MEASURED net use ${letter}: -> exit $LASTEXITCODE $mo ; drive type now: " + [string]([IO.DriveInfo]$letter).DriveType)
    Expect $mapped 'a drive letter could be mapped on this runner' $mo
    if ($mapped) {
        $r = Invoke-WithEnv @{ APPDATA = ($letter + ':\ProgramData\dz_selftest_wr_' + $tag) } 'account_files_check.ps1' @('-Check', 'PsHistory')
        Expect ($r.Out -match '(?m)^\[WARNING\] PowerShell history check NOT performed -- .*mapped drive.*was not opened' -and $r.Marks -contains 'dz_pshist_gap.txt') 'APPDATA on a mapped drive: NOT performed, raised' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
    }
    if ($gone) {
        $r = Invoke-WithEnv @{ APPDATA = ($gone + ':\nothing\here') } 'account_files_check.ps1' @('-Check', 'PsHistory')
        Write-Host ("MEASURED APPDATA on drive ${gone}: (not there):`n" + $r.Out)
        Expect ($r.Out -match '(?m)^\[WARNING\] PowerShell history check NOT performed -- .*on a drive letter this run cannot see.*was not opened' -and $r.Out -notmatch 'network' -and $r.Out -notmatch 'No PowerShell history saved' -and $r.Marks -contains 'dz_pshist_gap.txt') 'APPDATA on a drive letter that is not there: NOT performed with its own reason, raised, not called a network location, no all-clear' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
    }

    # ---- the unchanged runner: no check says a folder was not opened
    $r = Invoke-WithEnv @{} 'account_files_check.ps1' @('-Check', 'CloudCreds')
    Expect ($r.Out -notmatch 'was not opened') 'the runner as it is: the cloud credential check opens its folders as before' $r.Out
    $r = Invoke-WithEnv @{} 'browser_extensions.ps1'
    Expect ($r.Out -notmatch 'was not opened') 'the runner as it is: the browser inventory opens its folders as before' $r.Out

    # ---- MEASURED, then asserted only if Windows hands the value over: the
    # roaming folder as the shell-folder setting names it (what GetFolderPath
    # reads; the environment is not asked). Touches: reg:HKCU User Shell
    # Folders\AppData, put back in finally.
    $shellOld = (Get-Item -LiteralPath $shellKey).GetValue('AppData', $null, 'DoNotExpandEnvironmentNames')
    if ($null -ne $shellOld) { $shellKind = [string](Get-Item -LiteralPath $shellKey).GetValueKind('AppData') }
    Set-ItemProperty -LiteralPath $shellKey -Name 'AppData' -Value $unc -Type String
    $shellSet = $true
    $seen = (& powershell -NoProfile -NonInteractive -Command "[Environment]::GetFolderPath('ApplicationData', 'DoNotVerify')" 2>&1 | ForEach-Object { [string]$_ }) -join ' '
    Write-Host ("MEASURED GetFolderPath('ApplicationData', 'DoNotVerify') in a new process after the shell-folder setting was pointed at ${unc}: [$seen]")
    if ($seen -eq $unc) {
        $r = Invoke-WithEnv @{} 'file_walk_check.ps1' @('-Check', 'CredStores')
        Expect ($r.Out -match 'NOT performed' -and $r.Marks -contains 'dz_credstore_gap.txt') 'the roaming folder redirected to a network path by its shell-folder setting: the credential-store check says NOT performed and raises its gap' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
    } else {
        Write-Host '[ SKIP ] Windows did not hand the changed shell-folder setting to a new process on this runner, so the redirected-folder case was not exercised here.'
    }
    if ($null -eq $shellOld) { Remove-ItemProperty -LiteralPath $shellKey -Name 'AppData' } else { Set-ItemProperty -LiteralPath $shellKey -Name 'AppData' -Value $shellOld -Type $shellKind }
    $shellSet = $false
} finally {
    $ErrorActionPreference = 'Continue'
    foreach ($n in $keep.Keys) { [Environment]::SetEnvironmentVariable($n, $keep[$n], 'Process') }
    if ($shellSet) {
        if ($null -eq $shellOld) { Remove-ItemProperty -LiteralPath $shellKey -Name 'AppData' -ErrorAction SilentlyContinue }
        else { Set-ItemProperty -LiteralPath $shellKey -Name 'AppData' -Value $shellOld -Type $shellKind -ErrorAction SilentlyContinue }
    }
    if ($mapped) { & cmd.exe /d /c ('net use ' + $letter + ': /delete /y >nul 2>&1') }
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $md -Recurse -Force -ErrorAction SilentlyContinue
}
Complete-Expectations 'the folders the checks walk'
exit 0
