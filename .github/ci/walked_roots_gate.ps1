# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It points this process's APPDATA, LOCALAPPDATA, USERPROFILE, ProgramData
# and PUBLIC at temporary shares of a throwaway folder on this computer,
# makes and removes those shares, maps a drive letter, and for a
# moment changes this account's roaming-folder and Downloads-folder settings
# in the registry; do not run it on a machine you use. It lives in .github/
# so it never reaches a USB stick.
#
# A folder a check walks is named by the environment or by a per-user
# setting. One that is not on this PC is not opened: the check says it was
# NOT performed (a raised gap, never a finding and never an all-clear), and
# no SMB connection to the share it named appears. The control -- asking for
# the same path directly -- makes one.
# A terminating error ends this body with exit 1 (see lint.yml).
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
$ErrorActionPreference = 'Stop'
. .\.github\ci\lib\expect.ps1

$tag = [string]($PID % 100000)
# One SHARE per measurement, each a new share of one throwaway folder on
# this computer, reached as \\localhost\<share>. Windows lists a connection
# per server and share, and a count that is already up cannot rise, so a
# share is never used twice. (Other names for this computer were tried
# first: 127.0.0.2 and up do not answer SMB on the runner, so every count
# against them read 0 and proved nothing -- the control caught that.)
# Touches: smbshare:dz_wr_<tag>_<n>, each removed in finally.
$server = 'localhost'
$script:shareAt = 0
$script:shares = New-Object System.Collections.ArrayList
$share = ''
$unc = ''
function Use-NextShare {
    $script:shareAt++
    $script:share = 'dz_wr_' + $tag + '_' + $script:shareAt
    New-SmbShare -Name $script:share -Path $work -ErrorAction Stop | Out-Null
    [void]$script:shares.Add($script:share)
    $script:unc = '\\' + $server + '\' + $script:share
}
$work = Join-Path $env:ProgramData ('dz_selftest_wr_' + $tag)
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
$dlName = '{374DE290-123F-4565-9164-39C4925E467B}'
$dlSet = $false
$dlOld = $null
$dlKind = 'ExpandString'
$dlDir = Join-Path $work 'moved_downloads'
$dlProf = Join-Path $work 'prof'

function Get-ConnCount {
    try { return @(Get-SmbConnection -ErrorAction Stop | Where-Object { [string]$_.ServerName -eq $server -and [string]$_.ShareName -eq $script:share }).Count } catch { Write-Host ('  Get-SmbConnection: ' + $_.Exception.Message); return -1 }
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

# What PowerShell's OWN start does with these variables on a network path,
# before any line of a tool runs: a new name, a child that does nothing.
# Returns the rise in connections to that name (-1: could not be counted).
function Measure-StartAlone {
    param([string[]]$Names)
    Use-NextShare
    $v = @{}; foreach ($n in $Names) { $v[$n] = $script:unc }
    $b = Get-ConnCount
    foreach ($k in $v.Keys) { [Environment]::SetEnvironmentVariable($k, [string]$v[$k], 'Process') }
    try { & powershell -NoProfile -NonInteractive -Command 'exit 0' 2>$null | Out-Null }
    finally { foreach ($k in $v.Keys) { [Environment]::SetEnvironmentVariable($k, $keep[$k], 'Process') } }
    $a = Get-ConnCount
    Write-Host ("MEASURED PowerShell's own start, doing nothing, with " + ($Names -join ' and ') + " on $($script:unc): SMB connections to that share before=$b after=$a")
    if ($b -lt 0 -or $a -lt 0) { return -1 }
    return ($a - $b)
}
# The tools' count is asserted only where PowerShell's own start makes no
# connection; where it does, that is said, and the count is printed.
function Expect-NoConnection {
    param([int]$StartAlone, [int]$Before, [int]$After, [string]$What)
    if ($StartAlone -lt 0) { Expect $false ($What + ': the connections could be counted') 'Get-SmbConnection did not answer'; return }
    if ($StartAlone -eq 0) { Expect ($Before -ge 0 -and $After -eq $Before) ($What + ': no check connected to the share it named') ("before=$Before after=$After") }
    else { Write-Host ("[ SKIP ] $What" + ": PowerShell's own start connects to the share by itself here (rise $StartAlone), before any line of a tool runs, so the tools' connections cannot be told from it. The NOT-performed lines above are asserted; the connection count (before=$Before after=$After) is not.") }
}

try {
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    New-Item -ItemType Directory -Path $md -Force | Out-Null

    # ---- first, that the count can rise at all on a name of this kind
    Use-NextShare
    $nB = Get-ConnCount
    $ctl = Test-Path -LiteralPath $unc
    $nC = Get-ConnCount
    Write-Host ("MEASURED the control (Test-Path on $unc answered $ctl): SMB connections to $server before=$nB after=$nC")
    Expect ($ctl -and $nC -gt $nB) 'the control connects, so "no connection" below is a measurement and not a blind table' ("answered=$ctl before=$nB after=$nC")

    # ---- APPDATA on a network path
    $alone = Measure-StartAlone @('APPDATA')
    Expect ($alone -eq 0) "PowerShell's own start makes no connection with APPDATA on a network path (so the count below is asserted, not skipped)" ("rise $alone")
    Use-NextShare
    $n0 = Get-ConnCount
    $r = Invoke-WithEnv @{ APPDATA = $unc } 'account_files_check.ps1' @('-Check', 'PsHistory')
    Expect ($r.Out -match '(?m)^\[WARNING\] PowerShell history check NOT performed -- .*APPDATA.*was not opened' -and $r.Out -notmatch 'No PowerShell history saved' -and $r.Marks -contains 'dz_pshist_gap.txt') 'APPDATA on a network path: the history check says NOT performed, raises its gap, and prints no all-clear' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
    $r = Invoke-WithEnv @{ APPDATA = $unc } 'account_files_check.ps1' @('-Check', 'CloudCreds')
    Expect ($r.Out -match '(?m)^\[WARNING\] Cloud CLI credential check NOT performed -- .*APPDATA.*was not opened' -and $r.Out -notmatch '\[OK\]' -and $r.Marks -contains 'dz_cloudcred_gap.txt') 'APPDATA on a network path: the cloud credential check says NOT performed and raises its gap' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
    $r = Invoke-WithEnv @{ APPDATA = $unc } 'browser_extensions.ps1'
    Expect ($r.Out -match 'NOT performed for Firefox: .*APPDATA.*was not opened' -and $r.Marks -contains 'dz_browserext_gap.txt') 'APPDATA on a network path: Firefox is said to be not inventoried, and the gap is raised' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
    $n1 = Get-ConnCount
    Write-Host ("MEASURED APPDATA on $unc, three checks: SMB connections to $server before=$n0 after=$n1")
    Expect-NoConnection $alone $n0 $n1 'APPDATA on a network path'

    # ---- the bats' program listing over APPDATA. First the line it was
    # until 2026-12-27, run as the bats ran it: does it connect? Then the
    # check that replaced it.
    Use-NextShare
    $n0 = Get-ConnCount
    [Environment]::SetEnvironmentVariable('APPDATA', $unc, 'Process')
    try { & cmd.exe /d /c 'dir "%APPDATA%" /s /a /b 2>nul | findstr /i /c:".exe" /c:".dll"' | Out-Null } finally { [Environment]::SetEnvironmentVariable('APPDATA', $keep['APPDATA'], 'Process') }
    $n1 = Get-ConnCount
    Write-Host ("MEASURED the old dir line with APPDATA on ${unc}: SMB connections before=$n0 after=$n1")
    Expect ($n0 -ge 0 -and $n1 -gt $n0) 'the old dir line over APPDATA connected to the share it named (what the change below closes)' ("before=$n0 after=$n1")
    # Asked, not assumed: forfiles is still used over the Windows folder.
    Use-NextShare
    $n0 = Get-ConnCount
    $fo = (& cmd.exe /d /c ('forfiles /p "' + $unc + '" /s /m "*.exe" /c "cmd /c echo @path" 2>&1')) -join ' '
    $n1 = Get-ConnCount
    Write-Host ("MEASURED forfiles over ${unc}: exit $LASTEXITCODE, SMB connections before=$n0 after=$n1, it said: $fo")
    Use-NextShare
    $n0 = Get-ConnCount
    $r = Invoke-WithEnv @{ APPDATA = $unc } 'file_walk_check.ps1' @('-Check', 'AppDataExe')
    $n1 = Get-ConnCount
    Write-Host ("MEASURED AppDataExe with APPDATA on ${unc}: SMB connections before=$n0 after=$n1`n" + $r.Out)
    Expect ($r.Out -match '(?m)^\[WARNING\] AppData program listing NOT performed in full' -and $r.Out -match [regex]::Escape($unc) -and $r.Out -match 'so it was not opened' -and $r.Out -notmatch '(?m)^\[OK\]' -and $r.Marks -contains 'dz_exeappdata_gap.txt') 'APPDATA on a network path: the AppData program listing says which folder it did not open, and raises its gap' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
    Expect ($n0 -ge 0 -and $n1 -eq $n0) 'APPDATA on a network path: the AppData program listing makes no connection' ("before=$n0 after=$n1")

    # ---- USERPROFILE on a network path
    $alone = Measure-StartAlone @('USERPROFILE')
    Use-NextShare
    $n0 = Get-ConnCount
    $r = Invoke-WithEnv @{ USERPROFILE = $unc } 'account_files_check.ps1' @('-Check', 'CloudCreds')
    Expect ($r.Out -match '(?m)^\[WARNING\] Cloud CLI credential check NOT performed -- .*USERPROFILE.*was not opened' -and $r.Marks -contains 'dz_cloudcred_gap.txt') 'USERPROFILE on a network path: the cloud credential check says NOT performed' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
    $r = Invoke-WithEnv @{ USERPROFILE = $unc } 'file_walk_check.ps1' @('-Check', 'RansomExt')
    Expect ($r.Out -match '(?m)^\[WARNING\].*NOT performed' -and $r.Out -match 'so it was not opened' -and $r.Marks -contains 'dz_ransom_gap.txt') 'USERPROFILE on a network path: the ransomware-extension walk says the profile was not opened, and raises its gap' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
    $n1 = Get-ConnCount
    Write-Host ("MEASURED USERPROFILE on $unc, two checks: SMB connections before=$n0 after=$n1")
    Expect-NoConnection $alone $n0 $n1 'USERPROFILE on a network path'

    # ---- ProgramData and PUBLIC on a network path
    $alone = Measure-StartAlone @('ProgramData', 'PUBLIC')
    Expect ($alone -eq 0) "PowerShell's own start makes no connection with ProgramData and PUBLIC on a network path (so the count below is asserted, not skipped)" ("rise $alone")
    Use-NextShare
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
    Expect-NoConnection $alone $n0 $n1 'ProgramData and PUBLIC on a network path'

    # ---- LOCALAPPDATA on a network path. PowerShell keeps a cache under
    # LOCALAPPDATA; whether its start reads it there is measured first.
    $alone = Measure-StartAlone @('LOCALAPPDATA')
    Use-NextShare
    $n0 = Get-ConnCount
    $r = Invoke-WithEnv @{ LOCALAPPDATA = $unc } 'browser_extensions.ps1'
    $n1 = Get-ConnCount
    Write-Host ("MEASURED LOCALAPPDATA on $unc, the browser inventory: SMB connections before=$n0 after=$n1")
    Expect-NoConnection $alone $n0 $n1 'LOCALAPPDATA on a network path'
    Expect ($r.Out -match 'NOT performed for Chrome, Edge, Brave and Vivaldi: .*LOCALAPPDATA.*was not opened' -and $r.Marks -contains 'dz_browserext_gap.txt') 'LOCALAPPDATA on a network path: the Chromium browsers are said to be not inventoried, and the gap is raised' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))

    # ---- a mapped drive, and a drive letter that is not there
    Use-NextShare
    $mo = (& cmd.exe /d /c ('net use ' + $letter + ': ' + $unc + ' /persistent:no 2>&1')) -join ' '
    $mapped = ($LASTEXITCODE -eq 0)
    Write-Host ("MEASURED net use ${letter}: -> exit $LASTEXITCODE $mo ; drive type now: " + [string]([IO.DriveInfo]$letter).DriveType)
    Expect $mapped 'a drive letter could be mapped on this runner' $mo
    if ($mapped) {
        $r = Invoke-WithEnv @{ APPDATA = ($letter + ':\roaming') } 'account_files_check.ps1' @('-Check', 'PsHistory')
        Expect ($r.Out -match '(?m)^\[WARNING\] PowerShell history check NOT performed -- .*mapped drive.*was not opened' -and $r.Marks -contains 'dz_pshist_gap.txt') 'APPDATA on a mapped drive: NOT performed, raised' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
    }
    if ($gone) {
        $r = Invoke-WithEnv @{ APPDATA = ($gone + ':\nothing\here') } 'account_files_check.ps1' @('-Check', 'PsHistory')
        Write-Host ("MEASURED APPDATA on drive ${gone}: (not there):`n" + $r.Out)
        Expect ($r.Out -match '(?m)^\[WARNING\] PowerShell history check NOT performed -- .*on a drive letter this run cannot see.*was not opened' -and $r.Out -notmatch 'network' -and $r.Out -notmatch 'No PowerShell history saved' -and $r.Marks -contains 'dz_pshist_gap.txt') 'APPDATA on a drive letter that is not there: NOT performed with its own reason, raised, not called a network location, no all-clear' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
        # A tool that joined the path with Join-Path wrote PowerShell's own
        # "Cannot find drive" error into the report before its gate ran.
        $r = Invoke-WithEnv @{ APPDATA = ($gone + ':\nothing\here') } 'browser_extensions.ps1'
        Expect ($r.Out -match 'NOT performed for Firefox: .*on a drive letter this run cannot see' -and $r.Out -notmatch 'Cannot find drive|CategoryInfo|FullyQualifiedErrorId' -and $r.Marks -contains 'dz_browserext_gap.txt') 'APPDATA on a drive letter that is not there: Firefox is NOT performed in those words, with no PowerShell error text in the output' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
        # The roots a tool BUILDS from such a value: joined with Join-Path they
        # came back empty, the gate was handed nothing, and the checks below
        # read clean or blamed a file server.
        $r = Invoke-WithEnv @{ USERPROFILE = ($gone + ':\nothing\firstname.lastname.of.a.long.account') } 'file_walk_check.ps1' @('-Check', 'RansomExt')
        Write-Host ("MEASURED RansomExt with USERPROFILE on drive ${gone}: (not there):`n" + $r.Out)
        Expect ($r.Out -match 'NOT performed' -and $r.Out -match 'on a drive letter this run cannot see, so it was not opened' -and $r.Out -notmatch 'file server|Cannot find drive|CategoryInfo|FullyQualifiedErrorId' -and $r.Marks -contains 'dz_ransom_gap.txt') 'USERPROFILE on a drive letter that is not there: the ransomware walk says NOT performed with that reason, raised, no file server named, no PowerShell error text' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
        $r = Invoke-WithEnv @{ USERPROFILE = ($gone + ':\nothing\firstname.lastname.of.a.long.account') } 'archive_staging.ps1'
        Write-Host ("MEASURED archive_staging with USERPROFILE on drive ${gone}: (not there):`n" + (($r.Out -split "`n" | Where-Object { $_ -match 'was not searched|Cannot find|NOT ' }) -join "`n"))
        Expect ($r.Out -match ('(?m)^\[WARNING\] Staging folder ' + $gone + ':\\nothing\\firstname\.lastname\.of\.a\.long\.account\\AppData\\Local\\Temp was not searched -- .*on a drive letter this run cannot see') -and $r.Out -notmatch 'Cannot find drive|CategoryInfo|FullyQualifiedErrorId' -and $r.Marks -contains 'dz_archstage_gap.txt') 'USERPROFILE on a drive letter that is not there: the profile temp folder is named as not searched with that reason, raised, no PowerShell error text' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
    }
    else { Write-Host '[ SKIP ] no free drive letter among Q O N M on this runner, so the drive-that-is-not-there case was not exercised.' }

    # ---- the unchanged runner: no check says a folder was not opened
    $r = Invoke-WithEnv @{} 'account_files_check.ps1' @('-Check', 'CloudCreds')
    Expect ($r.Out -notmatch 'was not opened') 'the runner as it is: the cloud credential check opens its folders as before' $r.Out
    $r = Invoke-WithEnv @{} 'file_walk_check.ps1' @('-Check', 'AppDataExe')
    Expect ($r.Out -notmatch 'was not opened' -and $r.Marks -notcontains 'dz_exeappdata_gap.txt') 'the runner as it is: the AppData program listing reads its folder and raises nothing' $r.Out
    $r = Invoke-WithEnv @{} 'browser_extensions.ps1'
    Expect ($r.Out -notmatch 'was not opened') 'the runner as it is: the browser inventory opens its folders as before' $r.Out

    # ---- Downloads moved: the folder Windows names and the profile's own are
    # both read, an absent second one is not claimed as read, and a folder on
    # another computer is not opened. Touches: reg:HKCU User Shell
    # Folders\{374DE290-...}, put back in finally.
    New-Item -ItemType Directory -Path $dlDir -Force | Out-Null
    New-Item -ItemType Directory -Path $dlProf -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $dlDir 'moved_app.msix') -Value 'x'
    $dlOld = (Get-Item -LiteralPath $shellKey).GetValue($dlName, $null, 'DoNotExpandEnvironmentNames')
    if ($null -ne $dlOld) { $dlKind = [string](Get-Item -LiteralPath $shellKey).GetValueKind($dlName) }
    $dlSet = $true
    Set-ItemProperty -LiteralPath $shellKey -Name $dlName -Value $dlDir -Type String
    $r = Invoke-WithEnv @{ USERPROFILE = $dlProf } 'file_walk_check.ps1' @('-Check', 'DownloadsExe')
    Expect ($r.Out -match 'moved_app\.msix' -and -not $r.Out.Contains($dlProf) -and $r.Marks -notcontains 'dz_exedl_gap.txt') 'Downloads moved, no folder left behind: the moved one is listed, nothing is raised, and the absent one is not named as read' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
    New-Item -ItemType Directory -Path (Join-Path $dlProf 'Downloads') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $dlProf 'Downloads\left_behind.exe') -Value 'x'
    $r = Invoke-WithEnv @{ USERPROFILE = $dlProf } 'file_walk_check.ps1' @('-Check', 'DownloadsExe')
    Expect ($r.Out -match 'moved_app\.msix' -and $r.Out -match 'left_behind\.exe' -and $r.Marks -notcontains 'dz_exedl_gap.txt') 'Downloads moved, the old folder left behind: both are listed' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
    Use-NextShare
    Set-ItemProperty -LiteralPath $shellKey -Name $dlName -Value $unc -Type String
    $n0 = Get-ConnCount
    $r = Invoke-WithEnv @{ USERPROFILE = $dlProf } 'file_walk_check.ps1' @('-Check', 'DownloadsExe')
    $n1 = Get-ConnCount
    Write-Host ("MEASURED DownloadsExe with Downloads set to ${unc}: SMB connections before=$n0 after=$n1`n" + $r.Out)
    Expect ($r.Out -match 'NOT performed in full' -and $r.Out -match 'so it was not opened' -and $r.Out -match 'left_behind\.exe' -and $r.Marks -contains 'dz_exedl_gap.txt') 'Downloads on a network path: not opened, raised, and the profile folder is still listed' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
    Expect ($n0 -ge 0 -and $n1 -eq $n0) 'Downloads on a network path: the listing makes no connection' ("before=$n0 after=$n1")
    if ($null -eq $dlOld) { Remove-ItemProperty -LiteralPath $shellKey -Name $dlName } else { Set-ItemProperty -LiteralPath $shellKey -Name $dlName -Value $dlOld -Type $dlKind }
    $dlSet = $false

    # ---- MEASURED, then asserted only if Windows hands the value over: the
    # roaming folder as the shell-folder setting names it (what GetFolderPath
    # reads; the environment is not asked). Touches: reg:HKCU User Shell
    # Folders\AppData, put back in finally.
    Use-NextShare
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
    # The same setting on a drive letter that is not there: the store path
    # came back empty from Join-Path and was skipped with no line (with the
    # local folder there too, the check printed [OK] having looked at nothing).
    if ($gone) {
        $goneRoam = $gone + ':\nothing\roaming'
        Set-ItemProperty -LiteralPath $shellKey -Name 'AppData' -Value $goneRoam -Type String
        $seen = (& powershell -NoProfile -NonInteractive -Command "[Environment]::GetFolderPath('ApplicationData', 'DoNotVerify')" 2>&1 | ForEach-Object { [string]$_ }) -join ' '
        Write-Host ("MEASURED GetFolderPath('ApplicationData', 'DoNotVerify') after the setting was pointed at ${goneRoam}: [$seen]")
        if ($seen -eq $goneRoam) {
            $r = Invoke-WithEnv @{} 'file_walk_check.ps1' @('-Check', 'CredStores')
            Write-Host ("MEASURED CredStores with the roaming folder on drive ${gone}: (not there):`n" + $r.Out)
            Expect ($r.Out -match 'NOT performed' -and $r.Out -match 'Firefox\\Profiles \(it is on a drive letter this run cannot see, so it was not opened\)' -and $r.Out -notmatch 'Cannot find drive|CategoryInfo|FullyQualifiedErrorId' -and $r.Out -notmatch '(?m)^\[OK\] No unusual recent access' -and $r.Marks -contains 'dz_credstore_gap.txt') 'the roaming folder on a drive letter that is not there: the credential-store check says NOT performed, raises its gap, prints no all-clear and no PowerShell error text' ($r.Out + "`nmarkers: " + ($r.Marks -join ','))
        } else {
            Write-Host '[ SKIP ] Windows did not hand the changed shell-folder setting to a new process on this runner, so the drive-that-is-not-there store case was not exercised here.'
        }
    }
    if ($null -eq $shellOld) { Remove-ItemProperty -LiteralPath $shellKey -Name 'AppData' } else { Set-ItemProperty -LiteralPath $shellKey -Name 'AppData' -Value $shellOld -Type $shellKind }
    $shellSet = $false
} finally {
    $ErrorActionPreference = 'Continue'
    foreach ($n in $keep.Keys) { [Environment]::SetEnvironmentVariable($n, $keep[$n], 'Process') }
    if ($dlSet) {
        if ($null -eq $dlOld) { Remove-ItemProperty -LiteralPath $shellKey -Name $dlName -ErrorAction SilentlyContinue }
        else { Set-ItemProperty -LiteralPath $shellKey -Name $dlName -Value $dlOld -Type $dlKind -ErrorAction SilentlyContinue }
    }
    if ($shellSet) {
        if ($null -eq $shellOld) { Remove-ItemProperty -LiteralPath $shellKey -Name 'AppData' -ErrorAction SilentlyContinue }
        else { Set-ItemProperty -LiteralPath $shellKey -Name 'AppData' -Value $shellOld -Type $shellKind -ErrorAction SilentlyContinue }
    }
    if ($mapped) { & cmd.exe /d /c ('net use ' + $letter + ': /delete /y >nul 2>&1') }
    foreach ($s in @($script:shares)) { Remove-SmbShare -Name $s -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $md -Recurse -Force -ErrorAction SilentlyContinue
}
Complete-Expectations 'the folders the checks walk'
exit 0
