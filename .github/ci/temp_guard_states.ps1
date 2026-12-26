# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It changes this process's TEMP and TMP, sets and restores the runner
# account's stored TEMP (HKCU\Environment), maps a drive letter, and creates
# and deletes a local account. Do not run it on a machine you use. It lives
# in .github/ so it never reaches a USB stick.
#
# What it proves, through the bats' OWN lines (lifted out of each bat):
#   * a temporary folder on a network path, a mapped drive or a missing
#     folder is replaced by one on this PC before anything is written, and
#     the network one is never connected to (the SMB connection table, with a
#     control that does connect);
#   * each state reaches the report as one WARNING and the ledger as one row,
#     and "fine" reaches neither;
#   * MEASURED: what TEMP a new process of an account gets when that
#     account's stored value names a network path.
# A terminating error ends this body with exit 1. A statement-terminating
# error inside `try { } finally { $ErrorActionPreference = 'Continue' }`
# otherwise resumes AFTER the finally, and the body runs its own exit 0:
# #327's 18k step read success that way. lint.yml enforces this line.
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
$ErrorActionPreference = 'Stop'
. .\.github\ci\lib\expect.ps1

$st = (& powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\tools\temp_guard.ps1 -SelfTest) -join "`n"
if ($LASTEXITCODE -ne 0) { Write-Host $st; throw 'temp_guard -SelfTest failed on Windows PowerShell 5.1' }
$nOk = @($st -split "`n" | Where-Object { $_ -match '^\[OK\]   ' }).Count
Write-Host ("temp_guard self-test on 5.1: $nOk case(s)")
if ($nOk -lt 50) { throw "temp_guard self-test ran only $nOk case(s)" }

$repo = (Get-Location).Path
$tag = [string]($PID % 100000)
# Its own server name: the step before this one leaves connections to
# 127.0.0.1 open for a while, and a count that is already up cannot rise.
$server = [string]$env:COMPUTERNAME
$work = Join-Path $env:ProgramData ('dz_selftest_tg_' + $tag)
$uncDir = '\\' + $server + '\c$\ProgramData\dz_selftest_tg_' + $tag
$keepTemp = $env:TEMP
$keepTmp = $env:TMP
$keepLad = $env:LOCALAPPDATA
$keepUp = $env:USERPROFILE
$goodTemp = Join-Path $env:LOCALAPPDATA 'Temp'
$letter = ''
foreach ($c in 'R', 'T', 'V', 'W', 'Y') { if (-not (Test-Path -LiteralPath ($c + ':\'))) { $letter = $c; break } }
if (-not $letter) { throw 'no free drive letter among R T V W Y on this runner' }
$mapped = $false
$storedSet = $false
$storedOld = $null
$user = ('dzcitg' + $tag)
$sid = ''
$probes = @()

function Get-ConnCount {
    try { return @(Get-SmbConnection -ErrorAction Stop | Where-Object { [string]$_.ServerName -eq $server }).Count } catch { Write-Host ('  Get-SmbConnection: ' + $_.Exception.Message); return -1 }
}

# The guard block of a bat, lifted out as written, with three lines after it
# that show what it decided. It sits in the checkout so tools\ is beside it.
function New-GuardProbe {
    param([string]$Bat)
    $lines = [IO.File]::ReadAllLines((Join-Path $repo $Bat))
    $s = -1; $e = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($s -lt 0 -and $lines[$i] -match 'THE TEMPORARY FOLDER IS CHECKED BEFORE ANYTHING IS WRITTEN TO IT') { $s = $i }
        if ($s -ge 0 -and $lines[$i] -ceq ':_dz_tg_done') { $e = $i; break }
    }
    if ($s -lt 0 -or $e -lt 0) { throw "the guard block was not found in $Bat" }
    $body = @('@echo off') + $lines[$s..$e] + @('echo STATE=[%DZ_TEMP_STATE%]', 'echo TEMPNOW=[%TEMP%]', 'echo TMPNOW=[%TMP%]')
    $p = Join-Path $repo ('dz_selftest_tg_' + $tag + '_' + ($Bat -replace '\.bat$', '') + '.cmd')
    [IO.File]::WriteAllText($p, (($body -join "`r`n") + "`r`n"), [Text.Encoding]::ASCII)
    return $p
}

function Invoke-GuardProbe {
    param([string]$Probe, [string]$Te, [string]$Tm, [string]$Lad = $keepLad, [string]$Up = $keepUp)
    $env:TEMP = $Te; $env:TMP = $Tm; $env:LOCALAPPDATA = $Lad; $env:USERPROFILE = $Up
    try {
        $o = (& cmd.exe /d /c ('"' + $Probe + '"') 2>&1 | ForEach-Object { [string]$_ }) -join "`n"
        $rc = $LASTEXITCODE
    } finally { $env:TEMP = $keepTemp; $env:TMP = $keepTmp; $env:LOCALAPPDATA = $keepLad; $env:USERPROFILE = $keepUp }
    $r = @{ Out = $o; Rc = $rc; State = ''; Temp = ''; Tmp = '' }
    if ($o -match 'STATE=\[([^\]]*)\]') { $r.State = $Matches[1] }
    if ($o -match 'TEMPNOW=\[([^\]]*)\]') { $r.Temp = $Matches[1] }
    if ($o -match 'TMPNOW=\[([^\]]*)\]') { $r.Tmp = $Matches[1] }
    return $r
}

# The report block of a bat, lifted out as written, with a stand-in for
# :dz_finding that records what it was called with.
function Invoke-ReportBlock {
    param([string]$Bat, [string]$StateIn, [string]$ScriptDir)
    $lines = [IO.File]::ReadAllLines((Join-Path $repo $Bat))
    $s = -1; $e = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($s -lt 0 -and $lines[$i] -ceq 'if "%DZ_TEMP_STATE%"=="ok" goto :temp_guard_reported') { $s = $i }
        if ($s -ge 0 -and $lines[$i] -ceq ':temp_guard_reported') { $e = $i; break }
    }
    if ($s -lt 0 -or $e -lt 0) { throw "the report block was not found in $Bat" }
    $rep = Join-Path $work ('rep_' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt')
    $led = $rep + '.ledger'
    $body = @('@echo off', ('set "REPORT=' + $rep + '"'), 'set "PWSH=powershell"', ('set "SCRIPT_DIR=' + $ScriptDir + '"'), ('set "DZ_TEMP_STATE=' + $StateIn + '"')) + $lines[$s..$e] + @('goto :eof', ':dz_finding', ('>>"' + $led + '" echo %*'), 'goto :eof')
    $p = Join-Path $work ('rb_' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.cmd')
    [IO.File]::WriteAllText($p, (($body -join "`r`n") + "`r`n"), [Text.Encoding]::ASCII)
    $o = (& cmd.exe /d /c ('"' + $p + '"') 2>&1 | ForEach-Object { [string]$_ }) -join "`n"
    $rt = ''; $lt = ''
    if (Test-Path -LiteralPath $rep) { $rt = [IO.File]::ReadAllText($rep) }
    if (Test-Path -LiteralPath $led) { $lt = [IO.File]::ReadAllText($led) }
    return @{ Console = $o; Report = $rt; Ledger = $lt }
}

try {
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    Write-Host ("MEASURED this runner: TEMP = $keepTemp ; TMP = $keepTmp ; stored TEMP = " + [string](Get-ItemProperty -LiteralPath 'HKCU:\Environment' -ErrorAction SilentlyContinue).TEMP)

    foreach ($bat in 'doze_sec.bat', 'doze_sec_noAdmin.bat') {
        $probe = New-GuardProbe $bat
        $probes += $probe

        $r = Invoke-GuardProbe $probe $keepTemp $keepTmp
        Write-Host ("MEASURED [${bat}] unchanged: state=$($r.State) temp=$($r.Temp)")
        Expect ($r.State -ceq 'ok' -and $r.Temp -eq $keepTemp -and $r.Tmp -eq $keepTmp) "${bat}: this runner's own temporary folder is fine and is left alone" $r.Out

        $n0 = Get-ConnCount
        $r = Invoke-GuardProbe $probe $uncDir $uncDir
        $n1 = Get-ConnCount
        Write-Host ("MEASURED [${bat}] TEMP on a network path: state=$($r.State) temp=$($r.Temp) ; SMB connections before=$n0 after=$n1")
        Expect ($r.State -ceq 'remote' -and $r.Temp -eq $goodTemp -and $r.Tmp -eq $goodTemp) "${bat}: a temporary folder on a network path is replaced by the local one (candidate 1), TEMP and TMP both" $r.Out
        Expect ($r.Out -match 'network or device location' -and $r.Out -match 'will NOT keep its working files there') "${bat}: the console says what was wrong and what the audit did" $r.Out
        Expect ($n0 -ge 0 -and $n1 -eq $n0) "${bat}: the guard made no SMB connection to the server the value named" ("before=$n0 after=$n1")

        $r = Invoke-GuardProbe $probe $keepTemp $uncDir
        Expect ($r.State -ceq 'remote' -and $r.Temp -eq $goodTemp -and $r.Tmp -eq $goodTemp) "${bat}: TMP alone on a network path is enough" $r.Out

        $r = Invoke-GuardProbe $probe ('C:\dz_selftest_tg_nope_' + $tag) $keepTmp
        Expect ($r.State -ceq 'missing' -and $r.Temp -eq $goodTemp -and $r.Tmp -eq $goodTemp) "${bat}: a temporary folder that is not there is replaced" $r.Out
        Expect ($r.Out -match 'a folder that is not there') "${bat}: the console says the folder is not there" $r.Out
        # PowerShell makes its temporary folder as it starts when it is not
        # there; the guard's own start is given the Windows temporary folder.
        Expect (-not (Test-Path -LiteralPath ('C:\dz_selftest_tg_nope_' + $tag))) "${bat}: the guard did not create the folder the value named" ''

        $r = Invoke-GuardProbe $probe $uncDir $uncDir ('C:\dz_selftest_tg_nolad_' + $tag) ('C:\dz_selftest_tg_noup_' + $tag)
        $winTemp = Join-Path $env:SystemRoot 'Temp'
        Expect ($r.State -ceq 'remote' -and $r.Temp -eq $winTemp -and $r.Tmp -eq $winTemp) "${bat}: with the first two candidates unusable the third (the Windows temp folder) is used, TEMP and TMP both" $r.Out
    }

    # MEASURED, not asserted: does Windows PowerShell 5.1 make its temporary
    # folder as it starts? (The reason both early starts in the bats are
    # given the Windows temporary folder.)
    $madeDir = 'C:\dz_selftest_tg_made_' + $tag
    $env:TEMP = $madeDir; $env:TMP = $madeDir
    try { & powershell -NoProfile -NonInteractive -Command 'exit 0' | Out-Null } finally { $env:TEMP = $keepTemp; $env:TMP = $keepTmp }
    $wasMade = Test-Path -LiteralPath $madeDir
    $inIt = ''
    if ($wasMade) { $inIt = (@(Get-ChildItem -LiteralPath $madeDir -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) -join ', ') }
    Write-Host ("MEASURED a PowerShell start with TEMP and TMP naming a folder that is not there: folder created = $wasMade ; in it now: [$inIt]")
    if ($wasMade) { Remove-Item -LiteralPath $madeDir -Recurse -Force -ErrorAction SilentlyContinue }

    # The control: an ordinary existence test on the same network path DOES connect.
    $nB = Get-ConnCount
    $ctl = Test-Path -LiteralPath $uncDir
    $nC = Get-ConnCount
    Write-Host ("MEASURED the control (Test-Path on $uncDir answered $ctl): SMB connections before=$nB after=$nC")
    Expect ($nC -gt $nB) 'the control connects, so "no connection" above is a measurement and not a blind table' ("before=$nB after=$nC")

    # A mapped drive letter.
    $mo = (& cmd.exe /d /c ('net use ' + $letter + ': \\' + $server + '\c$ /persistent:no 2>&1')) -join ' '
    $mapped = ($LASTEXITCODE -eq 0)
    Write-Host ("MEASURED net use ${letter}: -> exit $LASTEXITCODE $mo ; drive type now: " + [string]([IO.DriveInfo]$letter).DriveType)
    Expect $mapped 'a drive letter could be mapped on this runner' $mo
    if ($mapped) {
        $r = Invoke-GuardProbe $probes[0] ($letter + ':\ProgramData\dz_selftest_tg_' + $tag) $keepTmp
        Expect ($r.State -ceq 'remote' -and $r.Temp -eq $goodTemp) 'a temporary folder on a mapped drive is replaced' $r.Out
    }

    # Nothing usable at all: the tool says stop (54) and what to do.
    $env:DZ_TG_TEMP = $uncDir; $env:DZ_TG_TMP = $uncDir
    try {
        $o = (& powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\tools\temp_guard.ps1 -C1 ('C:\dz_selftest_tg_nope_' + $tag) -C2 ($letter + ':\x') -C3 '' 2>&1 | ForEach-Object { [string]$_ }) -join "`n"
        $rc = $LASTEXITCODE
    } finally { $env:DZ_TG_TEMP = $null; $env:DZ_TG_TMP = $null }
    Expect ($rc -eq 54 -and $o -match 'WHAT TO DO') 'with no usable folder the tool answers 54 and says what to do' ("rc=$rc`n$o")

    # The stored setting names a network path while this window is fine.
    $storedOld = (Get-Item -LiteralPath 'HKCU:\Environment').GetValue('TEMP', $null, 'DoNotExpandEnvironmentNames')
    $storedKind = 'ExpandString'
    if ($null -ne $storedOld) { $storedKind = [string](Get-Item -LiteralPath 'HKCU:\Environment').GetValueKind('TEMP') }
    Set-ItemProperty -LiteralPath 'HKCU:\Environment' -Name 'TEMP' -Value $uncDir -Type String
    $storedSet = $true
    $r = Invoke-GuardProbe $probes[0] $keepTemp $keepTmp
    Expect ($r.State -ceq 'stored' -and $r.Temp -eq $keepTemp) 'a stored setting that names a network path is declared while this window keeps its own folder' $r.Out
    foreach ($bat in 'doze_sec.bat', 'doze_sec_noAdmin.bat') {
        $x = Invoke-ReportBlock $bat 'stored' ($repo + '\')
        Expect (@($x.Report -split "`n" | Where-Object { $_ -match '\[WARNING\]' }).Count -eq 1 -and $x.Report -cmatch 'STORED temporary-folder setting' -and $x.Report -notmatch 'NOT performed' -and $x.Report -match [regex]::Escape($uncDir)) "$bat report, stored: one WARNING that says it is the stored setting, and the stored value is shown" ($x.Report + "`n" + $x.Console)
    }
    if ($null -eq $storedOld) { Remove-ItemProperty -LiteralPath 'HKCU:\Environment' -Name 'TEMP' } else { Set-ItemProperty -LiteralPath 'HKCU:\Environment' -Name 'TEMP' -Value $storedOld -Type $storedKind }
    $storedSet = $false

    # The report lines, through each bat's own block.
    foreach ($bat in 'doze_sec.bat', 'doze_sec_noAdmin.bat') {
        $x = Invoke-ReportBlock $bat 'ok' ($repo + '\')
        Expect ($x.Report -eq '' -and $x.Ledger -eq '') "$bat report, fine: no line and no ledger row" ($x.Report + $x.Ledger + $x.Console)
        foreach ($s2 in 'remote', 'missing', 'stored', 'DZ_NOTEMPGUARD', '') {
            $x = Invoke-ReportBlock $bat $s2 ($repo + '\')
            $w = @($x.Report -split "`n" | Where-Object { $_ -match '\[WARNING\]' }).Count
            $rows = @($x.Ledger -split "`n" | Where-Object { $_.Trim() -ne '' })
            Expect ($w -eq 1 -and $rows.Count -eq 1 -and $rows[0] -match '^WARNING INIT AUDITGAP "') "$bat report, state [$s2]: one WARNING line and one ledger row" ("report:`n" + $x.Report + "`nledger:`n" + $x.Ledger + "`nconsole:`n" + $x.Console)
            $says = @{ remote = 'was not set to a plain folder on this PC'; missing = 'a folder that is not there'; stored = 'STORED temporary-folder setting' }
            if ($says.ContainsKey($s2)) { Expect ($x.Report -cmatch [regex]::Escape($says[$s2]) -and $x.Report -notmatch 'NOT performed') "$bat report, state [$s2]: the WARNING line says that state" $x.Report }
            if ($s2 -ceq 'DZ_NOTEMPGUARD' -or $s2 -eq '') { Expect ($x.Report -match 'NOT performed' -and $x.Ledger -match 'NOT performed') "$bat report, no answer [$s2]: says NOT performed in both" ($x.Report + $x.Ledger) }
        }
        $x = Invoke-ReportBlock $bat 'remote' ($work + '\')
        Expect ($x.Report -match '\[WARNING\].*NOT performed.*temp_guard\.ps1 is missing' -and @($x.Ledger -split "`n" | Where-Object { $_.Trim() -ne '' }).Count -eq 1) "$bat report, the tool missing from the copy: said, and raised" ($x.Report + $x.Ledger + $x.Console)
    }

    # MEASURED, not asserted: what a NEW process of an account is given when
    # the account's stored TEMP names a network path. Touches: account:$user
    # and its profile, removed in finally.
    try {
        $pw = 'Dz!' + [guid]::NewGuid().ToString('N').Substring(0, 16) + 'aA1'
        $sec = ConvertTo-SecureString $pw -AsPlainText -Force
        Set-Service seclogon -StartupType Manual -ErrorAction SilentlyContinue
        Start-Service seclogon -ErrorAction SilentlyContinue
        New-LocalUser -Name $user -Password $sec -PasswordNeverExpires -AccountNeverExpires -Description 'doze_sec CI throwaway' | Out-Null
        Add-LocalGroupMember -Group 'Users' -Member $user
        $cred = New-Object System.Management.Automation.PSCredential($user, $sec)
        & icacls.exe $work /grant ('*S-1-5-32-545:(OI)(CI)M') | Out-Null
        $o1 = Join-Path $work 'acct_before.txt'
        $o2 = Join-Path $work 'acct_after.txt'
        Start-Process -FilePath 'cmd.exe' -ArgumentList ('/d /c echo TEMP=[%TEMP%] TMP=[%TMP%]> "' + $o1 + '"') -Credential $cred -LoadUserProfile -WorkingDirectory $env:SystemRoot -WindowStyle Hidden -Wait
        $sid = (New-Object Security.Principal.NTAccount($user)).Translate([Security.Principal.SecurityIdentifier]).Value
        Start-Process -FilePath 'reg.exe' -ArgumentList ('add HKCU\Environment /v TEMP /t REG_SZ /d "' + $uncDir + '" /f') -Credential $cred -LoadUserProfile -WorkingDirectory $env:SystemRoot -WindowStyle Hidden -Wait
        Start-Process -FilePath 'cmd.exe' -ArgumentList ('/d /c echo TEMP=[%TEMP%] TMP=[%TMP%]> "' + $o2 + '"') -Credential $cred -LoadUserProfile -WorkingDirectory $env:SystemRoot -WindowStyle Hidden -Wait
        $b = ''; $a = ''
        if (Test-Path -LiteralPath $o1) { $b = ([IO.File]::ReadAllText($o1)).Trim() }
        if (Test-Path -LiteralPath $o2) { $a = ([IO.File]::ReadAllText($o2)).Trim() }
        Write-Host ("MEASURED a new process of another account, stored TEMP as Windows made it: $b")
        Write-Host ("MEASURED a new process of that account after its stored TEMP was set to ${uncDir}: $a")
    } catch {
        Write-Host ('[ SKIP ] the other-account measurement did not run on this runner: ' + $_.Exception.Message)
    }
} finally {
    $ErrorActionPreference = 'Continue'
    $env:TEMP = $keepTemp; $env:TMP = $keepTmp; $env:LOCALAPPDATA = $keepLad; $env:USERPROFILE = $keepUp
    if ($storedSet) {
        if ($null -eq $storedOld) { Remove-ItemProperty -LiteralPath 'HKCU:\Environment' -Name 'TEMP' -ErrorAction SilentlyContinue }
        else { Set-ItemProperty -LiteralPath 'HKCU:\Environment' -Name 'TEMP' -Value $storedOld -Type $storedKind -ErrorAction SilentlyContinue }
    }
    if ($mapped) { & cmd.exe /d /c ('net use ' + $letter + ': /delete /y >nul 2>&1') }
    foreach ($p in $probes) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }
    if ($sid) {
        for ($i = 0; $i -lt 30 -and (@([Microsoft.Win32.Registry]::Users.GetSubKeyNames()) -contains $sid); $i++) { Start-Sleep -Seconds 1 }
        Get-CimInstance Win32_UserProfile -Filter ("SID='" + $sid + "'") -ErrorAction SilentlyContinue | Remove-CimInstance -ErrorAction SilentlyContinue
    }
    Remove-LocalUser -Name $user -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
Complete-Expectations 'the temporary-folder guard'
exit 0
