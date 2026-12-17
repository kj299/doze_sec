# noadmin_smoke.ps1 -- run doze_sec_noAdmin.bat as a REAL standard (non-admin)
# user and assert the non-admin contract. The detection harness covers the
# elevated/adaptive path of both bats; this covers the path CI never executed
# before (design memo section 7): IS_ADMIN=0, checks deferred, PARTIAL section
# verdicts, exit-code 6/8 semantics, and the Option B ledger consistency net
# under deferral.
#
# Runs elevated (it creates the user and plants HKLM state); the AUDIT itself
# runs as the standard user via Start-Process -Credential (CreateProcessWithLogonW,
# needs the seclogon service).
#
# Two audit runs:
#   Run 1 (no plant) goes THROUGH tests\field_test.ps1, launched as the standard
#          user -- the script a person runs on their own machine, on the path
#          a standard user takes. CI had only ever run field_test elevated, and
#          the script's own standard-user path carried two bugs no runner had
#          seen: it demanded the read-only restore-point skip that the token
#          can never reach (FAIL on every standard-user field run), and an
#          explicit -BatPath doze_sec_noAdmin.bat dropped -noAdmin. field_test
#          must exit 0 and print its proof lines; then the report it produced
#          is held to the contract below. Its exit code must honor the partial-audit contract as the
#          bat defines it -- 8 when ledger MAXSEV is CRITICAL; else 6 when
#          a reboot is pending (4, escalated); else 2 when it is WARNING (the
#          ledger-derived verdict is never discarded); else 6 (nothing
#          raised, escalated from 0) -- and at least one section must report
#          PARTIAL (deferred checks). Every ledger row must have a printed
#          [CRITICAL]/[WARNING] line in its section: a check the token cannot
#          perform is DEFERRED, never a finding.
#   Run 2 (WDigest UseLogonCredential=1 planted as admin): HKLM is world-
#          readable, so the NON-ADMIN audit must still detect it, raise
#          CRITICAL|12| in the ledger, and exit 8 (CRITICAL outranks 6).
#
# The test user is named "dz o'smoke": an apostrophe AND a space, as in
# "Mary O'Brien". A standard user's output folder, report, ledger, remediation
# scripts, temp folder and APPDATA all live under the profile, and the bats
# used to paste paths between single quotes into the PowerShell they run, so
# for such a user the dashboard (and with it everything the remediation
# script holds past its header), the [CRITICAL] census and the Section 11
# history check were parse errors that printed nothing. Run 1 asserts the
# dashboard printed and filled in the remediation script; a
# PowerShell history planted in the profile before run 2 must show in its
# Section 11.
#
# Windows PowerShell 5.1 compatible. Never touches Userinit/UAC/event logs.

param(
    [string]$BatPath  = '.\doze_sec_noAdmin.bat',
    [string]$UserName = "dz o'smoke",
    [int]$TimeoutSec  = 900
)

$ErrorActionPreference = 'Stop'

# Blast-radius manifest (checked by tests\safety_invariants.ps1): everything
# this smoke test changes on the host, and which risk axes it can touch. A
# plant verb below (New-LocalUser, icacls, Set-Service, WDigest) with no
# matching kind here fails the build.
$Touches = @(
    'account:local user "dz o''smoke" (created for the run, removed in finally; a pre-existing user of that name is REMOVED first)',
    'file:<the test user''s profile>\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt (planted before run 2 in the profile created for the run)',
    'service:seclogon startup type -> Manual and started (not reverted; Manual is the Windows default)',
    'file:<repo> ACL grant BUILTIN\Users (OI)(CI)RX (not reverted; read/execute on a checkout)',
    'registry:HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential (restored to the prior value in finally)',
    'defender:ASR rule 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 (the LSASS rule) set to Audit mode before run 2, only when the runner has no setting for it; removed in finally',
    'service:dzsmoke_dacl (a demand-start service whose DACL denies BUILTIN\Users, never started; deleted in finally)',
    'registry:HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\dzsmoke_ifeo.exe (an empty IFEO subkey whose DACL denies BUILTIN\Users ReadKey; no Debugger value; deleted in finally)'
)
$Affects = @('defense')

$fail = 0

$bat  = (Resolve-Path -LiteralPath $BatPath).Path
$repo = Split-Path -Parent $bat

function Invoke-NonAdminAudit {
    param([System.Management.Automation.PSCredential]$Cred, [string]$Label)
    $out = Join-Path $env:TEMP ("dz_noadmin_{0}_out.txt" -f $Label)
    $err = Join-Path $env:TEMP ("dz_noadmin_{0}_err.txt" -f $Label)
    Remove-Item $out, $err -Force -EA SilentlyContinue
    # cmd /c "<bat>" <flags>: -noAdmin selects the partial-audit path (without
    # it a non-elevated run aborts FATAL); -dev because CI runners are Server
    # SKUs; -noConsoleLog avoids the tee re-exec so the exit code is direct.
    $p = Start-Process -FilePath $env:ComSpec `
        -ArgumentList '/c', ('"{0}" -noAdmin -dev -sdu -nosrp -noConsoleLog -selftest' -f $bat) `
        -Credential $Cred -LoadUserProfile -WorkingDirectory $repo `
        -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
    # Cache the handle NOW: a -PassThru Process object acquires it lazily, and
    # once the process has exited it cannot -- ExitCode then reads as $null.
    $null = $p.Handle
    if (-not $p.WaitForExit($TimeoutSec * 1000)) {
        & taskkill /T /F /PID $p.Id 2>$null | Out-Null
        throw ("audit run '{0}' hung past {1}s -- killed" -f $Label, $TimeoutSec)
    }
    return $p.ExitCode
}

# tests\field_test.ps1 as the standard user: -readonly, no -selftest (a real
# run, as a person would make it), output under the user's own SecurityAudit.
function Invoke-NonAdminFieldTest {
    param([System.Management.Automation.PSCredential]$Cred, [string]$Label)
    $out = Join-Path $env:TEMP ("dz_noadmin_{0}_ft_out.txt" -f $Label)
    $err = Join-Path $env:TEMP ("dz_noadmin_{0}_ft_err.txt" -f $Label)
    Remove-Item $out, $err -Force -EA SilentlyContinue
    $ft = Join-Path $repo 'tests\field_test.ps1'
    $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $p = Start-Process -FilePath $ps `
        -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $ft), '-NoConsoleLog' `
        -Credential $Cred -LoadUserProfile -WorkingDirectory $repo `
        -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
    $null = $p.Handle
    if (-not $p.WaitForExit($TimeoutSec * 1000)) {
        & taskkill /T /F /PID $p.Id 2>$null | Out-Null
        throw ("field_test run '{0}' hung past {1}s -- killed" -f $Label, $TimeoutSec)
    }
    $text = ''
    if (Test-Path -LiteralPath $out) { $text = [IO.File]::ReadAllText($out) }
    if (Test-Path -LiteralPath $err) { $text += "`n" + [IO.File]::ReadAllText($err) }
    return @{ Exit = $p.ExitCode; Out = $text }
}

function Get-NewestFile {
    param([string]$Dir, [string]$Filter)
    Get-ChildItem -LiteralPath $Dir -Filter $Filter -EA SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
}

function Assert {
    param([bool]$Cond, [string]$OkMsg, [string]$FailMsg)
    if ($Cond) { Write-Host ("  [ OK       ] {0}" -f $OkMsg) }
    else       { Write-Host ("  [ REGRESS  ] {0}" -f $FailMsg); $script:fail++ }
}

# Shared ledger-vs-report consistency net (Option B), same rules as the
# detection harness but tolerant of PARTIAL verdicts (deferral is clean).
function Assert-LedgerConsistency {
    param([string]$Text, [string[]]$Ledger, [string]$Label)
    # Print every row, so a count that moves can be explained from the log
    # alone (run 437 counted 13 on a clean runner and the log could not say
    # which row was new).
    $rows = @($Ledger | Where-Object { $_ })
    if ($rows.Count -eq 0) { Write-Host ("  MEASURED: {0} ledger is empty" -f $Label) }
    $rn = 0
    foreach ($row in $rows) {
        $rn++
        $shown = ($row -replace '[\x00-\x1F\x7F]', ' ')
        if ($shown.Length -gt 300) { $shown = $shown.Substring(0, 300) + '...' }
        Write-Host ("  MEASURED: {0} ledger row {1}: {2}" -f $Label, $rn, $shown)
    }
    $secBad = 0
    for ($n = 1; $n -le 18; $n++) {
        $inLedger = [bool](@($Ledger | Where-Object { $_ -match ('^(CRITICAL|WARNING)\|{0}\|' -f $n) }).Count)
        $issues = [bool]([regex]::IsMatch($Text, ('\[SECTION {0}/18 RESULT: ISSUES FOUND' -f $n)))
        if ($inLedger -ne $issues) {
            Write-Host ("  [ REGRESS  ] {0}: Section {1} ledger findings={2} but verdict issues={3}" -f $Label, $n, $inLedger, $issues)
            $secBad++
        }
    }
    Assert ($secBad -eq 0) ("{0}: all 18 section verdicts agree with the ledger (PARTIAL counts as clean)" -f $Label) `
                           ("{0}: {1} section verdict(s) diverged from the ledger" -f $Label, $secBad)
    $fcM = [regex]::Match($Text, '(?m)^\s*FINDINGS COUNTED:\s*(\d+)')
    Assert ($fcM.Success -and ([int]$fcM.Groups[1].Value) -eq @($Ledger).Count) `
        ("{0}: FINDINGS COUNTED ({1}) equals the ledger line count" -f $Label, @($Ledger).Count) `
        ("{0}: FINDINGS COUNTED '{1}' != ledger line count {2}" -f $Label, $fcM.Groups[1].Value, @($Ledger).Count)
    $lgMax = 'NONE'
    if (@($Ledger | Where-Object { $_ -like 'CRITICAL|*' }).Count) { $lgMax = 'CRITICAL' }
    elseif (@($Ledger).Count) { $lgMax = 'WARNING' }
    $ftMax = [regex]::Match($Text, '(?m)^\s*LEDGER MAXSEV:\s*(\S+)')
    Assert ($ftMax.Success -and $ftMax.Groups[1].Value -eq $lgMax) `
        ("{0}: footer LEDGER MAXSEV ({1}) matches ledger contents" -f $Label, $lgMax) `
        ("{0}: footer LEDGER MAXSEV '{1}' disagrees with ledger '{2}'" -f $Label, $ftMax.Groups[1].Value, $lgMax)
    # Every helper must reach its end on this runner: a "produced no verdict"
    # row is a helper that died (or a token path that skips its done marker).
    $nvLines = @(($Text -split "`r?`n") | Where-Object { $_ -match '^\[WARNING\] .* produced no verdict -- NOT performed' })
    Assert ($nvLines.Count -eq 0) `
        ("{0}: every helper reached its end (no 'produced no verdict' line)" -f $Label) `
        ("{0}: {1} helper(s) produced no verdict: {2}" -f $Label, $nvLines.Count, (($nvLines | ForEach-Object { $_.Trim() }) -join ' | '))
    $alarmLines = @(($Text -split "`r?`n") | Where-Object { $_ -match 'a raise is missing|an in-section raise is missing' })
    Assert ($alarmLines.Count -eq 0) `
        ("{0}: no ledger-divergence alarm fired" -f $Label) `
        ("{0}: a ledger-divergence alarm fired under non-admin deferral" -f $Label)
    if ($alarmLines.Count) {
        # A REGRESS that does not quote what it matched sends the reader to an
        # artifact the next machine may not be able to fetch. Quote the alarm
        # and its two inputs: the report's own [CRITICAL] lines (the census)
        # and the dashboard's CRITICAL tiles.
        foreach ($al in $alarmLines) { Write-Host ("               alarm: {0}" -f $al.Trim()) }
        foreach ($cl in @(($Text -split "`r?`n") | Where-Object { $_ -match '^\[CRITICAL\]' })) { Write-Host ("               census: {0}" -f $cl.Trim()) }
        foreach ($tl in @(($Text -split "`r?`n") | Where-Object { $_ -match '\[!! CRITICAL !!\]' })) { Write-Host ("               dashboard: {0}" -f $tl.Trim()) }
    }
    # THE INVERSE of "printed but not raised": every ledger row must be
    # visible in its section as a [CRITICAL]/[WARNING] line. The standard-user
    # field run 2026-09-24 21:03 carried two rows -- "records missing with no
    # clear event" and "rootkit indicator" -- raised from checks that printed
    # only [SKIPPED] (needs admin). A check the token cannot perform is a
    # deferral, never a finding; a row nobody can see is a finding the reader
    # cannot act on. Section bodies are walked from the line-anchored banner
    # to the verdict, so the TOP FINDINGS block cannot satisfy this.
    $printed = @{}
    $cur = 0
    foreach ($ln in ($Text -split "\r?\n")) {
        $b = [regex]::Match($ln, '^\s*\[(\d{1,2})/18\]\s')
        if ($b.Success) { $cur = [int]$b.Groups[1].Value; continue }
        if ($cur -eq 0) { continue }
        if ($ln -match '^\s*\[SECTION (\d{1,2})/18 RESULT:') { $cur = 0; continue }
        if ($ln -match '^\s*\[(CRITICAL|WARNING)\]') { $printed[[string]$cur] = $true }
    }
    $unseen = @()
    foreach ($row in @($Ledger)) {
        $f = $row.Split('|')
        if ($f.Length -lt 3) { continue }
        if ($f[0] -notmatch '^(CRITICAL|WARNING)$' -or $f[1] -notmatch '^\d{1,2}$') { continue }
        if (-not $printed.ContainsKey($f[1])) { $unseen += $row }
    }
    Assert ($unseen.Count -eq 0) ("{0}: every ledger row has a printed [CRITICAL]/[WARNING] line in its section" -f $Label) `
                                ("{0}: {1} ledger row(s) raised from a check that printed no finding line (a deferral or a [SKIPPED] reported as a finding): {2}" -f $Label, $unseen.Count, ($unseen -join ' ; '))
    return $lgMax
}

$wdKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
$asrRule = '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'
$asrPlanted = $false
$wdPrior = (Get-ItemProperty -LiteralPath $wdKey -Name UseLogonCredential -EA SilentlyContinue).UseLogonCredential
$userCreated = $false
$daclCreated = $false
$ifeoCreated = $false
$ifeoKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\dzsmoke_ifeo.exe'
$artDir = Join-Path $repo 'noadmin-smoke-output'

try {
    # CreateProcessWithLogonW is backed by the Secondary Logon service.
    Set-Service seclogon -StartupType Manual -EA SilentlyContinue
    Start-Service seclogon -EA SilentlyContinue

    $pwPlain = 'Dz1!' + [guid]::NewGuid().ToString('N')
    $pw = ConvertTo-SecureString $pwPlain -AsPlainText -Force
    if (Get-LocalUser -Name $UserName -EA SilentlyContinue) { Remove-LocalUser -Name $UserName }
    New-LocalUser -Name $UserName -Password $pw -PasswordNeverExpires -AccountNeverExpires | Out-Null
    Add-LocalGroupMember -Group 'Users' -Member $UserName
    $userCreated = $true
    # BUILTIN\Users (S-1-5-32-545) needs read+execute on the checkout to run
    # the bat and its tools\*.ps1 helpers. Inherited grant at the repo root.
    & icacls $repo /grant '*S-1-5-32-545:(OI)(CI)RX' /Q | Out-Null
    $cred = New-Object System.Management.Automation.PSCredential($UserName, $pw)

    # A service whose DACL denies BUILTIN\Users is in the registry and absent
    # from Get-Service and Win32_Service for a standard user -- the rootkit
    # shape. Windows 11's own ZTHelper ships this way, and the first
    # standard-user field run (2026-09-24) reported it as CRITICAL, exit 8.
    # Never started; demand-start; deleted in finally.
    & sc.exe create dzsmoke_dacl binPath= 'C:\Windows\System32\cmd.exe /c rem dz_selftest_dacl' start= demand | Out-Null
    & sc.exe sdset dzsmoke_dacl 'D:(D;;CCLCSWRPWPDTLOCRRC;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)' | Out-Null
    $daclCreated = $true

    # An IFEO subkey a standard user cannot open. persistence_eval enumerated
    # with -EA Stop, so one such subkey lost the whole Debugger-hijack check
    # ([SKIPPED]) on both standard-user field runs of 2026-09-24. No Debugger
    # value: the plant is the ACL, not a hijack. Removed in finally.
    New-Item -Path $ifeoKey -Force | Out-Null
    $ifeoAcl = Get-Acl -Path $ifeoKey
    $ifeoAcl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule('BUILTIN\Users', 'ReadKey', 'Deny')))
    Set-Acl -Path $ifeoKey -AclObject $ifeoAcl
    $ifeoCreated = $true

    Write-Host ""
    Write-Host "== Run 1: standard user, no plants, through tests\field_test.ps1 (the script a person runs) =="
    $ft1 = Invoke-NonAdminFieldTest -Cred $cred -Label 'run1'
    $ftLines = @($ft1.Out -split "\r?\n")
    foreach ($ln in $ftLines) { if ($ln -match '^\s*(\[OK     \]|\[FAIL   \]|\[SKIP   \]|\[ADVISE \]|== |FAIL:|OK:)') { Write-Host ("    ft| " + $ln.TrimEnd()) } }
    $m = [regex]::Match($ft1.Out, '== Audit finished: exit code (\d+)')
    if (-not $m.Success) { throw ("field_test did not report the audit's exit code (field_test exit {0}); output starts: {1}" -f $ft1.Exit, (($ftLines | Select-Object -First 20) -join ' | ')) }
    $code1 = [int]$m.Groups[1].Value
    $sid = (Get-LocalUser -Name $UserName).SID.Value
    $prof = (Get-CimInstance Win32_UserProfile -Filter "SID='$sid'").LocalPath
    if (-not $prof) { throw "no profile materialized for $UserName -- -LoadUserProfile failed" }
    $outDir1 = Join-Path $prof 'SecurityAudit'           # field_test's real run (no -selftest): the path a person takes
    $outDir  = Join-Path $prof 'SecurityAudit\selftest'  # run 2 plants, so it is quarantined
    $report1 = Get-NewestFile -Dir $outDir1 -Filter 'SecurityReport_*.txt'
    if (-not $report1) { throw "run 1 produced no report under $outDir1 (audit exit $code1, field_test exit $($ft1.Exit))" }
    $text1 = Get-Content -LiteralPath $report1.FullName -Raw
    $ledger1File = Get-NewestFile -Dir $outDir1 -Filter 'SecurityReport_*.ledger'
    $ledger1 = if ($ledger1File) { @(Get-Content -LiteralPath $ledger1File.FullName -EA SilentlyContinue) } else { @() }

    # The user's own paths hold an apostrophe and a space, or this proves
    # nothing about them.
    if ($outDir1.IndexOf("'") -lt 0 -or $outDir1.IndexOf(' ') -lt 0) { throw ("the test profile path '{0}' holds no apostrophe or no space -- the apostrophe assertions below would test nothing" -f $outDir1) }
    Assert ($text1 -match 'DASHBOARD CHECKS PASSED') `
        "the dashboard printed for a user whose profile path holds an apostrophe" `
        "no dashboard status line: the dashboard script did not run for a profile path holding an apostrophe"
    # Stage 1 by name: the _enforce and _undo scripts are written after it.
    # Its safety header is written by cmd BEFORE the dashboard runs, so the
    # file existing proves nothing: only the dashboard writes its closing
    # line, so that line is what shows the dashboard filled it in.
    $rem1 = @(Get-ChildItem -LiteralPath $outDir1 -Filter 'Remediation_*.ps1' -File -EA SilentlyContinue | Where-Object { $_.Name -notmatch '_(enforce|undo)\.ps1$' } | Sort-Object LastWriteTime -Descending | Select-Object -First 1)[0]
    $remOk = $false
    if ($rem1) {
        $rt = $null; $re = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($rem1.FullName, [ref]$rt, [ref]$re)
        $remOk = (-not $re -or $re.Count -eq 0) -and ([IO.File]::ReadAllText($rem1.FullName) -match 'All queued commands applied')
    }
    Assert $remOk `
        "the dashboard filled in the remediation script (its closing line is there and the file parses) for a user whose profile path holds an apostrophe" `
        ("the stage-1 remediation script under {0} is missing, does not parse, or holds only the header cmd writes before the dashboard runs" -f $outDir1)
    Assert ($text1 -notmatch "census could not run") `
        'the [CRITICAL]-line census ran (it reads the report path from the environment)' `
        "the [CRITICAL]-line census could not run on a profile path holding an apostrophe"

    # The console log of a -noAdmin run belongs in the user's own SecurityAudit
    # folder, beside the report. It used to go to C:\SecurityAudit whatever the
    # token, so a standard-user run that promises to write only its own output
    # folder also created a folder at the root of C:. "-noAdmin -help" stops
    # right after the wrapper has opened the log, so this costs seconds.
    $tLog = (Get-Date).AddSeconds(-2)
    $logOut = Join-Path $env:TEMP 'dz_noadmin_consolelog_out.txt'
    $pl = Start-Process -FilePath $env:ComSpec -ArgumentList '/c', ('"{0}" -noAdmin -help' -f $bat) `
        -Credential $cred -LoadUserProfile -WorkingDirectory $repo `
        -RedirectStandardOutput $logOut -RedirectStandardError ($logOut + '.err') -PassThru
    $null = $pl.Handle
    if (-not $pl.WaitForExit(120000)) { & taskkill /T /F /PID $pl.Id 2>$null | Out-Null; throw 'the "-noAdmin -help" console-log run hung' }
    $userLogs = @(Get-ChildItem -LiteralPath $outDir1 -Filter 'AuditConsole_*.log' -EA SilentlyContinue | Where-Object { $_.LastWriteTime -ge $tLog })
    $rootLogs = @(Get-ChildItem -LiteralPath 'C:\SecurityAudit' -Filter 'AuditConsole_*.log' -EA SilentlyContinue | Where-Object { $_.LastWriteTime -ge $tLog })
    Assert ($userLogs.Count -ge 1) ("a -noAdmin run's console log lands in the user's own folder ({0})" -f $outDir1) `
        ("no new AuditConsole_*.log under {0} after a -noAdmin run (console output: {1})" -f $outDir1, ((Get-Content -LiteralPath $logOut -EA SilentlyContinue | Select-Object -First 3) -join ' | '))
    Assert ($rootLogs.Count -eq 0) 'a -noAdmin run writes no console log at C:\SecurityAudit' `
        ("a -noAdmin run wrote {0} at C:\SecurityAudit -- outside the folder a standard-user run promises to write" -f (($rootLogs | ForEach-Object { $_.Name }) -join ', '))
    Remove-Item -LiteralPath $logOut, ($logOut + '.err') -Force -EA SilentlyContinue

    # field_test's own verdict on the standard-user path: exit 0, no [FAIL]
    # line, and its proof lines actually executed (not skipped).
    Assert ($ft1.Exit -eq 0) 'field_test.ps1 (the script a person runs) passed on the standard-user path' `
                             ("field_test.ps1 exited {0} on the standard-user path (see the ft| lines above)" -f $ft1.Exit)
    Assert ($ft1.Out -notmatch '\[FAIL') 'field_test printed no [FAIL] line' 'field_test printed a [FAIL] line (see the ft| lines above)'
    foreach ($must in @('RunOnce resume key: absent after the run', 'report carries the READ-ONLY banner', 'report carries no TEST RUN banner',
                        'read-only skip declared: RunOnce resume key not created', 'read-only skip declared: restore point deferred (needs admin)',
                        'no known benign look-alike is reported above')) {
        Assert ($ft1.Out -match [regex]::Escape($must)) ("field_test proof line executed: {0}" -f $must) ("field_test output lacks the proof line: {0}" -f $must)
    }

    Assert ($text1 -match '(?m)^\s*Admin\s+:\s+0') `
        'audit really ran non-admin (report says Admin : 0)' `
        'report does not say Admin : 0 -- the run was NOT non-admin; job is testing the wrong path'
    Assert ($text1 -match '\[SECTION \d+/18 RESULT: PARTIAL') `
        'at least one section reports PARTIAL (deferred non-admin checks)' `
        'no PARTIAL section verdict -- the deferral path did not engage'
    # The DACL-restricted service: named as not enumerable, never CRITICAL.
    Assert ($text1 -match '\[INFO\] \d+ service\(s\) registered but not enumerable from a standard-user token: [^\r\n]*dzsmoke_dacl') `
        'a DACL-restricted service is stated as not enumerable from this token, by name' `
        'the DACL-restricted service was not reported as not-enumerable (silently cleared, or absent)'
    Assert ($text1 -notmatch '\[CRITICAL\] Service present in the registry') `
        'no rootkit CRITICAL for a service the token merely cannot enumerate' `
        'a DACL-restricted service was reported as a hidden service (CRITICAL) on a standard-user run'
    # Section 16 declares what it could not do, and the coverage block does
    # not certify auditing it never checked.
    Assert ($text1 -match 'DEFERRED - ADMIN REQUIRED\] auditpol') `
        'audit-policy check declared DEFERRED (auditpol needs admin)' `
        'audit-policy check skipped silently on the standard-user path'
    Assert ($text1 -match 'Audit visibility\s+: NOT VERIFIED') `
        'coverage block reads Audit visibility : NOT VERIFIED' `
        'coverage block certifies audit visibility for a check that did not run'
    Assert ($text1 -match 'record numbering is consistent') `
        'the event-log gap check ran unelevated (readable logs graded)' `
        'the event-log gap check did not run on the standard-user path'
    # A check the token cannot perform is DEFERRED -- named, counted, never a
    # ledger row. The field run raised "records missing with no clear event"
    # (Section 16) and "rootkit indicator" (Section 17) for the Security log
    # and the TaskCache a standard user cannot read, with nothing printed.
    Assert ($text1 -match '\[DEFERRED - ADMIN REQUIRED\] Log ''Security'' needs administrator rights') `
        'the Security log is declared DEFERRED on the standard-user path, not skipped-and-raised' `
        'the Security log was not declared DEFERRED (it was skipped silently, or raised as a finding)'
    # BitLocker needs admin. The field run on 2026-10-03 declared it DEFERRED and
    # then re-ran the cmdlet four lines later, printing a [SKIPPED] line for the
    # same gap -- 'Checks SKIPPED : 1' and a TOP FINDINGS coverage note for a
    # check already counted as deferred. One declaration; the tile reads it.
    Assert ($text1 -match '\[DEFERRED - ADMIN REQUIRED\] Get-BitLockerVolume and manage-bde require admin') `
        'BitLocker is declared DEFERRED on the standard-user path' `
        'BitLocker was not declared DEFERRED on the standard-user path'
    Assert ($text1 -notmatch '\[SKIPPED\] BitLocker status unavailable') `
        'BitLocker is declared once (no second [SKIPPED] line for the same deferral)' `
        'BitLocker printed a [SKIPPED] line after its DEFERRED one -- the same gap counted twice'
    Assert ($text1 -match '\[\s+INFO\s+\]\s+BitLocker status check deferred \(requires admin\)') `
        'the BitLocker tile reads deferred' `
        'the BitLocker tile does not read deferred on a standard-user run'
    Assert ($text1 -match '\[DEFERRED - ADMIN REQUIRED\] TaskCache registry or Task Scheduler not readable from a standard-user token') `
        'the TaskCache hidden-task check is declared DEFERRED on the standard-user path' `
        'the TaskCache hidden-task check was not declared DEFERRED (skipped silently, or raised as a rootkit indicator)'
    # lsass can never be opened from a standard-user token; with LSA Protection
    # off that denial printed [WARNING] and raised a T1055 row until 2026-10-03
    # (found by reading which raised-gap lines this path could print, not by a
    # field run: the owner's laptop has RunAsPPL=1 and takes the [OK] branch).
    # The runner's RunAsPPL state is not pinned, so either declared branch is
    # accepted; the raised WARNING never is.
    Assert ($text1 -notmatch '\[WARNING\] lsass module enumeration denied') `
        'the lsass denial is never raised as a finding on the standard-user path' `
        'the lsass denial was raised as a WARNING on a standard-user run (the token, not the machine)'
    Assert ($text1 -match '\[DEFERRED - ADMIN REQUIRED\] lsass modules are not readable from a standard-user token|\[OK\] lsass modules not enumerable -- consistent with LSA Protection') `
        'the lsass denial is declared: DEFERRED (LSA Protection off) or [OK] (LSA Protection on)' `
        'the lsass denial was neither deferred nor explained by LSA Protection'
    if ($text1 -notmatch '\[DEFERRED - ADMIN REQUIRED\] lsass modules are not readable from a standard-user token|\[OK\] lsass modules not enumerable -- consistent with LSA Protection') {
        # Quote the block so the failure diagnoses itself (the artifact that holds
        # the report cannot be fetched from every machine; the #225 alarm quoting
        # is what finally named the intermittent CRIT tile).
        $mi = [regex]::Match($text1, '(?s)--- \[T1055/T1574\] Loaded-module inspection.*?(?=\r?\n\s*\[SECTION 4/18 RESULT|\r?\n\s*--- )')
        $miLines = if ($mi.Success) { @($mi.Value -split "\r?\n" | Select-Object -First 40) } else { @('(no "--- [T1055/T1574] Loaded-module inspection" header in the report at all)') }
        foreach ($ml in $miLines) { Write-Host ("               module_inspect: {0}" -f $ml.TrimEnd()) }
        $t1055 = @($ledger1 | Where-Object { $_ -match '^\w+\|4\|T1055\|' })
        foreach ($row in $t1055) { Write-Host ("               ledger: {0}" -f $row) }
    }
    # The LSASS PPL tile states Section 12's verdict. It used to re-read
    # RunAsPPL and grade an explicit 0 as CRIT where the section raises
    # WARNING, which is what the intermittent ledger-divergence alarm of
    # 2026-10-02/03 was (runner images differ in whether the value is absent
    # or an explicit 0). A CRIT tile with no CRITICAL row can never be right.
    Assert ($text1 -notmatch '\[!! CRITICAL !!\]\s+LSASS PPL') `
        'the LSASS PPL tile never out-grades Section 12 (no CRIT tile)' `
        'the dashboard graded LSASS PPL as CRIT while Section 12 raises WARNING for it'
    Assert ($text1 -match 'LSASS (PPL|protection)[^\r\n]*Section 12') `
        'the LSASS PPL tile names Section 12 as its source' `
        'the LSASS PPL tile does not state the verdict Section 12 reached'
    # Section 12 decides LSA Protection on the boot event first (WinInit Event
    # 12) and the registry second, measured once in Section 4; its line must
    # name the event either way (found, absent since boot, or not consultable).
    Assert ($text1 -match 'WinInit Event 12') `
        'Section 12 names WinInit Event 12 as the evidence it consulted for LSA Protection' `
        'Section 12 graded LSA Protection without naming the boot event (registry-only reading is back)'
    # The System log IS readable from this token, so a genuine System-log
    # clear (the runner image carries one) is a real row -- with its line
    # printed. Nothing about the Security log may be raised from here.
    $lc16 = @($ledger1 | Where-Object { $_ -match '^\w+\|16\|T1070\.001\|' -and $_ -notmatch '\|Event log cleared \(Event 104\)$' })
    Assert (-not $lc16.Count) `
        'no T1070.001 row for a Security log the token cannot list' `
        ("a Security-log T1070.001 row was raised on a standard-user run: {0}" -f ($lc16 -join ' ; '))
    if (@($ledger1 | Where-Object { $_ -match '\|16\|T1070\.001\|Event log cleared \(Event 104\)$' }).Count) {
        Assert ($text1 -match '(?m)^\[WARNING\] (System event log|Event log ''[^'']+'') was cleared at ') `
            'the System-log clear row has its printed line' `
            'a System-log clear row was raised with no printed WARNING line'
    }
    # WMI permanent subscriptions (Section 17) on this token: Authenticated
    # Users can normally query root\subscription, so the check either RAN
    # ([OK] or a finding) or -- only on access denied -- deferred. A failed
    # query is a raised gap, never the old unraised [SKIPPED].
    $wmiRan = $text1 -match '(?m)^\[OK\] No non-default WMI EventFilter subscriptions'
    $wmiDef = $text1 -match '(?m)^\[DEFERRED - ADMIN REQUIRED\] WMI EventFilter check'
    $wmiGap = $text1 -match '(?m)^\[WARNING\] WMI EventFilter check NOT performed'
    Assert ($text1 -notmatch '\[SKIPPED\] WMI subscription query failed') `
        'no unraised [SKIPPED] for a failed WMI subscription query' `
        'the old unraised [SKIPPED] WMI line is back -- a failed query would reach no ledger row'
    Assert ($wmiRan -or $wmiDef -or $wmiGap) `
        ('the WMI subscription check stated what it did on a standard-user token (ran={0} deferred={1} gap={2})' -f $wmiRan, $wmiDef, $wmiGap) `
        'the WMI subscription check printed neither a result, a deferral nor a gap'
    if ($wmiGap) {
        Assert (@($ledger1 | Where-Object { $_ -match '\|17\|T1546\.003\|WMI subscription checks NOT performed' }).Count -gt 0) `
            'the WMI gap printed on a standard-user token has its ledger row' `
            'a WMI NOT-performed line was printed with no ledger row'
    }
    if ($wmiDef) {
        Assert (-not @($ledger1 | Where-Object { $_ -match '\|17\|T1546\.003\|WMI subscription checks NOT performed' }).Count) `
            'a WMI deferral is not a ledger row' `
            'a WMI deferral was raised as a ledger row'
    }
    # Firewall (Section 8) and SMBv1 (Section 10) on this token. The old inline
    # lines printed an unraised [SKIPPED] whenever their cmdlet failed, and
    # Get-SmbServerConfiguration ALWAYS fails for a standard user. Each check
    # now either ran (from any source this token can read), deferred (every
    # failure access denied), or printed a raised gap -- and its tile says
    # which, never PASS for a state that was not read.
    foreach ($c in @(
        @{ Name = 'firewall'; Ran = '(?m)^\[OK\] All firewall profiles enabled|(?m)^\[CRITICAL\] Firewall (service )?DISABLED'; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] Firewall-state check'; Gap = '(?m)^\[WARNING\] Firewall-state check NOT performed'; Row = '\|8\|T1562\.004\|Firewall-state check NOT performed'; Old = '\[SKIPPED\] Get-NetFirewallProfile unavailable'; Tile = 'Firewall state: NOT graded'; Pass = '(?m)^\s*\[\s*OK\s*\]\s+All firewall profiles enabled' },
        @{ Name = 'WinRM'; Ran = '(?m)^\[OK\] WinRM (not running|service not present)|(?m)^\[WARNING\] WinRM RUNNING'; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] WinRM check'; Gap = '(?m)^\[WARNING\] WinRM check NOT performed'; Row = '\|10\|T1021\.006\|WinRM check NOT performed'; Old = '(?m)^\[OK\] WinRM not running\.\s*$'; Tile = 'WinRM: NOT graded'; Pass = '(?m)^\s*\[\s*OK\s*\]\s+WinRM (not running|service not present) \(Section 10\)' },
        @{ Name = 'SMBv1'; Ran = '(?m)^\[OK\] SMBv1 (disabled|server component not installed)|(?m)^\[CRITICAL\] SMBv1 ENABLED|(?m)^\[WARNING\] SMBv1 server component INSTALLED'; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] SMBv1 check'; Gap = '(?m)^\[WARNING\] SMBv1 check NOT performed'; Row = '\|10\|T1210\|SMBv1 check NOT performed'; Old = '\[SKIPPED\] SMBv1 state unavailable'; Tile = 'SMBv1 state: NOT graded'; Pass = '(?m)^\s*\[\s*OK\s*\]\s+SMBv1 (disabled|server component)' })) {
        $ran = $text1 -match $c.Ran; $def = $text1 -match $c.Def; $gap = $text1 -match $c.Gap
        Write-Host ("  MEASURED: the {0} check on a standard-user token: ran={1} deferred={2} gap={3}" -f $c.Name, $ran, $def, $gap)
        Assert ($text1 -notmatch $c.Old) ('no unraised [SKIPPED] for the {0} check' -f $c.Name) ('the old unraised {0} [SKIPPED] line is back' -f $c.Name)
        Assert ($ran -or $def -or $gap) ('the {0} check stated what it did on a standard-user token' -f $c.Name) ('the {0} check printed neither a result, a deferral nor a gap' -f $c.Name)
        $rows = @($ledger1 | Where-Object { $_ -match $c.Row }).Count
        if ($gap) { Assert ($rows -gt 0) ('the {0} gap has its ledger row' -f $c.Name) ('a {0} NOT-performed line was printed with no ledger row' -f $c.Name) }
        if ($def) {
            Assert ($rows -eq 0) ('a {0} deferral is not a ledger row' -f $c.Name) ('a {0} deferral was raised as a ledger row' -f $c.Name)
            Assert ($text1 -match $c.Tile) ('the {0} tile reads NOT graded when the check deferred' -f $c.Name) ('the {0} tile did not say NOT graded for a deferred check' -f $c.Name)
            Assert ($text1 -notmatch $c.Pass) ('no PASS tile for a {0} state this token could not read' -f $c.Name) ('the dashboard printed a {0} PASS this token could not read' -f $c.Name)
        }
    }
    # RDP (Section 10): HKLM is readable from this token, so it must be
    # GRADED -- no gap row and no "NOT graded" tile.
    Assert ($text1 -match '(?m)^\[OK\] RDP (disabled\.|enabled with NLA\.)|(?m)^\[WARNING\] RDP enabled WITHOUT NLA') `
        'Section 10 graded RDP on a standard-user token' `
        'Section 10 printed no RDP verdict on a standard-user token'
    Assert (-not @($ledger1 | Where-Object { $_ -match '\|10\|T1021\.001\|.*(NOT performed|value missing)' }).Count) `
        'no RDP gap or missing-value row on a standard-user run' `
        ("an RDP gap or missing-value row on a runner: {0}" -f (($ledger1 | Where-Object { $_ -match '\|10\|T1021\.001\|' }) -join ' ; '))
    Assert ($text1 -notmatch 'RDP: NOT graded') 'no NOT-graded RDP tile on a standard-user run' 'the RDP tile read NOT graded for a value a standard user can read'
    # The three file walks (Sections 14 and 17) cover this user's own TEMP
    # and Outlook folder. Each must say what it did: ran, or a raised gap with
    # its row. Never a deferral: a denial in the user's own folder is not
    # explained by the token.
    foreach ($c in @(
        @{ Name = 'alternate-data-stream'; Ran = '(?m)^\[OK\] No suspicious ADS in Temp\.|(?m)^\[WARNING\] Alternate data stream \(T1564\.004\)'; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] Alternate-data-stream check'; Gap = '(?m)^\[WARNING\] Alternate-data-stream check (NOT performed|produced no verdict)'; Row = '\|14\|T1564\.004\|Alternate-data-stream check ' },
        @{ Name = 'oversized HTML/HTA'; Ran = '(?m)^\[OK\] No oversized HTML/HTA files in user TEMP\.|(?m)^\[WARNING\] Large HTML/HTA files in Temp:'; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] Oversized HTML/HTA check'; Gap = '(?m)^\[WARNING\] Oversized HTML/HTA check (NOT performed|produced no verdict)'; Row = '\|17\|T1027\.006\|Oversized HTML/HTA check ' },
        @{ Name = 'Outlook .msg/.oft'; Ran = '(?m)^\[OK\] No (recent Outlook \.msg/\.oft artefacts\.|Outlook data folder for this user)|(?m)^\[WARNING\] Recent Outlook \.msg/\.oft artefacts'; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] Outlook \.msg/\.oft check'; Gap = '(?m)^\[WARNING\] Outlook \.msg/\.oft check (NOT performed|produced no verdict)'; Row = '\|17\|T1566\.001\|Outlook \.msg/\.oft check ' })) {
        $ran = $text1 -match $c.Ran; $def = $text1 -match $c.Def; $gap = $text1 -match $c.Gap
        Write-Host ("  MEASURED: the {0} walk on a standard-user token: ran={1} deferred={2} gap={3}" -f $c.Name, $ran, $def, $gap)
        Assert ($ran -or $def -or $gap) ('the {0} walk stated what it did on a standard-user token' -f $c.Name) ('the {0} walk printed neither a result, a deferral nor a gap' -f $c.Name)
        $rows = @($ledger1 | Where-Object { $_ -match $c.Row }).Count
        if ($gap) { Assert ($rows -gt 0) ('the {0} gap has its ledger row' -f $c.Name) ('a {0} NOT-performed line was printed with no ledger row' -f $c.Name) }
        Assert (-not $def) ('the {0} walk did not defer: a denial in the user''s own folder is a gap' -f $c.Name) ('the {0} walk deferred a folder in the user''s own profile' -f $c.Name)
    }
    Assert ($text1 -notmatch '\[SKIPPED\] TEMP path unavailable') 'no unraised [SKIPPED] for the stream check' 'the old unraised ADS [SKIPPED] line is back'
    # The event-log checks, the accessibility checks and OpenSSH Server: each
    # must say what it did on this token -- ran, deferred (the token is the
    # explanation) or a raised gap with its row. Never silence.
    foreach ($c in @(
        @{ Name = 'AMSI-bypass'; Ran = '(?m)^\[OK\] No AMSI bypass patterns in recent|(?m)^\[WARNING\]\[T1562\.001\] AMSI bypass attempts'; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] AMSI-bypass check'; Gap = '(?m)^\[WARNING\] AMSI-bypass check .*(NOT performed|produced no verdict)'; Row = '\|18\|T1562\.001\|AMSI-bypass check ' },
        @{ Name = 'service-install (7045)'; Ran = '(?m)^\[OK\] No suspicious service installations in recent|(?m)^\[WARNING\]\[T1543\.003\] Suspicious service installations'; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] Service-install check'; Gap = '(?m)^\[WARNING\] Service-install check .*(NOT performed|produced no verdict)'; Row = '\|18\|T1543\.003\|Service-install check ' },
        @{ Name = 'accessibility IFEO'; Ran = '(?m)^\[OK\] No IFEO Debugger hijacks on accessibility binaries\.|(?m)^\[CRITICAL\] IFEO Debugger hijack: '; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] Accessibility IFEO'; Gap = '(?m)^\[WARNING\] Accessibility IFEO check (NOT performed|produced no verdict)'; Row = '\|13\|T1546\.008\|Accessibility IFEO check ' },
        @{ Name = 'ransomware-extension'; Ran = '(?m)^\[OK\] No files with known ransomware extensions|(?m)^\[CRITICAL\]\[T1486\] Files with ransomware-associated extensions'; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] Ransomware-extension'; Gap = '(?m)^\[WARNING\] Ransomware-extension check (NOT performed|produced no verdict)'; Row = '\|18\|T1486\|Ransomware-extension check ' },
        @{ Name = 'remote-access tool'; Ran = '(?m)^\[OK\] No known remote-access tool (running|installed)|(?m)^\[WARNING\] Remote-access tool (RUNNING|INSTALLED): '; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] Remote-access tool'; Gap = '(?m)^\[WARNING\] Remote-access tool check .*(NOT performed|produced no verdict)'; Row = '\|4\|T1219\|Remote-access tool check ' },
        @{ Name = 'Office macro policy'; Ran = '(?m)^\[OK\] No Office (settings for this account|macro setting weakens protection)|(?m)^\[WARNING\] .+ \d+\.0: (VBAWarnings|blockcontentexecutionfrominternet)'; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] Office macro'; Gap = '(?m)^\[WARNING\] Office macro policy check (NOT performed|produced no verdict)'; Row = '\|13\|T1204\.002\|Office macro policy check ' },
        @{ Name = 'Startup folders'; Ran = '(?m)^\[OK\] Startup folders: \d+ item\(s\) graded|(?m)^\[INFO\] Startup folders: no item was found|(?m)^\[(WARNING|CRITICAL)\] Startup item '''; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] Startup folders: '; Gap = '(?m)^\[WARNING\] Startup folder (check|evaluation) (NOT performed|produced no verdict)'; Row = '\|5\|T1547\.001\|Startup folder (check|evaluation) ' },
        @{ Name = 'Run and RunOnce keys'; Ran = '(?m)^\[OK\] Run keys: \d+ command\(s\) graded|(?m)^\[INFO\] Run keys: no Run or RunOnce command|(?m)^\[(WARNING|CRITICAL)\] Run value '''; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] Run keys: '; Gap = '(?m)^\[WARNING\] Run-key (check|evaluation) (NOT performed|produced no verdict)'; Row = '\|5\|T1547\.001\|Run-key (check|evaluation) ' },
        @{ Name = 'other accounts'' Run keys'; Ran = '(?m)^\[OK\] No (suspicious Run-key autorun in \d+ other account|other account on this PC has a profile)|(?m)^\[WARNING\] Suspicious Run-key autorun in another account|(?m)^\[INFO\] \d+ signed-out account\(s\) not read'; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] Other accounts'' Run keys'; Gap = '(?m)^\[WARNING\] Other accounts'' Run-key check (NOT performed|produced no verdict)'; Row = '\|5\|T1547\.001\|Other accounts'' Run-key check ' },
        @{ Name = 'proxy settings'; Ran = '(?m)^\[OK\] No web proxy in effect for this account|(?m)^\[WARNING\] Web proxy in effect for this account'; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] Proxy settings of '; Gap = '(?m)^\[WARNING\] Proxy-settings check (NOT performed|produced no verdict)'; Row = '\|3\|T1090\|Proxy-settings check ' },
        @{ Name = 'Office Trusted Locations'; Ran = '(?m)^\[OK\] No Office (settings for this account: no Trusted Location|Trusted Location outside Office''s defaults)|(?m)^\[WARNING\] (Office Trusted Location outside|Macros were enabled in a document)'; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] Office Trusted Locations of '; Gap = '(?m)^\[WARNING\] Office Trusted Locations check (NOT performed|produced no verdict)'; Row = '\|13\|T1204\.002\|Office Trusted Locations check ' },
        @{ Name = 'OpenSSH Server'; Ran = '(?m)^\[OK\] OpenSSH Server (not installed|installed but not running)\.|(?m)^\[WARNING\] OpenSSH Server \(sshd\) is RUNNING'; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] OpenSSH Server check'; Gap = '(?m)^\[WARNING\] OpenSSH Server check (NOT performed|produced no verdict)'; Row = '\|18\|T1021\.004\|OpenSSH Server check ' },
        @{ Name = 'portproxy'; Ran = '(?m)^\[OK\] No portproxy rules \(read from the registry|(?m)^\[WARNING\] netsh portproxy rules ACTIVE'; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] Portproxy rules of kind '; Gap = '(?m)^\[WARNING\] Portproxy check (NOT performed|produced no verdict)'; Row = '\|17\|T1090\|Portproxy check ' },
        @{ Name = 'unquoted service path'; Ran = '(?m)^\[OK\] No (unquoted service path a non-administrator can exploit|service runs from an unquoted path)|(?m)^\[WARNING\] Unquoted service path a non-administrator|(?m)^\[CRITICAL\] Unquoted service path: '; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] \d+ service key\(s\) were refused'; Gap = '(?m)^\[WARNING\] Unquoted service path check (NOT performed|produced no verdict)'; Row = '\|7\|T1574\.009\|Unquoted service path check ' },
        @{ Name = 'Secure Boot'; Ran = '(?m)^\[OK\] Secure Boot ENABLED\.|(?m)^\[WARNING\] Secure Boot DISABLED\.|(?m)^\[INFO\] This PC boots in legacy BIOS mode'; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] Secure Boot check'; Gap = '(?m)^\[WARNING\] Secure Boot check (NOT performed|produced no verdict)'; Row = '\|13\|T1542\.001\|Secure Boot check ' },
        @{ Name = 'password-spray'; Ran = '(?m)^\[OK\] No password-spray pattern|(?m)^\[WARNING\] High unique account count'; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] Password-spray check'; Gap = '(?m)^\[WARNING\] Password-spray check .*(NOT performed|produced no verdict)'; Row = '\|17\|T1110\.003\|Password-spray check ' },
        @{ Name = 'Sticky Keys'; Ran = '(?m)^\[OK\] Sticky Keys shortcut disabled at the logon screen|(?m)^\[WARNING\] Sticky Keys shortcut ENABLED at the logon screen'; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] Sticky Keys check'; Gap = '(?m)^\[WARNING\] Sticky Keys check (NOT performed|produced no verdict)'; Row = '\|13\|T1546\.008\|Sticky Keys check ' },
        @{ Name = 'system-path DLL signature'; Ran = '(?m)^\[OK\] No suspicious unsigned DLLs found in system paths|(?m)^\[WARNING\]\[T1574\.001\] Unsigned/suspicious DLLs'; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] System-path DLL'; Gap = '(?m)^\[WARNING\] System-path DLL signature check .*(NOT performed|produced no verdict)'; Row = '\|18\|T1574\.001\|System-path DLL signature check ' })) {
        $ran = $text1 -match $c.Ran; $def = $text1 -match $c.Def; $gap = $text1 -match $c.Gap
        Write-Host ("  MEASURED: the {0} check on a standard-user token: ran={1} deferred={2} gap={3}" -f $c.Name, $ran, $def, $gap)
        Assert ($ran -or $def -or $gap) ('the {0} check stated what it did on a standard-user token' -f $c.Name) ('the {0} check printed neither a result, a deferral nor a gap' -f $c.Name)
        $rows = @($ledger1 | Where-Object { $_ -match $c.Row }).Count
        if ($gap) { Assert ($rows -gt 0) ('the {0} gap has its ledger row' -f $c.Name) ('a {0} NOT-performed line was printed with no ledger row' -f $c.Name) }
        if ($def -and -not $gap) { Assert ($rows -eq 0) ('a {0} deferral is not a ledger row' -f $c.Name) ('a {0} deferral was raised as a ledger row' -f $c.Name) }
    }
    # The proxy settings are this user's own (HKCU) and the machine's WinHTTP
    # proxy (HKLM, and Windows answers any token): a gap here is a defect.
    Assert ($text1 -notmatch '(?m)^\[WARNING\] Proxy-settings check (NOT performed|produced no verdict)') 'the proxy settings were read on a standard-user token, no gap' 'the proxy check raised a gap on a standard-user token'
    # The portproxy rules used to be skipped wholesale on this token. They live
    # in an HKLM Services key: the check must run, and the tile must say so.
    Assert ($text1 -notmatch 'netsh portproxy requires admin') 'the portproxy check is not skipped on a standard-user token' 'the section-wide portproxy deferral is back'
    Assert ($text1 -notmatch '(?m)^\[WARNING\] Portproxy check (NOT performed|produced no verdict)') 'the portproxy rules were read on a standard-user token, no gap' 'the portproxy check raised a gap on a standard-user token (the key is readable by Users, or the bat did not hand the tool a usable command line)'
    # The service ImagePaths are in HKLM and readable by Users: the listing failing here is a defect.
    Assert ($text1 -notmatch '(?m)^\[WARNING\] Unquoted service path check NOT performed -- the service registry') 'the service registry was listed on a standard-user token' 'the unquoted-path check could not list the service registry on a standard-user token'
    # Windows records Secure Boot in an HKLM value a standard user reads: it is graded here, never deferred.
    Assert ($text1 -notmatch '(?m)^\[WARNING\] Secure Boot check (NOT performed|produced no verdict)|(?m)^\[DEFERRED - ADMIN REQUIRED\] Secure Boot check') 'Secure Boot was graded on a standard-user token' 'Secure Boot was not graded on a standard-user token'
    # The Security log is the first log this tool reads that a standard user cannot: a gap there is the
    # deferral misread, which would put a ledger row on every standard-user run.
    Assert ($text1 -notmatch '(?m)^\[WARNING\] Password-spray check .*(NOT performed|produced no verdict)') 'no password-spray gap on a standard-user token (a refused Security log is a deferral)' 'the password-spray check raised a gap on a standard-user token: the refusal was not read as one'
    Assert ($text1 -match '(?m)^\[DEFERRED - ADMIN REQUIRED\] Password-spray check|(?m)^\[OK\] No password-spray pattern') 'the password-spray check deferred (or read the log) on a standard-user token' 'the password-spray check said neither'
    # HKEY_USERS\.DEFAULT and the system folders are readable by Users: a gap from either is a defect.
    Assert ($text1 -match '(?m)^\[OK\] Sticky Keys shortcut disabled at the logon screen|(?m)^\[WARNING\] Sticky Keys shortcut ENABLED at the logon screen') 'the logon-screen Sticky Keys setting was graded on a standard-user token' 'the Sticky Keys check did not grade the logon screen on a standard-user token'
    Assert ($text1 -match '(?m)^\[OK\] No suspicious unsigned DLLs found in system paths|(?m)^\[WARNING\]\[T1574\.001\] Unsigned/suspicious DLLs') 'the system-path DLL signatures were graded on a standard-user token' 'the system-path DLL check did not grade anything on a standard-user token'
    Assert ($text1 -notmatch '(?m)^\[WARNING\] Sticky Keys check (NOT performed|produced no verdict)') 'the logon-screen Sticky Keys setting was read on a standard-user token' 'the Sticky Keys check could not read HKEY_USERS\.DEFAULT on a standard-user token'
    Assert ($text1 -notmatch '(?m)^\[WARNING\] System-path DLL signature check .*(NOT performed|produced no verdict)') 'every system-path DLL signature was read on a standard-user token' 'the system-path DLL check raised a gap on a standard-user token'
    Assert ($text1 -notmatch 'Confirm-SecureBootUEFI requires admin|Security event log \(4625\) requires admin') 'the old section-wide Secure Boot and spray deferrals are gone' 'an old section-wide deferral is back'
    Assert ($text1 -notmatch 'netsh portproxy (tunnel )?check deferred') 'no portproxy tile claims the check was deferred' 'a portproxy tile still says deferred'
    # Trusted Locations and Trusted Documents are this user's own (HKCU) and
    # the machine's Office keys (HKLM, readable by Users): a gap here is a defect.
    Assert ($text1 -notmatch '(?m)^\[WARNING\] Office Trusted Locations check (NOT performed|produced no verdict)') 'the Office Trusted Locations were read on a standard-user token, no gap' 'the Office Trusted Locations check raised a gap on a standard-user token'
    # The Office macro settings are this user's own (HKCU): a standard user reads
    # them, so a gap here is a defect, not the token.
    Assert ($text1 -notmatch '(?m)^\[WARNING\] Office macro policy check (NOT performed|produced no verdict)') 'the Office macro policy was read from the user''s own settings, no gap' 'the Office macro policy check raised a gap on the user''s own settings'
    # Section 9 runs on this token now (it used to be skipped wholesale). What a
    # standard user gets from Defender is MEASURED, and each check must state
    # what it did: graded, deferred (the token is the explanation), or a gap
    # with its row. The "N/A: Must be an administrator" placeholder must never
    # become an exclusion finding.
    foreach ($c in @(
        @{ Name = 'Defender core status'; Ran = '(?m)^\[OK\] Defender (core protection on|itself is tamper-protected)|(?m)^\[(CRITICAL|WARNING)\] (Defender real-time|Defender antivirus|Defender antimalware|Defender antispyware|Defender on-access|Tamper Protection|Defender signatures)|(?m)^\[INFO\] Defender is running in '; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] (Get-MpComputerStatus was refused|Defender real-time protection not graded|Defender on-access and Tamper Protection not graded|Defender''s LOCAL disable settings not graded)'; Gap = '(?m)^\[WARNING\] Defender core status .*check NOT performed'; Row = '\|9\|T1562\.001\|Defender core status check NOT performed' },
        @{ Name = 'Defender exclusions'; Ran = '(?m)^\[OK\] No (path|process|extension) exclusions\.|(?m)^\[WARNING\] Exclusion (paths|processes|extensions) found'; Def = '(?m)^\[DEFERRED - ADMIN REQUIRED\] (Defender withholds its exclusion|Get-MpPreference was refused)'; Gap = '(?m)^\[WARNING\] Defender exclusions .*check NOT performed'; Row = '\|9\|T1562\.001\|Defender exclusions check NOT performed' })) {
        $ran = $text1 -match $c.Ran; $def = $text1 -match $c.Def; $gap = $text1 -match $c.Gap
        Write-Host ("  MEASURED: the {0} check on a standard-user token: ran={1} deferred={2} gap={3}" -f $c.Name, $ran, $def, $gap)
        Assert ($ran -or $def -or $gap) ('the {0} check stated what it did on a standard-user token' -f $c.Name) ('the {0} check printed neither a result, a deferral nor a gap (Section 9 skipped again?)' -f $c.Name)
        $rows = @($ledger1 | Where-Object { $_ -match $c.Row }).Count
        if ($gap) { Assert ($rows -gt 0) ('the {0} gap has its ledger row' -f $c.Name) ('a {0} NOT-performed line was printed with no ledger row' -f $c.Name) }
    }
    Write-Host ("  MEASURED: Defender lines on a standard-user token: " + (($text1 -split "`r?`n" | Where-Object { $_ -match '^\[(OK|INFO|WARNING|CRITICAL|DEFERRED - ADMIN REQUIRED)\] .*(Defender|Get-Mp|exclusion|Tamper)' } | Select-Object -First 8) -join ' | '))
    Assert ($text1 -notmatch '(?m)^    (path|process|extension): N/A') 'the "N/A: Must be an administrator" placeholder is never listed as an exclusion' 'the standard-user placeholder was listed as a Defender exclusion'
    Assert (@($ledger1 | Where-Object { $_ -match 'Defender exclusions configured' }).Count -eq 0) 'no "Defender exclusions configured" row on a clean standard-user run' 'a clean standard-user run raised "Defender exclusions configured" (the N/A placeholder graded as an exclusion?)'
    # edr_presence's own closing line, not the header the bat always echoes.
    Assert ($text1 -match '(?m)^\[INFO\] \d+ security product/agent\(s\) inspected\.') 'the EDR-agent check ran on a standard-user token' 'the EDR-agent check did not run on a standard-user token (Section 9 skipped again?)'
    # A tile that knows WHY must say it: a deferral reads as the token, never
    # as "could not query Defender" or "a third-party AV may own protection".
    if ($text1 -match '(?m)^\[DEFERRED - ADMIN REQUIRED\] Defender withholds its exclusion') {
        Assert ($text1 -match 'Defender exclusions: NOT graded on this standard-user token') 'the exclusion tile names the token as the reason' 'the exclusion tile gave a reason other than the token for a standard-user deferral'
    }
    if ($text1 -match '(?m)^\[DEFERRED - ADMIN REQUIRED\] Get-MpComputerStatus was refused') {
        Assert ($text1 -match 'Real-time protection: NOT graded on this standard-user token') 'the real-time tile names the token as the reason' 'the real-time tile gave a reason other than the token for a standard-user deferral'
    }
    Assert ($text1 -notmatch 'a third-party AV may own protection') 'the Defender tiles no longer guess a third-party AV' 'a Defender tile still guesses "a third-party AV may own protection"'
    # MEASURED 2026-11-15: a standard-user token is shown real-time, on-access
    # and Tamper Protection as OFF whatever their state. Those values must
    # never be graded on this token; the runner has no Security Center, so
    # real-time is a counted deferral here.
    Assert ($text1 -notmatch '(?m)^\[CRITICAL\] Defender real-time protection is OFF \(T1562\.001' -and $text1 -notmatch '(?m)^\[WARNING\] Tamper Protection is OFF' -and $text1 -notmatch '(?m)^\[WARNING\] Defender on-access protection is off') 'the masked Defender fields are not graded on a standard-user token' 'a masked Defender field (real-time, on-access or tamper read OFF) was graded on a standard-user token'
    Assert ($text1 -notmatch '(?m)^\[CRITICAL\] DisableRealtimeMonitoring is SET \(T1562\.001') 'the masked Get-MpPreference flags are not graded on a standard-user token' 'a masked Get-MpPreference flag (DisableRealtimeMonitoring) was graded on a standard-user token'
    Write-Host ("  MEASURED: what Get-MpPreference shows a standard-user token: " + (($text1 -split "`r?`n" | Where-Object { $_ -match 'LOCAL disable settings not graded' }) -join ' | '))
    Assert ($text1 -match 'Tamper protection and signature age: NOT graded -- Defender does not show them truthfully') 'the tamper tile reads NOT graded on a standard-user token' 'the tamper tile graded a masked value on a standard-user token'
    # Defender's detection history needs administrator: the deferral line the
    # bat always printed, and never "[OK] No ... detections on record".
    Assert ($text1 -match '(?m)^\[DEFERRED - ADMIN REQUIRED\] Get-MpThreatDetection requires admin\.' -and $text1 -notmatch 'No Win32/AccessibilityEscalation Defender detections on record') `
        'the Defender detection-history query is deferred on a standard-user token, not read as clean' `
        'the Defender detection-history query was not deferred on a standard-user token'
    Assert ($text1 -match '(?m)^sethc\.exe SHA256: [0-9A-F]{64}') 'Section 17 still prints the sethc.exe hash on a standard-user token' 'the sethc.exe hash line is missing on a standard-user token'
    # Winlogon/AppInit (Section 5), Script Block Logging (11) and UAC (13):
    # HKLM is readable from this token, so each must be GRADED -- no gap row,
    # no unraised [SKIPPED], and no "NOT graded" tile.
    Assert ($text1 -match '(?m)^\[OK\] Winlogon Userinit is the default userinit\.exe\.' -and $text1 -match '(?m)^\[OK\] Winlogon Shell is the default explorer\.exe\.' -and $text1 -match '(?m)^\[OK\] AppInit_DLLs empty\.') `
        'Section 5 graded Winlogon Userinit, Shell and AppInit_DLLs on a standard-user token (clean runner: all OK)' `
        'Section 5 did not grade Winlogon and AppInit_DLLs as OK on a clean runner, standard-user token'
    Assert ($text1 -match '(?m)^(\[OK\] UAC enabled with elevation prompt\.|\[WARNING\] UAC auto-elevates without prompting|\[CRITICAL\] UAC DISABLED)') `
        'Section 13 graded UAC on a standard-user token' `
        'Section 13 printed no UAC verdict on a standard-user token'
    Assert ($text1 -notmatch '\[SKIPPED\] Winlogon (Userinit|Shell) not readable') `
        'no unraised [SKIPPED] for Winlogon Userinit or Shell' `
        'the old unraised Winlogon [SKIPPED] line is back'
    Assert (-not @($ledger1 | Where-Object { $_ -match '\|(5\|T1547\.004|5\|T1546\.010|11\|T1562\.002|13\|T1548\.002)\|.*(NOT performed|value missing)' }).Count) `
        'no Winlogon/AppInit/logging/UAC gap or missing-value row on a clean standard-user run' `
        ("a gap or missing-value row on a clean runner: {0}" -f (($ledger1 | Where-Object { $_ -match '\|(5\|T1547\.004|5\|T1546\.010|11\|T1562\.002|13\|T1548\.002)\|.*(NOT performed|value missing)' }) -join ' ; '))
    Assert ($text1 -notmatch '(Winlogon Userinit|Winlogon Shell|AppInit_DLLs|UAC|PS Script Block Logging): NOT graded') `
        'no NOT-graded tile for Winlogon, AppInit_DLLs, UAC or Script Block Logging on a standard-user run' `
        'a tile read NOT graded for a value a standard user can read'
    # WDigest and the NTLM level (Section 12): HKLM is readable from this
    # token, so the check must have GRADED both -- a gap row here would mean
    # the tool cannot read what a standard user can.
    Assert ($text1 -match '(?m)^\[OK\] WDigest not caching plaintext credentials' -and $text1 -match '(?m)^\[OK\] (LmCompatibilityLevel not set|NTLM level [3-5])') `
        'Section 12 graded WDigest and the NTLM level on a standard-user token (clean runner: both OK)' `
        'Section 12 did not grade WDigest and the NTLM level as OK on a clean runner, standard-user token'
    Assert (-not @($ledger1 | Where-Object { $_ -match '\|12\|T(1003\.001|1550\.002)\|.*(NOT performed|unexpected value)' }).Count) `
        'no WDigest/NTLM gap or unexpected-value row on a clean standard-user run' `
        ("a WDigest/NTLM gap or unexpected-value row on a clean runner: {0}" -f (($ledger1 | Where-Object { $_ -match '\|12\|T(1003\.001|1550\.002)\|' }) -join ' ; '))
    Assert ($text1 -match '\[DEFERRED - ADMIN REQUIRED\] Security log clears \(Event 1102\)') `
        'the Security-log clear check is stated as deferred on a standard-user token' `
        'the Security-log clear check was not stated as deferred'
    Assert ($text1 -notmatch '(?m)^\s*\[\s*OK\s*\]\s+Security event log has not been cleared') `
        'no PASS tile claims the Security log was not cleared (this token cannot read it)' `
        'the dashboard printed a PASS for a Security log this token cannot read'
    Assert ($text1 -match 'Security event log clears: NOT graded -- deferred, needs admin \(Section 16\)') `
        'the Security-log clear tile reads NOT graded (deferred) on a standard-user token' `
        'the Security-log clear tile did not say it was deferred -- the tiles may be back inside the isAdmin gate'
    Assert (-not @($ledger1 | Where-Object { $_ -match '^\w+\|17\|T1014\|' }).Count) `
        'no T1014 row for a TaskCache the token cannot read' `
        ("a T1014 row was raised on a standard-user run with nothing printed: {0}" -f (($ledger1 | Where-Object { $_ -match '\|17\|T1014\|' }) -join ' ; '))
    # One restricted IFEO subkey must not lose the check: the readable
    # subkeys are graded and the unreadable one is named.
    Assert ($text1 -notmatch 'IFEO Debugger-hijack check NOT performed') `
        'the IFEO Debugger-hijack check still ran with one subkey unreadable' `
        'one unreadable IFEO subkey lost the whole Debugger-hijack check ([SKIPPED])'
    Assert ($text1 -match '\[INFO\] \d+ IFEO entr(y|ies) not readable from this token: [^\r\n]*dzsmoke_ifeo\.exe') `
        'the unreadable IFEO subkey is named as not graded from this token' `
        'the unreadable IFEO subkey was not named (silently cleared, or absent)'
    # Section 18 on a standard-user token: every IOC list ships with the tool
    # and processes, pipes, services and scheduled tasks are all listable by a
    # standard user, so a NOT-performed gap row here is a false WARNING -- and
    # it would not move this run's MAXSEV, so nothing else would notice it.
    Assert (-not @($ledger1 | Where-Object { $_ -match '^\w+\|18\|[^|]*\|.*NOT performed' }).Count) `
        'no Section 18 IOC match raised a NOT-performed gap on a standard-user token' `
        ("Section 18 raised a gap a standard user should not have: {0} -- the report says: {1}" -f (($ledger1 | Where-Object { $_ -match '\|18\|[^|]*\|.*NOT performed' }) -join ' ; '), ((@($text1 -split "`r?`n") | Where-Object { $_ -match '^\s*\[WARNING\][^\r\n]*NOT performed' -and $_ -match 'File hash IOC|Section 18|IOC match' } | Select-Object -First 6) -join ' | '))
    Assert ($text1 -match '\[OK\] No scheduled task IOC matches among the \d+ task\(s\) read[.;]|\[WARNING\] Scheduled task IOC matches found\.') `
        'Section 18e compared the scheduled tasks a standard user can list' `
        'Section 18e printed neither its [OK] nor a match on a standard-user token'
    # 18d asks for each staging path by name. A standard user cannot LIST
    # C:\Windows\Temp, so those entries are a counted deferral -- never a row
    # (asserted above) and never an [OK] that claims them.
    Assert ($text1 -match '\[OK\] No known malware staging files (found \(\d+ path\(s\) checked\)|among the \d+ of \d+ path\(s\) this token can check)\.|\[CRITICAL\] Known malware staging files found:') `
        'Section 18d checked the staging paths a standard user can check, and said how many' `
        'Section 18d printed neither its scoped [OK] nor a match on a standard-user token'
    Write-Host ("MEASURED: Section 18d on a standard-user token: " + $(if ($text1 -match '\[DEFERRED - ADMIN REQUIRED\] (\d+) staging path\(s\) are in folders a standard-user token cannot list') { $Matches[1] + ' path(s) deferred' } else { 'no path deferred' }))
    # Section 13 used to DEFER driver signing on this token (bcdedit needs
    # administrator). The running kernel's code-integrity options are readable
    # by a standard user, so it is graded here now -- never deferred, never a gap.
    Assert ($text1 -match '\[INFO\] Code-integrity options reported by the running kernel: 0x[0-9A-F]{8}' -and $text1 -notmatch 'Driver signature enforcement check NOT performed') `
        'Section 13 graded driver signing from the running kernel on a standard-user token' `
        'Section 13 did not read the kernel''s code-integrity options on a standard-user token, or raised a gap'
    # 18a/18g: a standard user is not shown the path or command line of a
    # SYSTEM process, and every runner runs some. Matching those by name
    # alone must be said and counted, never covered by the [OK] above it.
    Assert ($text1 -match '\[DEFERRED - ADMIN REQUIRED\] \d+ of \d+ process\(es\) run under another account or elevated, so this token cannot read their command line;') `
        'Section 18g declared the command lines a standard-user token cannot read' `
        'Section 18g did not declare the processes whose command lines this token cannot read'
    Assert ($text1 -match '\[DEFERRED - ADMIN REQUIRED\] \d+ of \d+ process\(es\) run under another account or elevated, so this token cannot read their executable path;') `
        'Section 18a declared the executable paths a standard-user token cannot read' `
        'Section 18a did not declare the processes whose paths this token cannot read'
    # Section 4's parent rule from a standard-user token: the parent PID,
    # session and creation time of other users' and SYSTEM's processes must be
    # readable here too (only their paths are not). The OK line proves the
    # tree was graded on this token -- measured, not assumed.
    Assert ($text1 -notmatch 'has the wrong parent:|\[WARNING\] Windows runs one |\) runs in session \d+ -- Windows runs') 'Section 4: no parent, one-of-each or session finding on a clean runner, standard-user token' `
        ('Section 4 reported a parent finding on a clean runner: ' + (($text1 -split "`r?`n" | Where-Object { $_ -match 'has the wrong parent:|Windows runs one|runs in session|^\s+(child|parent|instance):' }) -join ' | '))
    Assert ($text1 -match '\[OK\] \d+ system-process name\(s\) were started by the parent Windows uses') 'Section 4 graded the process tree by parent on a standard-user token' `
        ('Section 4 did not grade the process tree by parent on a standard-user token: ' + (($text1 -split "`r?`n" | Where-Object { $_ -match 'by parent|creation time' }) -join ' | '))
    # A copy of a system process: none on a clean runner. And the Security log
    # a standard user cannot read is a DEFERRAL for the LSASS-copy history --
    # counted, never a ledger row, never a gap.
    Assert ($text1 -notmatch 'is a copy of LSASS|is a copy of its parent|lsass\.exe was copied at') 'no copy of a system process on a clean runner, standard-user token' `
        ('a copy was reported: ' + (($text1 -split "`r?`n" | Where-Object { $_ -match 'is a copy of|was copied at' }) -join ' | '))
    Assert ($text1 -match '\[DEFERRED - ADMIN REQUIRED\] Copies of lsass\.exe in the Security log') 'Section 12: the LSASS-copy history is deferred on a standard-user token' `
        ('Section 12 printed: ' + (($text1 -split "`r?`n" | Where-Object { $_ -match 'Copies of lsass\.exe|No copy of lsass' }) -join ' | '))
    Assert (@($ledger1 | Where-Object { $_ -match 'LSASS copy history NOT checked' }).Count -eq 0) 'the deferred LSASS-copy history is not a ledger row' `
        'a standard-user token raised the LSASS-copy history as a gap'
    # The dump settings are HKLM reads, so a standard-user token grades them;
    # Defender's own log may or may not be readable from it, and whichever it
    # is must be SAID. Neither may report a finding on a clean runner.
    # When these fail, print the WHOLE subsection: printing only the lines
    # that match the expected words hid the DEFERRED line that explained the
    # intermittent red (eb00962, 62aa9c1, fffae64).
    $dumpSub = @(); $inDump = $false
    foreach ($ln in ($text1 -split "`r?`n")) {
        if ($ln -match '^--- \[T1003\.001\] Settings that would write a memory dump of lsass') { $inDump = $true; $dumpSub += $ln.Trim(); continue }
        if ($inDump -and $ln -match '^(---|=====| \[SECTION )') { break }
        if ($inDump -and $ln.Trim()) { $dumpSub += $ln.Trim() }
        if ($dumpSub.Count -ge 30) { break }
    }
    $dumpShown = $(if ($dumpSub.Count) { $dumpSub -join ' | ' } else { '(the dump subsection header was not found)' })
    Assert ($text1 -notmatch 'tried to read LSASS memory|is EXCLUDED from Defender|Silent-process-exit monitoring is ENABLED|configured to have its memory DUMPED|A memory dump of \S+ is on disk') 'no LSASS-read record and no dump setting on a clean runner, standard-user token' `
        ('reported: ' + (($text1 -split "`r?`n" | Where-Object { $_ -match 'tried to read LSASS|EXCLUDED from Defender|Silent-process-exit|memory DUMPED|memory dump of' }) -join ' | '))
    Assert ($text1 -match '\[OK\] Nothing is configured to write a memory dump of lsass\.exe') 'Section 12 graded the LSASS dump settings on a standard-user token' `
        ('Section 12 printed: ' + $dumpShown)
    Assert ($text1 -match '\[OK\] No program tried to read LSASS memory|\[SKIPPED\] .* records NOT checked|\[DEFERRED - ADMIN REQUIRED\] Defender''s rule against reading LSASS memory') 'Section 12 stated a verdict for Defender''s LSASS-read records on a standard-user token' `
        ('Section 12 printed: ' + (($text1 -split "`r?`n" | Where-Object { $_ -match 'reading LSASS memory' }) -join ' | '))
    # MEASURED: what this token was shown of Defender's LSASS-read rule (its
    # log and its per-rule exclusion list). A clean standard-user run raised
    # "Defender LSASS-read records NOT checked - its log unreadable" while the
    # cause was never printed; the tool now raises one row per cause and
    # defers a refusal on this token, so a row here is a real gap to read.
    Write-Host ('  MEASURED: Section 12 LSASS-read rule lines on a standard-user token: ' + (($text1 -split "`r?`n" | Where-Object { $_ -match 'reading LSASS memory|excluded from Defender' } | ForEach-Object { $_.Trim() }) -join ' | '))
    # Defender's detection history needs administrator: a standard-user token
    # is refused, which the token explains -- a counted deferral, never a row.
    Write-Host ('  MEASURED: Defender detection history on a standard-user token: ' + (($text1 -split "`r?`n" | Where-Object { $_ -match 'detection history|has no detection on record|Defender detected' } | ForEach-Object { $_.Trim() }) -join ' | '))
    $mpdetRows = @($ledger1 | Where-Object { $_ -match '\|9\|T1204\.002\|' })
    Assert ($mpdetRows.Count -eq 0) 'no Defender detection-history row on a clean standard-user run (a refusal is a deferral)' ('rows: ' + ($mpdetRows -join ' | '))
    Assert ($text1 -match '\[DEFERRED - ADMIN REQUIRED\] Defender''s detection history was not read' -and $text1 -notmatch '\[OK\] Defender has no detection on record') 'the Defender detection history is a deferral on a standard-user token, never an [OK] (an empty answer there is not evidence)' `
        ('printed: ' + (($text1 -split "`r?`n" | Where-Object { $_ -match 'detection history' }) -join ' | '))
    # Scheduled tasks: MEASURED what a standard-user token is shown. A task
    # list that answered is graded; a refusal is a deferral; neither is a row.
    # An empty answer is a gap -- if this token sees no task at all, that rule
    # is wrong for this token and this assertion says so.
    Write-Host ('  MEASURED: Section 6 scheduled-task lines on a standard-user token: ' + (($text1 -split "`r?`n" | Where-Object { $_ -match 'scheduled-task actions in|Scheduled-task check|this token was refused the task list|scheduled task\(s\) with actions' } | ForEach-Object { $_.Trim() }) -join ' | '))
    $stRows = @($ledger1 | Where-Object { $_ -match '\|6\|T1053\.005\|Scheduled-task check' })
    Assert ($stRows.Count -eq 0 -and $text1 -match '(\[OK\] No scheduled-task actions in |\[DEFERRED - ADMIN REQUIRED\] Scheduled-task check)') 'the scheduled-task check graded or deferred on a standard-user token, with no gap row' ('rows: ' + ($stRows -join ' | '))
    # ASR rules: a standard-user token is shown masked Defender settings, so
    # the tool reads the stores and says which answered. A deferral is never
    # a row; a row needs every store to have answered.
    $asrInfo = @($text1 -split "`r?`n" | Where-Object { $_ -match 'Standard-user token: Defender does not show this token its full settings' })
    Write-Host ('  MEASURED: ASR rule stores on a standard-user token: ' + ($asrInfo -join ' | '))
    Assert ($asrInfo.Count -eq 1) 'the ASR check says which stores a standard-user token could read' 'the ASR check did not print its standard-user sources line'
    $asrRows1 = @($ledger1 | Where-Object { $_ -match '\|9\|T1562\.001\|Defender ASR rules absent or not in Block mode' })
    $asrDef1 = [bool]($text1 -match '\[DEFERRED - ADMIN REQUIRED\] \d+ key ASR rule\(s\) not graded')
    $asrAll1 = [bool]($text1 -match '\[DEFERRED - ADMIN REQUIRED\] 5 key ASR rule\(s\) not graded')
    Assert (-not ($asrAll1 -and $asrRows1.Count)) 'a fully deferred ASR check raised no row' 'the ASR check deferred all five key rules and still raised a row'
    Assert ($asrDef1 -or $asrRows1.Count -or ($text1 -match 'All five key ASR rules are in Block mode')) 'the ASR check stated a verdict on a standard-user token' 'the ASR check printed neither a finding, a deferral nor an all-clear'
    $lsassGapRows = @($ledger1 | Where-Object { $_ -match '\|12\|T1003\.001\|Defender LSASS-(read records|rule exclusions) NOT' })
    Assert ($lsassGapRows.Count -eq 0) 'no Defender LSASS-read gap row on a clean standard-user run (a refusal this token explains is a deferral)' `
        ('rows: ' + ($lsassGapRows -join ' | '))
    # A file queued to LEAVE the machine over BITS (Section 5, T1048). A
    # standard-user token sees only its own jobs -- Get-BitsTransfer -AllUsers
    # needs admin and the tool falls back -- so the verdict may cover less, but
    # it must still be STATED, and nothing may be raised on a clean runner.
    Assert ($text1 -notmatch 'is queued to UPLOAD a file off this machine') 'no BITS upload job on a clean runner, standard-user token' `
        ('reported: ' + (($text1 -split "`r?`n" | Where-Object { $_ -match 'queued to UPLOAD|^\s+(file|to|why):' }) -join ' | '))
    Assert (@($ledger1 | Where-Object { $_ -match '\|5\|T1048\|' }).Count -eq 0) 'no T1048 row on a clean runner, standard-user token' `
        'a standard-user run raised the BITS upload row with nothing queued to upload'
    Assert ($text1 -match 'a file queued to leave this machine|\[OK\] No BITS transfer jobs queued|NOT checked for it|BITS job check NOT performed') 'Section 5 stated a verdict on the direction of its BITS jobs, standard-user token' `
        ('Section 5 printed: ' + (($text1 -split "`r?`n" | Where-Object { $_ -match 'BITS job\(s\) queued|No BITS transfer jobs|readable transfer direction' }) -join ' | '))
    # SCOPE, not just verdict. Get-BitsTransfer -AllUsers needs admin, so from
    # this token the tool sees one account's jobs -- an upload job owned by
    # another account is invisible. An all-clear that does not say so claims
    # the machine while it checked a user: where the TOKEN explains an absence
    # it has to be named. Either there are no jobs at all, or the scope is
    # stated (the fallback line, or the all-clear's own "for this user").
    Assert ($text1 -match '\[OK\] No BITS transfer jobs queued|enumerated for THIS USER only|BITS job\(s\) queued for this user') 'Section 5 names whose BITS jobs it could see on a standard-user token' `
        ('Section 5 printed: ' + (($text1 -split "`r?`n" | Where-Object { $_ -match 'BITS job|THIS USER only' }) -join ' | '))
    # The Bits-Client channel's ACL for a standard-user token is not something
    # this repo had established, so the tool probes and declares: either it
    # read the channel (a verdict naming its span, or the empty-log line) or it
    # says the token could not. Silence would be the only wrong answer, and a
    # deferral must never arrive as a ledger row.
    Assert ($text1 -match 'BITS transfer record\(s\) read,|holds no transfer records|What BITS recorded about finished transfers was NOT checked|is not readable from a standard-user token|was NOT checked -- the Bits-Client operational log is turned off|this machine has no Bits-Client operational log') 'Section 5 states a verdict on what BITS recorded, from a standard-user token' `
        ('Section 5 printed: ' + (($text1 -split "`r?`n" | Where-Object { $_ -match 'BITS transfer record|recorded about finished transfers|Bits-Client' }) -join ' | '))
    Assert ($text1 -notmatch 'BITS recorded an UPLOAD that has already happened|BITS wrote a file straight into an autostart folder|BITS transferred to or from a bare IP address') 'no BITS history finding on a clean runner, standard-user token' `
        ('reported: ' + (($text1 -split "`r?`n" | Where-Object { $_ -match 'BITS recorded an UPLOAD|autostart folder|bare IP address' }) -join ' | '))
    # Archives made on this machine (Section 14, T1560). A standard-user
    # token reads its own Downloads and temp folder, the Public folder and
    # its own recycle bin; other profiles, the system temp folder and other
    # users' bins are DEFERRED and counted, never a row. Nothing may raise on
    # a clean runner, and the coverage must be STATED for what was read.
    Assert ($text1 -notmatch '\[(WARNING|CRITICAL)\] An archive made on this machine ') 'no archive-staging finding on a clean runner, standard-user token' `
        ('reported: ' + (($text1 -split "`r?`n" | Where-Object { $_ -match 'An archive made on this machine' }) -join ' | '))
    Assert (@($ledger1 | Where-Object { $_ -match '\|14\|T1560\|' }).Count -eq 0) 'no T1560 row on a clean runner, standard-user token' `
        'a standard-user run raised the archive-staging row with nothing planted'
    Assert ($text1 -match 'archive\(s\) examined across \d+ staging folder\(s\)|No archives in the \d+ staging folder\(s\) examined') 'Section 14 states what it read of the staging folders, standard-user token' `
        ('Section 14 printed: ' + (($text1 -split "`r?`n" | Where-Object { $_ -match 'staging folder\(s\)' }) -join ' | '))
    Assert ($text1 -match '\[DEFERRED - ADMIN REQUIRED\] [^\r\n]*archives there were NOT checked from a standard-user token') 'Section 14 declares the folders a standard-user token cannot read as deferred' `
        ('Section 14 printed: ' + (($text1 -split "`r?`n" | Where-Object { $_ -match 'DEFERRED[^\r\n]*archives' }) -join ' | '))
    $max1 = Assert-LedgerConsistency -Text $text1 -Ledger $ledger1 -Label 'run 1'
    # The bat escalates to 6 ONLY from 0 and 4: 2 is the ledger-derived
    # "findings were raised" verdict and is never discarded (its rem block
    # says why). This branch used to expect 6 for WARNING and had never run:
    # on every main run the runner carried a DACL-restricted service that the
    # pre-#218 probe reported as a hidden service, so run 1 always read
    # "organic CRITICAL", exit 8, and the branch that accepted it accepted
    # the false positive. A clean runner's expected MAXSEV is a claim to pin,
    # not a variable to branch on: no plant means no CRITICAL.
    Assert ($max1 -ne 'CRITICAL') 'run 1 (no plant) raised no CRITICAL on a clean runner' `
                                  ("run 1 ledger MAXSEV is CRITICAL with nothing planted -- a false positive on a clean runner: {0}" -f (($ledger1 | Where-Object { $_ -like 'CRITICAL|*' }) -join ' ; '))
    # The bat's rule, whole: a CRITICAL raise sets 8; a pending reboot sets 4
    # and a WARNING raise only lifts a code that is still below 2, so the
    # reboot wins and non-admin then turns 4 into 6; otherwise WARNING is 2
    # and nothing raised is 6. The owner's laptop had a reboot pending on the
    # 21:03 field run and read 6 with MAXSEV WARNING -- correct per the bat,
    # and not what the first version of this rule expected.
    $reboot1 = [bool](@($ledger1 | Where-Object { $_ -match '^\w+\|1\|REBOOT\|' }).Count)
    $want1 = if ($max1 -eq 'CRITICAL') { 8 } elseif ($reboot1) { 6 } elseif ($max1 -eq 'WARNING') { 2 } else { 6 }
    Assert ($code1 -eq $want1) ("exit code {0} (bat rule: CRITICAL->8, reboot pending->6, WARNING->2, nothing raised->6; MAXSEV={1}, reboot={2})" -f $want1, $max1, $reboot1) `
                               ("exit code {0} expected {1} for a non-admin run with MAXSEV={2}, reboot pending={3}" -f $code1, $want1, $max1, $reboot1)

    Write-Host ""
    Write-Host "== Run 2: standard user, WDigest planted as admin (HKLM-read detection) =="
    if (-not (Test-Path -LiteralPath $wdKey)) { New-Item -Path $wdKey -Force | Out-Null }
    Set-ItemProperty -LiteralPath $wdKey -Name UseLogonCredential -Value 1 -Type DWord
    # An ASR rule set as administrator (Audit mode: it blocks nothing), so run
    # 2 can show what a standard-user token is shown of Defender's rules. The
    # staged block this replaced graded an empty answer there as "No ASR
    # rules configured". Planted only when the runner has no setting for the
    # rule, so nothing of the image's own is overwritten.
    try {
        $mpNow = Get-MpPreference -ErrorAction Stop
        if (@($mpNow.AttackSurfaceReductionRules_Ids) -notcontains $asrRule) {
            Add-MpPreference -AttackSurfaceReductionRules_Ids $asrRule -AttackSurfaceReductionRules_Actions AuditMode -ErrorAction Stop
            $asrPlanted = $true
        }
        $mpNow = Get-MpPreference -ErrorAction Stop
        Write-Host ("  MEASURED: as administrator, Defender lists {0} ASR rule(s) after the plant (planted here: {1})" -f @($mpNow.AttackSurfaceReductionRules_Ids).Count, $asrPlanted)
    } catch { Write-Host ("  [ SKIP     ] the ASR rule could not be planted on this image ({0}); the tool's self-test pins the judgement" -f $_.Exception.Message) }
    # Run 1's report stays in place (timestamped filenames never collide);
    # newest-file selection plus the inequality check below pick out run 2's.
    # A PowerShell history in the user's own profile, so Section 11's block
    # (Get-Content of a path under APPDATA) runs for this run: its path holds
    # the apostrophe and the space.
    $histDir = Join-Path $prof 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine'
    New-Item -ItemType Directory -Path $histDir -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $histDir 'ConsoleHost_history.txt') -Value @('Get-Date', 'Write-Output dz_smoke_history_marker_4e2') -Encoding ASCII
    $code2 = Invoke-NonAdminAudit -Cred $cred -Label 'run2'
    $report2 = Get-NewestFile -Dir $outDir -Filter 'SecurityReport_*.txt'
    if (-not $report2) { throw "run 2 produced no report under $outDir (exit $code2)" }
    if ($report2.FullName -eq $report1.FullName) { throw "run 2 produced no NEW report (newest is still run 1's, exit $code2)" }
    $text2 = Get-Content -LiteralPath $report2.FullName -Raw
    $ledger2File = Get-NewestFile -Dir $outDir -Filter 'SecurityReport_*.ledger'
    $ledger2 = if ($ledger2File) { @(Get-Content -LiteralPath $ledger2File.FullName -EA SilentlyContinue) } else { @() }

    if ($asrPlanted) {
        $asr2 = @($text2 -split "`r?`n" | Where-Object { $_ -match 'Standard-user token: Defender does not show|ASR rule|Block credential stealing from LSASS' } | ForEach-Object { $_.Trim() })
        Write-Host ('  MEASURED: run 2, an ASR rule exists (Audit): ' + ($asr2 -join ' | '))
        Assert ($text2 -notmatch 'No ASR rules configured') 'with an ASR rule set, a standard-user run never says "No ASR rules configured"' 'a standard-user run said "No ASR rules configured" while a rule exists -- it graded what the token was shown'
        Assert (($text2 -match '(?m)^\[INFO\] Audit\s+Block credential stealing from LSASS') -or ($text2 -match 'key ASR rule\(s\) not graded on this standard-user token: [^\r\n]*Block credential stealing from LSASS')) `
            'the planted LSASS rule is either read as Audit or deferred on a standard-user token, never reported missing' `
            'the planted LSASS rule was neither read nor deferred on a standard-user token'
        Assert ($text2 -notmatch 'records NOT checked -- the rule is not configured') 'Section 12 does not call the LSASS rule "not configured" while it is set' 'Section 12 said the LSASS rule is not configured while it is set to Audit'
    }
    Assert ($text2 -match 'WDigest ENABLED') `
        'planted WDigest detected by the NON-ADMIN audit (HKLM is world-readable)' `
        'planted WDigest not detected without admin -- non-admin detection regressed'
    Assert ([bool](@($ledger2 | Where-Object { $_ -like 'CRITICAL|12|*' }).Count)) `
        'ledger carries CRITICAL|12| for the planted WDigest' `
        'no CRITICAL|12| ledger entry for the planted WDigest'
    Assert ($code2 -eq 8) 'exit code 8 (CRITICAL outranks partial-audit 6)' `
                          ("exit code {0} expected 8 with a planted CRITICAL" -f $code2)
    Assert ($text2 -match 'dz_smoke_history_marker_4e2') `
        "Section 11 showed the PowerShell history from a profile path holding an apostrophe" `
        "Section 11 did not show the planted PowerShell history: its block did not run for an apostrophe path"
    [void](Assert-LedgerConsistency -Text $text2 -Ledger $ledger2 -Label 'run 2')

    # Stage artifacts where the workflow can upload them: run 1 (field_test,
    # real-run directory), run 2 (quarantined), and field_test's own output.
    New-Item -ItemType Directory -Path $artDir -Force | Out-Null
    Copy-Item (Join-Path $outDir1 'SecurityReport_*') $artDir -Force -EA SilentlyContinue
    Copy-Item (Join-Path $outDir '*') $artDir -Force -EA SilentlyContinue
    Copy-Item (Join-Path $env:TEMP 'dz_noadmin_run1_ft_out.txt') (Join-Path $artDir 'field_test_run1_output.txt') -Force -EA SilentlyContinue
}
finally {
    if ($null -eq $wdPrior) {
        Remove-ItemProperty -LiteralPath $wdKey -Name UseLogonCredential -EA SilentlyContinue
    } else {
        Set-ItemProperty -LiteralPath $wdKey -Name UseLogonCredential -Value $wdPrior -Type DWord -EA SilentlyContinue
    }
    if ($asrPlanted) { try { Remove-MpPreference -AttackSurfaceReductionRules_Ids $asrRule -AttackSurfaceReductionRules_Actions AuditMode -ErrorAction Stop } catch { Write-Host ("  cleanup: Remove-MpPreference said: {0}" -f $_.Exception.Message) }
        $left = @((Get-MpPreference -EA SilentlyContinue).AttackSurfaceReductionRules_Ids) -contains $asrRule
        if ($left) { Write-Host '::error::cleanup: the planted ASR rule (LSASS, Audit mode) is still set on this machine'; $script:asrLeft = $true } else { Write-Host '  cleanup: the planted ASR rule is gone' } }
    if ($userCreated) { Remove-LocalUser -Name $UserName -EA SilentlyContinue }
    if ($daclCreated) { & sc.exe delete dzsmoke_dacl 2>&1 | Out-Null }
    if ($ifeoCreated) { Remove-Item -Path $ifeoKey -Recurse -Force -EA SilentlyContinue }
}

if ($script:asrLeft) { Write-Host 'FAIL: the planted ASR rule could not be removed -- this machine is left with the LSASS rule in Audit mode. Remove it: Remove-MpPreference -AttackSurfaceReductionRules_Ids 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 -AttackSurfaceReductionRules_Actions AuditMode'; exit 1 }
Write-Host ""
if ($fail -gt 0) { Write-Host ("FAIL: {0} non-admin contract assertion(s) regressed." -f $fail); exit 1 }
Write-Host "OK: non-admin contract holds (deferral, detection without admin, exit codes, ledger consistency)."
exit 0
