# detection_selftest.ps1 -- end-to-end detection regression harness.
#
# WHY: CI's full-run proves the audit COMPLETES; it never proved the audit
# DETECTS anything. Every false-clean in the code review shipped green because
# nothing planted a known-bad artifact and checked the verdict. This harness
# closes that gap: it plants a battery of indicators, runs the audit once, and
# asserts each expected finding appears in the report.
#
# TWO TIERS:
#   required -- detections that work today. A required case that STOPS firing
#               is a regression and FAILS the job (exit 1). Cases with
#               Invert=$true are FALSE-POSITIVE guards: they plant a benign
#               state and fail the job if the audit flags it anyway.
#   pending  -- gaps not yet closed. A pending case NEVER fails the job. When
#               a fix lands and the case starts passing, the harness says
#               "PROMOTE" -- move it to the required tier so it can never
#               regress again.
#
# History: the issue #138 gaps (Run-key backdoor eval, Guest-account verdict,
# IFEO escalation on non-accessibility binaries) were promoted to required on
# 2026-07-19 once persistence_eval.ps1 and the Section 2 SID -501 check
# landed. Exit code 8 on planted CRITICAL and the report-filename timestamp
# were promoted 2026-07-18. There are currently no pending cases.
#
# This is the safety net for the exit-code/finding-model rework: it lets that
# change proceed knowing the detections that work today keep working, and it
# is the running scoreboard of which gaps are still open.
#
# Windows only, requires admin (plants HKLM keys, edits the HOSTS file, toggles
# the Guest account). Every artifact is removed in the finally block, even on
# failure, so the runner is left clean. Windows PowerShell 5.1 compatible.
#
# Usage (from CI, on a real Windows runner):
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests\detection_selftest.ps1 -BatPath .\doze_sec.bat

[CmdletBinding()]
param(
    [string]$BatPath = '.\doze_sec.bat',
    # Quarantined: a test run writes under selftest\ so a report full of PLANTED
    # findings can never be mistaken for, or auto-diffed against, a real audit.
    [string]$OutDir  = 'C:\SecurityAudit\selftest',

    # DANGER THIS EXISTS FOR: nine plants below sit on the logon, unlock or
    # authentication path -- a credential provider and Winlogon Notify handler
    # LogonUI loads, the screensaver, LSA Notification and Authentication
    # packages lsass loads AT BOOT, a network provider enumerated during logon,
    # a logon script, and AppInit/AppCert DLLs injected into processes -- each
    # pointing at a DLL or file that deliberately does not exist. On an ephemeral CI runner that is invisible:
    # nothing ever locks it. On a person's machine, if the screen locks during
    # the ~10 minutes the plants are live, LogonUI can fail to render a working
    # unlock UI and Ctrl+Alt+Del does nothing -- a real lockout, which happened
    # to a real user. Pass this switch on any interactive machine: every case
    # whose blast-radius manifest declares Affects 'logon' (nine today) is then
    # reported as an explicit SKIP (never silently dropped) and every other
    # detection still runs.
    [switch]$NoLockScreenRisk
)

$ErrorActionPreference = 'Stop'

# A unique marker so planted artifacts are unmistakably ours and cleanup is safe.
$MARK      = 'dz_selftest_evil'
$hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$wdigestKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
$runKey     = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$ifeoKey    = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe'
$sblKey     = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
$fpSvcName  = 'dz_selftest_fp_svc'
$fpSvcDir   = 'C:\Program Files\dz selftest fp'
$flagSvcName = 'dz_selftest_flag_svc'
$flagSvcBin  = 'C:\Users\Public\dz_selftest_flag_svc.exe'
$fwProfile   = 'Private'   # profile toggled by the disabled-firewall case
$script:fwPrevEnabled = $null
$defExclPath = 'C:\dz_selftest_excl_dir'   # Defender exclusion planted for Section 9
$startupDir  = [Environment]::GetFolderPath('Startup')   # localized-safe
$startupVbs  = Join-Path $startupDir ("{0}.vbs" -f $MARK)
$appcertKey  = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls'
$timeProvKey = "HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\$MARK"
$asKey       = "HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\{$MARK}"
# The audit always launches PowerShell with -NoProfile, so planting a profile
# cannot influence the audit itself -- it is inert test data on this runner.
$psProfDir   = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'WindowsPowerShell'
$psProfile   = Join-Path $psProfDir 'Microsoft.PowerShell_profile.ps1'
$psProfMade  = $false
# Logon/unlock persistence plants (Section 5, tools/logon_persistence.ps1)
$notifyKey   = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify\dz_selftest_evil'
$npOrderKey  = 'HKLM:\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order'
$npSvcKey    = 'HKLM:\SYSTEM\CurrentControlSet\Services\dz_selftest_np'
$script:npPrevOrder = $null
$cpGuid      = '{deadbeef-0000-0000-0000-00000000d123}'
$cpKey       = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$cpGuid"
$cpClsidKey  = "HKLM:\SOFTWARE\Classes\CLSID\$cpGuid"
# Tier 2 logon/unlock plants
$lsaKey      = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$script:lsaPrevNotify = $null
$script:lsaPrevAuth = $null
$sethcIfeoKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe'
$scrDeskKey  = 'HKCU:\Control Panel\Desktop'
$script:scrPrev = $null
$envKey      = 'HKCU:\Environment'
# Tier 0 / advanced-actor round: fake unsigned kernel driver in a drop location
$drvPlant    = "C:\Users\Public\{0}.sys" -f $MARK
# Covert-monitoring: an account hidden from the sign-in screen (T1564.002).
$userListKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
# AppInit_DLLs injection (T1546.010) and HKCU COM CLSID hijack (T1546.015).
$appInitKey  = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
$script:appInitPrev = $null
$comKey      = 'HKCU:\Software\Classes\CLSID\{dead1111-0000-0000-0000-00000000c015}'
# NOTE: the COM check ignores any InprocServer32 path containing Windows/
# System32/Microsoft, so the planted DLL path must be neutral (Public), which is
# also a staging path the check treats as suspicious.
$comDll      = 'C:\Users\Public\dz_selftest_evil_com.dll'
# Masquerading: a copy of ping.exe named svchost.exe, run from a directory
# that is not System32. Loopback only, so it touches no network; the NAME
# is the plant, the path is what the check grades.
$masqDir     = 'C:\Users\Public\dz_selftest_masq'
$masqExe     = Join-Path $masqDir 'svchost.exe'
# Masquerading by parent: two more copies of ping.exe named svchost.exe. One
# is started by the harness itself (a living parent that is not services.exe);
# the other through cmd /c start, whose cmd.exe exits at once, so its parent
# is gone -- and services.exe, svchost's only parent, never exits.
$parentLiveDir = 'C:\Users\Public\dz_selftest_parent_live'
$parentLiveExe = Join-Path $parentLiveDir 'svchost.exe'
$parentGoneDir = 'C:\Users\Public\dz_selftest_parent_gone'
$parentGoneExe = Join-Path $parentGoneDir 'svchost.exe'
# One of each: a copy of ping.exe named wininit.exe. Windows runs exactly one
# wininit.exe, so a second is an impostor whatever started it -- the shape of
# a renamed chain, where every parent NAME looks right.
$onlyOneDir = 'C:\Users\Public\dz_selftest_onlyone'
$onlyOneExe = Join-Path $onlyOneDir 'wininit.exe'
# A file that LOOKS like a memory dump of LSASS, where Windows would write one
# if it were told to (Microsoft's documented default folder for silent process
# exit). Nothing is dumped and nothing is configured: it is one line of text
# behind a minidump signature, so a cleanup that fails cannot leave this
# machine writing credentials to disk. The name carries the harness marker, and
# the check names that marker in its finding, so a leftover cannot send its
# owner into an incident response -- while still being reported, as a real one
# would be. The folder itself may already exist (Windows uses it); the cold
# cleanup removes only this file, never the folder, since a real dump beside it
# would be evidence.
$lsassDumpDir  = Join-Path $env:TEMP 'Silent Process Exit'
$lsassDumpFile = Join-Path $lsassDumpDir 'lsass_dz_selftest.dmp'
# Section 18a: a copy of ping.exe whose NAME holds an ioc_processes.txt entry
# (chisel), and a twin whose name holds none (level_agent is an RMM name the
# list deliberately dropped). A plain directory under C:\ -- not Temp, where
# ioc_file_paths lists %TEMP%\chisel.exe, and not Users\Public, which Section
# 4 grades -- so 18a is the only check the plant reaches.
$iocProcDir    = 'C:\dz_selftest_ioc'
$iocProcExe    = Join-Path $iocProcDir 'dz_selftest_evil_chisel.exe'
$iocBenignDir  = 'C:\dz_selftest_ioc_benign'
$iocBenignExe  = Join-Path $iocBenignDir 'dz_selftest_evil_benign_level_agent.exe'
# What 18a and 18f print for the two plants, anchored inside each subsection
# (the names also appear elsewhere: Section 3 copies the whole DNS cache).
# Each benign twin is graded only when its sibling matched: a twin that is
# absent because the matcher never ran has tested nothing.
$ioc18aExpect = '(?s)--- \[18a\] Process IOC Match ---(?:(?!--- \[18b\]).)*?dz_selftest_evil_chisel\.exe\s+\d+\s+C:\\dz_selftest_ioc\\(?:(?!--- \[18b\]).)*?\[WARNING\] Process IOC matches found above'
$ioc18fExpect = '(?s)--- \[18f\] DNS Cache C2 Domain Match ---(?:(?!--- \[18g\]).)*?dz-selftest-evil\.ngrok\.io(?:(?!--- \[18g\]).)*?\[WARNING\] C2 domain IOC matches found in DNS cache'
# Sections 18c, 18d and 18h: one plant each that the list names, and a twin
# that only looks like one. 18c matches a service's name or display name as a
# substring (PSEXESVC is PsExec's service); its twin carries the real Windows
# service name SecurityHealthService, which the list's look-alike entry
# securityhealthservice2 must not match. Both services run notepad.exe, a
# validly signed Microsoft binary, and are never started, so Section 7 grades
# them clean and cannot hide the Section 7 case's own plant; their names carry
# dz_selftest, which the Event 7045 check excludes. 18d tests an exact expanded
# path; its twin is the same file name in a folder the list does not name. 18h
# looks a value up by exact name; its twin's name only contains a listed one.
# The Run value points at a file that does not exist, so nothing runs at
# logon, and its data holds dz_selftest but not dz_selftest_evil, so it cannot
# satisfy the Run-key backdoor case's expectation on that case's behalf.
# Not dz_selftest_evil_*: a [WARNING] line elsewhere (the baseline diff lists a
# new service) holding the marker would satisfy the Run-key backdoor case's
# expectation for it. dz_selftest alone is still what the 7045 check excludes.
$iocSvcName    = 'dz_selftest_ioc_PSEXESVC'
$iocSvcTwin    = 'dz_selftest_SecurityHealthService'
$iocSvcImage   = Join-Path $env:SystemRoot 'System32\notepad.exe'
$iocStageFile  = Join-Path $env:TEMP 'beacon.bin'
$iocStageTwinDir = Join-Path $env:TEMP 'dz_selftest_ioc_twin'
$iocRunName    = 'ChromeUpdate'
$iocRunTwin    = 'ChromeUpdateHelper_dz_selftest'
$iocRunData    = '"C:\dz_selftest_ioc_absent\ChromeUpdate.exe"'
$ioc18cExpect = '(?s)--- \[18c\] Service IOC Match ---(?:(?!--- \[18d\]).)*?dz_selftest_ioc_PSEXESVC(?:(?!--- \[18d\]).)*?\[WARNING\] Service IOC matches found\.'
# The exact planted path, not the bare file name: the twin's path also ends in
# \beacon.bin, so a bare-name expectation would pass on the twin alone.
$ioc18dExpect = '(?s)--- \[18d\] Suspicious File Path IOC Check ---(?:(?!--- \[18e\]).)*?\[CRITICAL\] Known malware staging files found:(?:(?!--- \[18e\]).)*?' + [regex]::Escape($iocStageFile) + '\r?\n'
$ioc18hExpect = '(?s)--- \[18h\] Registry IOC Check ---(?:(?!--- \[18i\]).)*?\[WARNING\] Suspicious registry IOCs found:(?:(?!--- \[18i\]).)*?\\Run\\ChromeUpdate = '
# Section 14's archive-staging check (T1560): a two-part RAR 5.0 volume set
# whose first block is the archive-encryption header -- the `rar a -hp -v`
# shape every intrusion report describes -- in the shared Public folder, with
# no Mark of the Web, so it reads as made on this machine. 42 inert bytes
# each (signature, one encryption header, filler): no archiver can open it
# and nothing in it executes. Beside it a plain zip Compress-Archive makes,
# the shape Explorer's "Compress" makes, which must stay quiet.
$archDir    = 'C:\Users\Public\dz_selftest_arch'
$archRar5Hp = [byte[]]@(0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x15, 0x04, 0x00, 0x00, 0x00, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09)
$archExpect = '(?s)--- \[T1560\] Archives made on this machine(?:(?!--- NTFS Alternate Data Streams).)*?\[CRITICAL\] An archive made on this machine is password-protected AND split into volumes, in a staging folder: C:\\Users\\Public\\dz_selftest_arch\\collected\.part1\.rar \(\+1 more part\(s\) of this set\)'
# Baseline/diff: the audit auto-diffs when a snapshot exists at OUTDIR. The
# harness seeds one BEFORE the audit runs, with the planted Run-key backdoor
# deliberately absent from it, so the audit's diff must report that autorun as
# NEW -- proving end-to-end wiring the isolated helpers test cannot cover.
$baselineFile = Join-Path $OutDir 'baseline.snapshot'

# The three HOSTS plants share one cleanup. tests\cleanup_selftest.ps1 carries
# an identical copy (it must run standalone and cold); tools\lint_shared_copies.ps1
# keeps the two byte-identical.
function Remove-HostsMarkerLines {
    # Drop every HOSTS line that holds the marker and keep every other byte as
    # it was -- encoding, BOM and line endings. The bytes go through Latin-1,
    # which maps each byte to one character and back unchanged, and the text is
    # split after each LF, so nothing is decoded or re-encoded. (Get-Content /
    # Set-Content -Encoding UTF8 rewrote the whole file and, on 5.1, added a
    # BOM.) The file is rewritten only when a line was removed. Another process
    # (the DNS Client, an antivirus) can hold the file for a moment, so a failed
    # read or write is retried; a cleanup that needed more than one attempt
    # says so, and one that still fails after the last attempt throws with the
    # error of the call that failed. Returns the number of lines removed.
    param([string]$Path, [string]$Marker)
    $latin1 = [Text.Encoding]::GetEncoding(28591)
    $rx = [regex]::Escape($Marker)
    $first = $null
    $last = $null
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        try {
            $lines = [regex]::Split($latin1.GetString([IO.File]::ReadAllBytes($Path)), '(?<=\n)')
            $kept = @($lines | Where-Object { $_ -notmatch $rx })
            $removed = $lines.Count - $kept.Count
            if ($removed -gt 0) { [IO.File]::WriteAllBytes($Path, $latin1.GetBytes(-join $kept)) }
            if ($attempt -gt 1) {
                Write-Host ("  NOTE: HOSTS cleanup needed {0} attempts (first error: {1}: {2})" -f $attempt, $first.GetType().Name, $first.Message)
            }
            return $removed
        } catch {
            $last = $_.Exception
            if ($null -eq $first) { $first = $last }
            if ($attempt -lt 5) { Start-Sleep -Milliseconds 400 }
        }
    }
    throw ("HOSTS cleanup failed after 5 attempts (last error: {0}: {1})" -f $last.GetType().Name, $last.Message)
}

# Each case: Name, Tier, Plant/Cleanup script blocks, and Expect -- a regex that
# must appear in the final report text for the detection to count as firing.
#
# BLAST-RADIUS MANIFEST (required on every case; tests\safety_invariants.ps1
# fails the build on any case without one, and infers the axes from what the
# Plant body touches, so a declaration cannot be quietly omitted):
#   Touches = @('<kind>:<target>[|<coldkey>]', ...)  every host mutation the
#             Plant makes. kind is one of registry, file, service, account,
#             network, firewall, defender, hosts. <coldkey> is the substring
#             tests\cleanup_selftest.ps1 must contain to prove the standalone
#             cold recovery removes it (default: the text after the last '\').
#   Affects = @(...) subset of 'logon' (LogonUI / Winlogon / lsass / credential
#             path -- the lockout class), 'boot' (loaded before any user
#             session), 'network' (changes exposure or name resolution),
#             'defense' (leaves the machine LESS protected while planted, so an
#             interrupted run matters). @() when none.
#   A case with 'logon' in Affects must carry LockScreenRisk (the reason shown
#   when -NoLockScreenRisk skips it) and vice versa. Literal strings only.
$cases = @(
    @{
        Name   = 'WDigest UseLogonCredential=1 -> CRITICAL (plaintext creds in RAM)'
        Attack = @('T1003.001')
        Tier   = 'required'
        Touches= @('registry:HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential')
        Affects= @('defense')
        Expect = 'WDigest ENABLED'
        Plant  = { New-Item -Path $wdigestKey -Force | Out-Null
                   Set-ItemProperty -Path $wdigestKey -Name UseLogonCredential -Value 1 -Type DWord -Force }
        Cleanup= { Remove-ItemProperty -Path $wdigestKey -Name UseLogonCredential -EA SilentlyContinue }
    },
    @{
        Name   = 'HOSTS entry mapping a domain to a public IP -> WARNING (DNS hijack)'
        Tier   = 'required'
        Touches= @('hosts:%SystemRoot%\System32\drivers\etc\hosts|drivers\etc\hosts')
        Affects= @('network')
        Expect = 'Non-standard entries found in HOSTS'
        # Add-Content joins a last line that has no newline, so add one only then.
        Plant  = { $nl = ''; $b = [IO.File]::ReadAllBytes($hostsPath); if ($b.Length -gt 0 -and $b[$b.Length - 1] -ne 10) { $nl = "`r`n" }
                   Add-Content -LiteralPath $hostsPath -Value ($nl + ("203.0.113.5 {0}.example" -f $MARK)) }
        # Remove-HostsMarkerLines (top of this file) keeps every other byte of the
        # file as it was. An earlier cleanup read with the ANSI codepage and
        # rewrote ASCII, turning a UTF-8 hosts file's non-ASCII comments into '?';
        # the one after it rewrote the whole file as UTF-8 with a BOM. A test
        # harness must leave the machine as it found it; silently re-encoding a
        # system file it only borrowed is not an acceptable side effect of
        # asserting a detection.
        Cleanup= { [void](Remove-HostsMarkerLines -Path $hostsPath -Marker $MARK) }
    },
    @{
        Name   = 'Run-key backdoor (encoded PowerShell) -> flagged as suspicious'
        Attack = @('T1547.001')
        Tier   = 'required'  # boot_activesetup_check.ps1 -Part Run grades Run keys (issue #138; since 2026-12-12)
        Touches= @('registry:HKCU:\Software\Microsoft\Windows\CurrentVersion\Run\dz_selftest_evil|Run-key backdoor (encoded PowerShell)')
        Affects= @()
        Expect = ('(?im)(\[(WARNING|CRITICAL)\][^\r\n]*{0}|{0}[^\r\n]*(suspicious|encoded|backdoor))' -f $MARK)
        Plant  = { if (-not (Test-Path $runKey)) { New-Item -Path $runKey -Force | Out-Null }
                   Set-ItemProperty -Path $runKey -Name $MARK -Value 'powershell -w hidden -enc ZQBjAGgAbwA=' -Force }
        Cleanup= { Remove-ItemProperty -Path $runKey -Name $MARK -EA SilentlyContinue }
    },
    @{
        Name   = 'Run-key autorun whose VALUE NAME starts with "PS" -> still flagged (note-property filter evasion)'
        Attack = @('T1547.001')
        Tier   = 'required'
        Touches= @('registry:HKCU:\Software\Microsoft\Windows\CurrentVersion\Run\PSdz_selftest_evil|Run-key backdoor (PS-prefixed)')
        Affects= @()
        # Every registry evaluator skipped PowerShell's synthetic note-properties
        # with `-match '^PS'`, a PREFIX match. That also skipped any real value
        # whose name merely began with "PS", so naming an autorun "PSUpdater"
        # hid it from the check entirely -- a one-word evasion of the tool's
        # most important persistence detection. The plant below is the ordinary
        # encoded-PowerShell backdoor under a "PS"-prefixed value name; it must
        # be flagged exactly as the plain-named one is.
        Expect = ('(?im)(\[(WARNING|CRITICAL)\][^\r\n]*PS{0}|PS{0}[^\r\n]*(suspicious|encoded|backdoor))' -f $MARK)
        Plant  = { if (-not (Test-Path $runKey)) { New-Item -Path $runKey -Force | Out-Null }
                   Set-ItemProperty -Path $runKey -Name ("PS{0}" -f $MARK) -Value 'powershell -w hidden -enc ZQBjAGgAbwA=' -Force }
        Cleanup= { Remove-ItemProperty -Path $runKey -Name ("PS{0}" -f $MARK) -EA SilentlyContinue }
    },
    @{
        Name   = 'IFEO Debugger on a NON-accessibility binary (notepad) -> escalated'
        Tier   = 'required'  # persistence_eval.ps1 escalates ANY IFEO Debugger (issue #138)
        Touches= @('registry:HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe')
        Affects= @()
        Expect = '(?im)IFEO Debugger hijack[^\r\n]*notepad'
        Plant  = { New-Item -Path $ifeoKey -Force | Out-Null
                   Set-ItemProperty -Path $ifeoKey -Name Debugger -Value 'cmd.exe' -Force }
        Cleanup= { Remove-Item -Path $ifeoKey -Recurse -Force -EA SilentlyContinue }
    },
    @{
        Name   = 'Startup-folder script autorun -> flagged (T1547.001)'
        Attack = @('T1547.001')
        Tier   = 'required'  # boot_activesetup_check.ps1 -Part Startup (since 2026-12-12); same dump-without-verdict class as #138
        Touches= @('file:<Startup>\dz_selftest_evil.vbs|Startup script (.vbs)')
        Affects= @()
        Expect = ('(?im)\[(WARNING|CRITICAL)\] Startup item [^\r\n]*{0}' -f $MARK)
        Plant  = { Set-Content -LiteralPath $startupVbs -Value "WScript.Echo ""$MARK""" -Encoding ASCII }
        Cleanup= { Remove-Item -LiteralPath $startupVbs -Force -EA SilentlyContinue }
    },
    @{
        Name   = 'AppCert DLL registered -> flagged (T1546.009)'
        LockScreenRisk = 'loaded on process creation; Winlogon spawns processes during logon'
        Attack = @('T1546.009')
        Tier   = 'required'  # startup_eval.ps1; uncovered sibling of AppInit_DLLs
        Touches= @('registry:HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls\dz_selftest_evil|AppCertDlls')
        Affects= @('logon')
        Expect = ('(?im)\[(WARNING|CRITICAL)\] AppCert DLL [^\r\n]*{0}' -f $MARK)
        Plant  = { if (-not (Test-Path $appcertKey)) { New-Item -Path $appcertKey -Force | Out-Null }
                   Set-ItemProperty -Path $appcertKey -Name $MARK -Value 'C:\Windows\Temp\dz_selftest_evil.dll' -Force }
        Cleanup= { Remove-ItemProperty -Path $appcertKey -Name $MARK -EA SilentlyContinue }
    },
    @{
        Name   = 'Unsigned kernel driver in a drop location -> flagged (BYOVD/T1562.001)'
        Attack = @('T1562.001', 'T1068')
        Tier   = 'required'  # driver_audit.ps1; signature catch-all -- renaming cannot evade
        Touches= @('file:C:\Users\Public\dz_selftest_evil.sys|Fake kernel driver')
        Affects= @()
        Expect = ('(?im)\[(WARNING|CRITICAL)\] Driver [^\r\n]*{0}\.sys' -f $MARK)
        Plant  = { Set-Content -LiteralPath $drvPlant -Value 'MZ not-a-real-driver' -Encoding ASCII }
        Cleanup= { Remove-Item -LiteralPath $drvPlant -Force -EA SilentlyContinue }
    },
    @{
        Name   = 'Account hidden from the sign-in screen -> flagged (T1564.002)'
        Attack = @('T1564.002', 'T1564')
        Tier   = 'required'  # stalkerware_check.ps1; covert-monitoring path
        Touches= @('registry:HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList\dz_selftest_evil|UserList')
        Affects= @()
        Expect = ('(?im)\[(WARNING|CRITICAL)\][^\r\n]*HIDDEN[^\r\n]*{0}' -f $MARK)
        Plant  = { if (-not (Test-Path $userListKey)) { New-Item -Path $userListKey -Force | Out-Null }
                   Set-ItemProperty -Path $userListKey -Name $MARK -Value 0 -Type DWord -Force }
        Cleanup= { Remove-ItemProperty -Path $userListKey -Name $MARK -EA SilentlyContinue }
    },
    @{
        Name   = 'AppInit_DLLs set -> flagged (T1546.010)'
        LockScreenRisk = 'injected into every user32-linked GUI process -- LogonUI is one of them'
        Attack = @('T1546.010')
        Tier   = 'required'  # emulation corpus; DLL injected into every GUI process
        Touches= @('registry:HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs')
        Affects= @('logon')
        Expect = '(?im)\[CRITICAL\] AppInit_DLLs is set \(T1546\.010\)'
        Plant  = { $script:appInitPrev = (Get-ItemProperty -Path $appInitKey -Name 'AppInit_DLLs' -EA SilentlyContinue).AppInit_DLLs
                   Set-ItemProperty -Path $appInitKey -Name 'AppInit_DLLs' -Value $comDll -Force }
        # Same rule as the screensaver case: a captured "previous" that is the
        # plant itself (leftover from an interrupted run) must never be restored
        # -- AppInit_DLLs loads into every GUI process, so re-registering the
        # planted DLL would be the most damaging thing this harness could do.
        Cleanup= { if (($null -ne $script:appInitPrev) -and ("$script:appInitPrev" -notmatch 'dz_selftest|dz_evil|\\Users\\Public\\')) {
                       Set-ItemProperty -Path $appInitKey -Name 'AppInit_DLLs' -Value $script:appInitPrev -Force
                   } else {
                       if ($script:appInitPrev) { Write-Host "  NOTE: prior AppInit_DLLs read as '$script:appInitPrev' (a leftover plant); clearing rather than restoring it." }
                       Set-ItemProperty -Path $appInitKey -Name 'AppInit_DLLs' -Value '' -Force
                   } }
    },
    @{
        Name   = 'HKCU COM CLSID InprocServer32 hijack -> flagged (T1546.015)'
        Attack = @('T1546.015')
        Tier   = 'required'  # emulation corpus; userland COM persistence
        Touches= @('registry:HKCU:\Software\Classes\CLSID\{dead1111-0000-0000-0000-00000000c015}')
        Affects= @()
        # Pinned to [WARNING]: this matched [INFO] equally well, so it would
        # have passed if the whole check were demoted. The plant writes only
        # the registry value and never creates the DLL, so it is graded
        # through the missing-file branch -- and must stay WARNING because
        # C:\Users\Public\ is a staging path.
        Expect = '(?im)\[WARNING\]\[T1546\.015\][\s\S]{0,800}dz_selftest_evil_com'
        Plant  = { New-Item -Path "$comKey\InprocServer32" -Force | Out-Null
                   Set-ItemProperty -Path "$comKey\InprocServer32" -Name '(default)' -Value $comDll -Force }
        Cleanup= { Remove-Item -Path $comKey -Recurse -Force -EA SilentlyContinue }
    },
    @{
        Name   = 'Accessibility IFEO hijack on sethc.exe -> flagged (T1546.008)'
        Attack = @('T1546.008')
        Tier   = 'required'  # emulation corpus; nation-state login-screen backdoor
        Touches= @('registry:HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe')
        Affects= @()
        Expect = '(?im)\[CRITICAL\] IFEO Debugger hijack: sethc\.exe'
        Plant  = { New-Item -Path $sethcIfeoKey -Force | Out-Null
                   Set-ItemProperty -Path $sethcIfeoKey -Name 'Debugger' -Value 'cmd.exe' -Force }
        Cleanup= { Remove-Item -Path $sethcIfeoKey -Recurse -Force -EA SilentlyContinue }
    },
    @{
        Name   = 'svchost.exe running from Users\Public -> flagged as masquerading (T1036)'
        Attack = @('T1036')
        Tier   = 'required'  # masquerade_check.ps1; the one real gap the 2026-09 retrospective found
        Touches= @('file:C:\Users\Public\dz_selftest_masq\svchost.exe|dz_selftest_masq')
        Affects= @()
        Expect = '(?im)\[WARNING\] Process svchost\.exe \(PID \d+\) runs from .*dz_selftest_masq'
        Plant  = { New-Item -ItemType Directory -Path $masqDir -Force | Out-Null
                   Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\ping.exe') -Destination $masqExe -Force
                   Start-Process -FilePath $masqExe -ArgumentList '-n 1500 127.0.0.1' -WindowStyle Hidden | Out-Null }
        Cleanup= { Get-Process -Name 'svchost' -EA SilentlyContinue |
                     Where-Object { $_.Path -and $_.Path.StartsWith($masqDir, [StringComparison]::OrdinalIgnoreCase) } |
                     Stop-Process -Force -EA SilentlyContinue
                   Start-Sleep -Milliseconds 500
                   Remove-Item -LiteralPath $masqDir -Recurse -Force -EA SilentlyContinue }
    },
    @{
        Name   = 'svchost.exe started by a living wrong parent -> flagged as masquerading by parent (T1036)'
        Attack = @('T1036')
        Tier   = 'required'  # masquerade_check.ps1's parent rule
        Touches= @('file:C:\Users\Public\dz_selftest_parent_live\svchost.exe|dz_selftest_parent_live')
        Affects= @()
        Expect = '(?im)\[WARNING\] Process svchost\.exe \(PID \d+\) has the wrong parent: PID \d+ belongs to .+? -- Windows starts svchost\.exe only from services\.exe, which runs until shutdown \(T1036 masquerading by parent\)\r?\n\s+child:  C:\\Users\\Public\\dz_selftest_parent_live\\svchost\.exe'
        Plant  = { New-Item -ItemType Directory -Path $parentLiveDir -Force | Out-Null
                   Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\ping.exe') -Destination $parentLiveExe -Force
                   Start-Process -FilePath $parentLiveExe -ArgumentList '-n 1500 127.0.0.1' -WindowStyle Hidden | Out-Null
                   Start-Sleep -Milliseconds 500
                   if (-not @(Get-Process -EA SilentlyContinue | Where-Object { $_.Path -eq $parentLiveExe }).Count) { throw 'the svchost.exe copy is not running' } }
        Cleanup= { Get-Process -EA SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($parentLiveDir + '\', [StringComparison]::OrdinalIgnoreCase) } | Stop-Process -Force -EA SilentlyContinue
                   Start-Sleep -Milliseconds 500
                   Remove-Item -LiteralPath $parentLiveDir -Recurse -Force -EA SilentlyContinue }
    },
    @{
        Name   = 'svchost.exe whose parent exited -> flagged as masquerading by parent (T1036)'
        Attack = @('T1036')
        Tier   = 'required'  # masquerade_check.ps1's parent rule: services.exe never exits
        Touches= @('file:C:\Users\Public\dz_selftest_parent_gone\svchost.exe|dz_selftest_parent_gone')
        Affects= @()
        Expect = '(?im)\[WARNING\] Process svchost\.exe \(PID \d+\) has the wrong parent: (the process that started it \(PID \d+\) is no longer running|PID \d+ belongs to .+?) -- Windows starts svchost\.exe only from services\.exe, which runs until shutdown \(T1036 masquerading by parent\)\r?\n\s+child:  C:\\Users\\Public\\dz_selftest_parent_gone\\svchost\.exe'
        Plant  = { New-Item -ItemType Directory -Path $parentGoneDir -Force | Out-Null
                   Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\ping.exe') -Destination $parentGoneExe -Force
                   # cmd.exe starts the copy and exits at once: the copy's parent is gone.
                   $c = Start-Process -FilePath $env:ComSpec -ArgumentList ('/c start "" /b "' + $parentGoneExe + '" -n 1500 127.0.0.1') -WindowStyle Hidden -PassThru
                   if (-not $c.WaitForExit(15000)) { throw 'cmd.exe did not exit after starting the svchost.exe copy' }
                   Start-Sleep -Milliseconds 500
                   if (-not @(Get-Process -EA SilentlyContinue | Where-Object { $_.Path -eq $parentGoneExe }).Count) { throw 'the svchost.exe copy is not running' } }
        Cleanup= { Get-Process -EA SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($parentGoneDir + '\', [StringComparison]::OrdinalIgnoreCase) } | Stop-Process -Force -EA SilentlyContinue
                   Start-Sleep -Milliseconds 500
                   Remove-Item -LiteralPath $parentGoneDir -Recurse -Force -EA SilentlyContinue }
    },
    @{
        Name   = 'A second wininit.exe -> flagged as one Windows never runs twice (T1036)'
        Attack = @('T1036')
        Tier   = 'required'  # masquerade_check.ps1's one-of-each rule: the renamed-chain catch
        Touches= @('file:C:\Users\Public\dz_selftest_onlyone\wininit.exe|dz_selftest_onlyone')
        Affects= @()
        Expect = '(?im)\[WARNING\] Windows runs one wininit\.exe; this snapshot holds 2 -- all but one are impostors \(T1036 masquerading by parent\)(\r?\n\s+instance: [^\r\n]*)*?\r?\n\s+instance: PID \d+, parent [^\r\n]*, C:\\Users\\Public\\dz_selftest_onlyone\\wininit\.exe, session '
        Plant  = { New-Item -ItemType Directory -Path $onlyOneDir -Force | Out-Null
                   Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\ping.exe') -Destination $onlyOneExe -Force
                   Start-Process -FilePath $onlyOneExe -ArgumentList '-n 1500 127.0.0.1' -WindowStyle Hidden | Out-Null
                   Start-Sleep -Milliseconds 500
                   if (-not @(Get-Process -EA SilentlyContinue | Where-Object { $_.Path -eq $onlyOneExe }).Count) { throw 'the wininit.exe copy is not running' } }
        Cleanup= { Get-Process -EA SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($onlyOneDir + '\', [StringComparison]::OrdinalIgnoreCase) } | Stop-Process -Force -EA SilentlyContinue
                   Start-Sleep -Milliseconds 500
                   Remove-Item -LiteralPath $onlyOneDir -Recurse -Force -EA SilentlyContinue }
    },
    @{
        Name   = 'A file that looks like a memory dump of LSASS -> flagged as credentials on disk (T1003.001)'
        Attack = @('T1003.001')
        Tier   = 'required'  # lsass_dump_config.ps1: the end-to-end path, line -> marker -> ledger row
        Touches= @('file:%TEMP%\Silent Process Exit\lsass_dz_selftest.dmp|lsass_dz_selftest')
        Affects= @()
        Expect = '(?im)\[CRITICAL\] A memory dump of lsass\.exe is on disk: [^\r\n]*lsass_dz_selftest\.dmp[^\r\n]*carries dz_selftest'
        Plant  = { New-Item -ItemType Directory -Path $lsassDumpDir -Force | Out-Null
                   # The first four bytes are the minidump signature, because
                   # the check grades the HEADER and not the name: without them
                   # this plant would prove only the name rule. Nothing else in
                   # the file is a dump -- it is one line of text.
                   Set-Content -LiteralPath $lsassDumpFile -Value 'MDMP not a dump: a doze_sec detection self-test file' -Encoding ASCII -NoNewline
                   if (-not (Test-Path -LiteralPath $lsassDumpFile)) { throw 'the fake dump file was not created' } }
        Cleanup= { Remove-Item -LiteralPath $lsassDumpFile -Force -EA SilentlyContinue }
    },
    @{
        Name   = 'Process whose name holds an ioc_processes.txt entry -> Section 18a Process IOC match (T1057)'
        Attack = @('T1057')
        Tier   = 'required'
        Touches= @('file:C:\dz_selftest_ioc\dz_selftest_evil_chisel.exe|dz_selftest_ioc')
        Affects= @()
        Expect = $ioc18aExpect
        Plant  = { New-Item -ItemType Directory -Path $iocProcDir -Force | Out-Null
                   Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\ping.exe') -Destination $iocProcExe -Force
                   Start-Process -FilePath $iocProcExe -ArgumentList '-n 1500 127.0.0.1' -WindowStyle Hidden | Out-Null
                   Start-Sleep -Milliseconds 500
                   if (-not @(Get-Process -EA SilentlyContinue | Where-Object { $_.Path -eq $iocProcExe }).Count) { throw 'the IOC-named process is not running' } }
        Cleanup= { Get-Process -EA SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($iocProcDir + '\', [StringComparison]::OrdinalIgnoreCase) } | Stop-Process -Force -EA SilentlyContinue
                   Start-Sleep -Milliseconds 500
                   Remove-Item -LiteralPath $iocProcDir -Recurse -Force -EA SilentlyContinue }
    },
    @{
        Name   = 'Process named like an RMM agent the list dropped -> NOT a Section 18a match (benign twin)'
        Tier   = 'required'
        Touches= @('file:C:\dz_selftest_ioc_benign\dz_selftest_evil_benign_level_agent.exe|dz_selftest_ioc_benign')
        Affects= @()
        Invert = $true
        Expect = '(?s)--- \[18a\] Process IOC Match ---(?:(?!--- \[18b\]).)*?dz_selftest_evil_benign_level_agent'
        TestableIf       = { [regex]::IsMatch($text, $ioc18aExpect) }
        UntestableReason = 'the chisel-named plant did not reach 18a either, so 18a never matched anything this run'
        Plant  = { New-Item -ItemType Directory -Path $iocBenignDir -Force | Out-Null
                   Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\ping.exe') -Destination $iocBenignExe -Force
                   Start-Process -FilePath $iocBenignExe -ArgumentList '-n 1500 127.0.0.1' -WindowStyle Hidden | Out-Null
                   Start-Sleep -Milliseconds 500
                   if (-not @(Get-Process -EA SilentlyContinue | Where-Object { $_.Path -eq $iocBenignExe }).Count) { throw 'the twin process is not running' } }
        Cleanup= { Get-Process -EA SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($iocBenignDir + '\', [StringComparison]::OrdinalIgnoreCase) } | Stop-Process -Force -EA SilentlyContinue
                   Start-Sleep -Milliseconds 500
                   Remove-Item -LiteralPath $iocBenignDir -Recurse -Force -EA SilentlyContinue }
    },
    @{
        Name   = 'Service whose name holds an ioc_services.txt entry -> Section 18c Service IOC match (T1543)'
        Attack = @('T1543')
        Tier   = 'required'
        Touches= @('service:dz_selftest_ioc_PSEXESVC|dz_selftest_ioc_PSEXESVC')
        Affects= @()
        Expect = $ioc18cExpect
        Plant  = { $r = & sc.exe create $iocSvcName 'binPath=' $iocSvcImage 'start=' 'demand' 'DisplayName=' 'PSEXESVC dz_selftest plant'
                   if ($LASTEXITCODE -ne 0) { throw ("sc create failed: {0}" -f ($r -join ' ')) } }
        Cleanup= { & sc.exe delete $iocSvcName | Out-Null }
    },
    @{
        Name   = 'Service carrying the real SecurityHealthService name -> NOT a Section 18c match (benign twin)'
        Tier   = 'required'
        Touches= @('service:dz_selftest_SecurityHealthService|dz_selftest_SecurityHealthService')
        Affects= @()
        Invert = $true
        Expect = '(?s)--- \[18c\] Service IOC Match ---(?:(?!--- \[18d\]).)*?dz_selftest_SecurityHealthService'
        TestableIf       = { [regex]::IsMatch($text, $ioc18cExpect) }
        UntestableReason = 'the PSEXESVC-named plant did not reach 18c either, so 18c never matched anything this run'
        Plant  = { $r = & sc.exe create $iocSvcTwin 'binPath=' $iocSvcImage 'start=' 'demand' 'DisplayName=' 'Windows Security Service dz_selftest twin'
                   if ($LASTEXITCODE -ne 0) { throw ("sc create failed: {0}" -f ($r -join ' ')) } }
        Cleanup= { & sc.exe delete $iocSvcTwin | Out-Null }
    },
    @{
        Name   = 'File at a staging path on ioc_file_paths.txt -> Section 18d staging file match (T1074)'
        Attack = @('T1074')
        Tier   = 'required'
        Touches= @('file:%TEMP%\beacon.bin (harmless text holding the marker)|beacon.bin')
        Affects= @()
        Expect = $ioc18dExpect
        Plant  = { if ((Test-Path -LiteralPath $iocStageFile) -and ((Get-Content -LiteralPath $iocStageFile -Raw -EA SilentlyContinue) -notmatch $MARK)) { throw ("{0} already exists and is not ours -- inspect it before planting over it" -f $iocStageFile) }
                   Set-Content -LiteralPath $iocStageFile -Value ("{0} 18d plant: harmless text at a listed staging path" -f $MARK) -Encoding ASCII }
        Cleanup= { if ((Test-Path -LiteralPath $iocStageFile) -and ((Get-Content -LiteralPath $iocStageFile -Raw -EA SilentlyContinue) -match $MARK)) { Remove-Item -LiteralPath $iocStageFile -Force -EA SilentlyContinue } }
    },
    @{
        Name   = 'Same file name in a folder the list does not name -> NOT a Section 18d match (benign twin)'
        Tier   = 'required'
        Touches= @('file:%TEMP%\dz_selftest_ioc_twin\beacon.bin|dz_selftest_ioc_twin')
        Affects= @()
        Invert = $true
        Expect = '(?s)--- \[18d\] Suspicious File Path IOC Check ---(?:(?!--- \[18e\]).)*?dz_selftest_ioc_twin'
        TestableIf       = { [regex]::IsMatch($text, $ioc18dExpect) }
        UntestableReason = 'the planted staging file did not reach 18d either, so 18d never matched anything this run'
        Plant  = { New-Item -ItemType Directory -Path $iocStageTwinDir -Force | Out-Null
                   Set-Content -LiteralPath (Join-Path $iocStageTwinDir 'beacon.bin') -Value ("{0} 18d twin" -f $MARK) -Encoding ASCII }
        Cleanup= { Remove-Item -LiteralPath $iocStageTwinDir -Recurse -Force -EA SilentlyContinue }
    },
    @{
        Name   = 'Run value named on ioc_registry.txt -> Section 18h registry IOC match (T1112)'
        Attack = @('T1112')
        Tier   = 'required'
        Touches= @('registry:HKCU:\Software\Microsoft\Windows\CurrentVersion\Run\ChromeUpdate (points at a file that does not exist)|dz_selftest_ioc_absent')
        Affects= @()
        Expect = $ioc18hExpect
        Plant  = { if (-not (Test-Path $runKey)) { New-Item -Path $runKey -Force | Out-Null }
                   $prior = (Get-ItemProperty -Path $runKey -Name $iocRunName -EA SilentlyContinue).$iocRunName
                   if ($prior -and $prior -notmatch 'dz_selftest_ioc_absent') { throw ("a Run value named {0} already exists and is not ours -- inspect it before planting over it" -f $iocRunName) }
                   Set-ItemProperty -Path $runKey -Name $iocRunName -Value $iocRunData -Force }
        Cleanup= { $v = (Get-ItemProperty -Path $runKey -Name $iocRunName -EA SilentlyContinue).$iocRunName
                   if ($v -and $v -match 'dz_selftest_ioc_absent') { Remove-ItemProperty -Path $runKey -Name $iocRunName -EA SilentlyContinue } }
    },
    @{
        Name   = 'Run value whose name only contains a listed name -> NOT a Section 18h match (benign twin)'
        Tier   = 'required'
        Touches= @('registry:HKCU:\Software\Microsoft\Windows\CurrentVersion\Run\ChromeUpdateHelper_dz_selftest|ChromeUpdateHelper_dz_selftest')
        Affects= @()
        Invert = $true
        Expect = '(?s)--- \[18h\] Registry IOC Check ---(?:(?!--- \[18i\]).)*?ChromeUpdateHelper_dz_selftest'
        TestableIf       = { [regex]::IsMatch($text, $ioc18hExpect) }
        UntestableReason = 'the planted ChromeUpdate value did not reach 18h either, so 18h never matched anything this run'
        Plant  = { if (-not (Test-Path $runKey)) { New-Item -Path $runKey -Force | Out-Null }
                   Set-ItemProperty -Path $runKey -Name $iocRunTwin -Value '"C:\dz_selftest_ioc_absent\ChromeUpdateHelper.exe"' -Force }
        Cleanup= { Remove-ItemProperty -Path $runKey -Name $iocRunTwin -EA SilentlyContinue }
    },
    @{
        Name   = 'DNS cache holds a domain on ioc_domains.txt -> Section 18f C2 domain match (T1071.004)'
        Attack = @('T1071.004')
        Tier   = 'required'
        Touches= @('hosts:%SystemRoot%\System32\drivers\etc\hosts|drivers\etc\hosts')
        Affects= @('network')
        # A HOSTS line, not a lookup: Windows preloads HOSTS entries into the
        # resolver cache that ipconfig /displaydns lists, so nothing is sent to
        # the network. Loopback and not a security domain, so Section 3 grades
        # it INFO. Anchored inside 18f: Section 3 copies the whole cache too.
        Expect = $ioc18fExpect
        VoidIf     = { -not ((& ipconfig /displaydns 2>$null | Out-String) -match 'dz-selftest-evil\.ngrok\.io') }
        VoidReason = 'the DNS Client did not load the planted HOSTS line into its cache, so 18f had nothing to match'
        # Add-Content joins a last line that has no newline, so add one only then.
        Plant  = { $nl = ''; $b = [IO.File]::ReadAllBytes($hostsPath); if ($b.Length -gt 0 -and $b[$b.Length - 1] -ne 10) { $nl = "`r`n" }
                   Add-Content -LiteralPath $hostsPath -Value ($nl + ("127.0.0.1 dz-selftest-evil.ngrok.io # {0}" -f $MARK)) }
        Cleanup= { [void](Remove-HostsMarkerLines -Path $hostsPath -Marker $MARK) }
    },
    @{
        Name   = 'DNS cache holds ngrok.com, the vendor site, not a tunnel -> NOT a Section 18f match (benign twin)'
        Tier   = 'required'
        Touches= @('hosts:%SystemRoot%\System32\drivers\etc\hosts|drivers\etc\hosts')
        Affects= @('network')
        Invert = $true
        Expect = '(?s)--- \[18f\] DNS Cache C2 Domain Match ---(?:(?!--- \[18g\]).)*?dz-selftest-benign\.ngrok\.com'
        TestableIf       = { [regex]::IsMatch($text, $ioc18fExpect) }
        UntestableReason = 'the ngrok.io plant did not reach 18f either (the DNS Client did not load the HOSTS lines, or 18f could not run)'
        Plant  = { $nl = ''; $b = [IO.File]::ReadAllBytes($hostsPath); if ($b.Length -gt 0 -and $b[$b.Length - 1] -ne 10) { $nl = "`r`n" }
                   Add-Content -LiteralPath $hostsPath -Value ($nl + ("127.0.0.1 dz-selftest-benign.ngrok.com # {0}_benign" -f $MARK)) }
        Cleanup= { [void](Remove-HostsMarkerLines -Path $hostsPath -Marker $MARK) }
    },
    @{
        Name   = 'Rogue LSA Authentication package -> flagged (T1547.002)'
        LockScreenRisk = 'lsass loads Authentication Packages AT BOOT; a bogus one can break authentication itself, not just the unlock UI'
        Attack = @('T1547.002')
        Tier   = 'required'  # emulation corpus; sibling of the LSA Notification plant
        Touches= @('registry:HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\Authentication Packages')
        Affects= @('logon', 'boot')
        Expect = "(?im)LSA Authentication Packages package 'dz_selftest_authpkg'"
        Plant  = { $cur = @((Get-ItemProperty -Path $lsaKey -Name 'Authentication Packages' -EA Stop).'Authentication Packages')
                   $script:lsaPrevAuth = $cur
                   Set-ItemProperty -Path $lsaKey -Name 'Authentication Packages' -Value ($cur + 'dz_selftest_authpkg') -Type MultiString -Force }
        Cleanup= { if ($null -ne $script:lsaPrevAuth) { Set-ItemProperty -Path $lsaKey -Name 'Authentication Packages' -Value $script:lsaPrevAuth -Type MultiString -Force } }
    },
    @{
        Name   = 'Time provider DLL registered -> flagged (T1547.003)'
        Attack = @('T1547.003')
        Tier   = 'required'  # persistence_extra.ps1; W32Time loads these as SYSTEM
        Touches= @('registry:HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\dz_selftest_evil|TimeProviders')
        Affects= @()
        # Planting the subkey is inert: W32Time only loads providers when the
        # service starts, and the harness never restarts it.
        Expect = ('(?im)\[(WARNING|CRITICAL)\] Time provider [^\r\n]*{0}' -f $MARK)
        Plant  = { New-Item -Path $timeProvKey -Force | Out-Null
                   Set-ItemProperty -Path $timeProvKey -Name 'DllName' -Value 'C:\Windows\Temp\dz_selftest_evil.dll' -Force }
        Cleanup= { Remove-Item -LiteralPath $timeProvKey -Recurse -Force -EA SilentlyContinue }
    },
    @{
        Name   = 'Active Setup StubPath in a staging path -> flagged (T1547.014)'
        Attack = @('T1547.014')
        Tier   = 'required'  # boot_activesetup_check.ps1; the end-to-end proof that its marker reaches the ledger
        Touches= @('registry:HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\{dz_selftest_evil}|Active Setup')
        # Not on the logon axis, for the reason the Run-key and Startup-folder
        # plants are not: the shell would RUN it for a user after they have
        # signed in; the sign-in screen never loads it. And it names a file
        # that does not exist, so even that does nothing.
        Affects= @()
        # No BootExecute twin on purpose: Session Manager would run it at the
        # next boot. That value's grading is proven by the tool's self-test
        # and by .github/ci/i4b_boot_activesetup_states.ps1 on a stand-in key.
        Expect = ('(?im)\[CRITICAL\] Active Setup [^\r\n]*{0}[^\r\n]*staging path' -f $MARK)
        Plant  = { New-Item -Path $asKey -Force | Out-Null
                   Set-ItemProperty -Path $asKey -Name 'StubPath' -Value ('C:\Users\Public\{0}.exe /s' -f $MARK) -Force }
        Cleanup= { Remove-Item -LiteralPath $asKey -Recurse -Force -EA SilentlyContinue }
    },
    @{
        Name   = 'PowerShell profile with a download cradle -> flagged (T1546.013)'
        Attack = @('T1546.013')
        Tier   = 'required'  # persistence_extra.ps1; content is judged, not existence
        Touches= @('file:<MyDocuments>\WindowsPowerShell\Microsoft.PowerShell_profile.ps1')
        Affects= @()
        Expect = '(?im)\[(WARNING|CRITICAL)\] PowerShell profile [^\r\n]*'
        Plant  = { if (-not (Test-Path $psProfDir)) { New-Item -ItemType Directory -Path $psProfDir -Force | Out-Null }
                   # Only plant when the user has no profile of their own, so a
                   # real profile on a dev box is never overwritten by the test.
                   if (-not (Test-Path -LiteralPath $psProfile)) {
                       Set-Content -LiteralPath $psProfile -Value "IEX (New-Object Net.WebClient).DownloadString('http://127.0.0.1/$MARK')" -Encoding ASCII
                       $script:psProfMade = $true
                   } }
        Cleanup= { if ($script:psProfMade) { Remove-Item -LiteralPath $psProfile -Force -EA SilentlyContinue } }
    },
    @{
        Name   = 'Guest account enabled -> WARNING'
        Attack = @('T1078.001')
        Tier   = 'required'  # Section 2 now emits a SID -501 verdict (issue #138)
        Touches= @('account:guest (enabled)|net user guest')
        Affects= @('defense')
        # Anchored to the FINDING: since guest_account_check, a gap line
        # ("Guest-account check NOT performed") also holds the word guest, so
        # the loose pattern passed on a plant that was never detected.
        Expect = '(?m)^\[WARNING\] Guest account \(SID -501\) is ENABLED'
        Plant  = { & net user guest /active:yes | Out-Null }
        Cleanup= { & net user guest /active:no  | Out-Null }
    },
    @{
        Name   = 'netsh portproxy rule active -> WARNING (Volt Typhoon C2 tunnel IOC)'
        Attack = @('T1090')
        Tier   = 'required'
        Touches= @('network:portproxy v4tov4 127.0.0.1:53219|listenport=53219')
        Affects= @('network')
        Expect = '(?im)\[WARNING\] netsh portproxy rules ACTIVE'
        Plant  = { $r = & netsh interface portproxy add v4tov4 listenport=53219 listenaddress=127.0.0.1 connectport=80 connectaddress=127.0.0.1
                   if ($LASTEXITCODE -ne 0) { throw ("netsh portproxy add failed: {0}" -f ($r -join ' ')) } }
        Cleanup= { & netsh interface portproxy delete v4tov4 listenport=53219 listenaddress=127.0.0.1 | Out-Null }
    },
    # ---- Section-verdict unmasking (exit-code rework, review W1) ----
    # Verdicts were derived from EXIT_CODE deltas; because the code saturates
    # at 2, every section after the first finding printed "CLEAN" even when it
    # found something. Verdicts now count findings per section, so BOTH the
    # HOSTS section (3) and the portproxy section (17) must report ISSUES
    # FOUND in the same run. No plant of their own -- they piggyback on the
    # HOSTS and portproxy artifacts planted above.
    @{
        Name   = 'Section 3 verdict reflects the HOSTS finding (verdict unmasking)'
        Tier   = 'required'
        Touches= @()
        Affects= @()
        Expect = '\[SECTION 3/18 RESULT: ISSUES FOUND'
        Plant  = { }
        Cleanup= { }
    },
    @{
        Name   = 'Section 17 verdict reflects the portproxy finding (verdict unmasking)'
        Tier   = 'required'
        Touches= @()
        Affects= @()
        Expect = '\[SECTION 17/18 RESULT: ISSUES FOUND'
        Plant  = { }
        Cleanup= { }
    },
    # ---- False-positive guards: plant a BENIGN state, assert NOT flagged ----
    @{
        Name   = 'Benign Edge shortcut in Startup -> must NOT be raised (FP guard)'
        Tier   = 'required'
        Touches= @('file:<Startup>\dz_selftest_evil_benign.lnk|Startup benign shortcut')
        Affects= @()
        Invert = $true       # legit installers drop shortcuts here constantly
        # A shortcut to one of Microsoft's applications with a plain switch --
        # Edge's own sign-in launch -- is what installers place here, and is
        # listed [INFO] by boot_activesetup_check -Part Startup. (The twin used
        # to point at System32\notepad.exe; a shortcut to a Windows tool in
        # System32 is named now, by the owner's rule.) Edge is on every
        # Windows 10 and 11; where it is not, the shortcut names a missing file
        # under Program Files, which is listed as stale, never raised either.
        Expect = ('(?im)\[(WARNING|CRITICAL)\] Startup item [^\r\n]*{0}_benign' -f $MARK)
        Plant  = { $sh = New-Object -ComObject WScript.Shell
                   $lnk = $sh.CreateShortcut((Join-Path $startupDir ("{0}_benign.lnk" -f $MARK)))
                   $lnk.TargetPath = (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe')
                   $lnk.Arguments = '--no-startup-window'
                   $lnk.Save()
                   [void][Runtime.InteropServices.Marshal]::ReleaseComObject($sh) }
        Cleanup= { Remove-Item -LiteralPath (Join-Path $startupDir ("{0}_benign.lnk" -f $MARK)) -Force -EA SilentlyContinue }
    },
    @{
        Name   = 'ScriptBlockLogging ON -> audit must NOT flag its own AMSI scan'
        Tier   = 'required'
        # left: the cold cleanup names it and leaves it -- logging ON is a
        # protective setting an owner's own policy looks exactly like.
        Touches= @('registry:HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging|left:EnableScriptBlockLogging')
        Affects= @()
        Invert = $true       # regex must be ABSENT from the report
        # With 4104 logging on, the audit's own script blocks contain the AMSI
        # pattern list; without the self-exclusion filter the CTI section
        # reported the audit itself as an AMSI bypass on every hardened host.
        Expect = '(?im)\[WARNING\]\[T1562\.001\] AMSI bypass attempts'
        Plant  = { New-Item -Path $sblKey -Force | Out-Null
                   Set-ItemProperty -Path $sblKey -Name EnableScriptBlockLogging -Value 1 -Type DWord -Force }
        Cleanup= { Remove-ItemProperty -Path $sblKey -Name EnableScriptBlockLogging -EA SilentlyContinue }
    },
    @{
        Name   = 'Signed service at unquoted spaced path -> must NOT be "not on disk"'
        Tier   = 'required'
        Touches= @('service:dz_selftest_fp_svc',
                   'file:C:\Program Files\dz selftest fp')
        Affects= @()
        Invert = $true
        # The old parser split the unquoted PathName at the first space
        # ("C:\Program"), failed to find the binary, and reported signed
        # vendor services as no-file. The shared judgement (-Part Service,
        # 2026-12-20) finds the program the way CreateProcess does; the plant
        # is a copy of cmd.exe, so the service IS named (cmd under another
        # name) -- what must never appear is the program called absent. (The
        # unquoted path itself is still listed by the unquoted-service-path
        # check.)
        Expect = ('(?im)Service ''{0}''[^\r\n]*not on disk' -f $fpSvcName)
        Plant  = { New-Item -ItemType Directory -Path $fpSvcDir -Force | Out-Null
                   Copy-Item (Join-Path $env:SystemRoot 'System32\cmd.exe') (Join-Path $fpSvcDir 'dzsvc.exe') -Force
                   $r = & sc.exe create $fpSvcName 'binPath=' "$fpSvcDir\dzsvc.exe" 'start=' 'demand'
                   if ($LASTEXITCODE -ne 0) { throw ("sc create failed: {0}" -f ($r -join ' ')) } }
        Cleanup= { & sc.exe delete $fpSvcName | Out-Null
                   Remove-Item -LiteralPath $fpSvcDir -Recurse -Force -EA SilentlyContinue }
    },
    @{
        Name   = 'Flagged service (bad path) drives Section 7 verdict to ISSUES FOUND (wiring)'
        Attack = @('T1543.003', 'T1543')
        Tier   = 'required'
        Touches= @('service:dz_selftest_flag_svc',
                   'file:C:\Users\Public\dz_selftest_flag_svc.exe')
        Affects= @()
        # A service binary under \Users\Public\ is raised by the shared
        # judgement (boot_activesetup_check -Part Service: a staging path,
        # CRITICAL; service_signature_check did this until 2026-12-20). Once
        # the helper's [WARNING] never incremented FINDINGS, so Section 7's
        # verdict read CLEAN and the exit code was unaffected. Assert the
        # verdict flips.
        Expect = '\[SECTION 7/18 RESULT: ISSUES FOUND'
        Plant  = { Copy-Item (Join-Path $env:SystemRoot 'System32\cmd.exe') $flagSvcBin -Force
                   $r = & sc.exe create $flagSvcName 'binPath=' $flagSvcBin 'start=' 'demand'
                   if ($LASTEXITCODE -ne 0) { throw ("sc create failed: {0}" -f ($r -join ' ')) } }
        Cleanup= { & sc.exe delete $flagSvcName | Out-Null
                   Remove-Item -LiteralPath $flagSvcBin -Force -EA SilentlyContinue }
    },
    @{
        Name   = 'Windows Security tray program in a Run key -> must NOT be raised (FP guard)'
        Tier   = 'required'
        Touches= @('registry:HKCU:\Software\Microsoft\Windows\CurrentVersion\Run\dz_selftest_evil_benign|Run-key benign autorun')
        Affects= @()
        Invert = $true
        # The benign twin of the plant above, through the same judgement:
        # Windows' own SecurityHealth line (every Windows 10 and 11 keeps it in
        # HKLM's Run key, measured on the runner) is the measured program at
        # its own place, built under its own name, handed nothing, and must
        # never be raised. The twin used to be a hidden-window PowerShell
        # updater; a script host in a Run key is named now, whatever it runs
        # (tests\benign_corpus.txt [run-script-host] says how to read one).
        Expect = ('(?im)^\s*\[(WARNING|CRITICAL)\] Run value ''{0}_benign''' -f $MARK)
        Plant  = { if (-not (Test-Path $runKey)) { New-Item -Path $runKey -Force | Out-Null }
                   Set-ItemProperty -Path $runKey -Name ("{0}_benign" -f $MARK) -Value (Join-Path $env:SystemRoot 'system32\SecurityHealthSystray.exe') -Force }
        Cleanup= { Remove-ItemProperty -Path $runKey -Name ("{0}_benign" -f $MARK) -EA SilentlyContinue }
    },
    @{
        Name   = 'Disabled firewall profile -> summary reports DISABLED (enum-robust)'
        Attack = @('T1562.004')
        Tier   = 'required'
        Touches= @('firewall:Private profile disabled|Firewall Private profile')
        Affects= @('network', 'defense')
        # Get-NetFirewallProfile.Enabled is a GpoBoolean enum; the summary must
        # classify a disabled profile as off. The harness previously only ever
        # planted the all-enabled state, so the disabled path went untested.
        Expect = 'Firewall DISABLED on'
        # On a real workstation, Windows Security / Defender Firewall
        # auto-remediation or a Group Policy refresh can turn a disabled profile
        # back ON during the ~10 minutes the audit takes. The detector is then
        # correctly reporting an enabled firewall and there is nothing to find.
        # A field run hit this on two consecutive attempts, failing a DIFFERENT
        # bat each time -- the coin-flip signature of a race, not a code defect.
        # Void the case only when the profile is observably enabled again at
        # scoreboard time (before cleanup restores it), so a genuine miss --
        # profile still off, detector silent -- still counts as a regression.
        VoidIf     = { (Get-NetFirewallProfile -Profile 'Private' -PolicyStore ActiveStore -EA SilentlyContinue).Enabled -eq $true }
        VoidReason = "the Private firewall profile was re-enabled by the environment (Windows Security auto-remediation or Group Policy) before the audit read it, so the disabled-firewall path had nothing to detect"
        Plant  = { $script:fwPrevEnabled = (Get-NetFirewallProfile -Profile $fwProfile).Enabled
                   Set-NetFirewallProfile -Profile $fwProfile -Enabled False }
        # Cleanup restores the profile to ENABLED unconditionally, and never to
        # the state observed at plant time. If a previous interrupted run left
        # the profile off, "restore what I saw" would record off as the normal
        # state and cement it -- a test harness silently leaving a machine with
        # its firewall down. Turning a firewall back on can only over-protect;
        # a developer who deliberately disabled theirs can disable it again,
        # and the message below tells them it happened.
        Cleanup= { Set-NetFirewallProfile -Profile $fwProfile -Enabled True
                   if ("$script:fwPrevEnabled" -ne 'True') {
                       Write-Host ("  NOTE: {0} firewall profile read as '{1}' before this run and has been left ENABLED." -f $fwProfile, $script:fwPrevEnabled)
                   } }
    },
    @{
        Name   = 'Defender path exclusion -> Section 9 verdict ISSUES FOUND (Div-1 wiring)'
        Tier   = 'required'
        Touches= @('defender:ExclusionPath C:\dz_selftest_excl_dir|dz_selftest_excl_dir')
        Affects= @('defense')
        # A Defender path exclusion (T1562.001, AV-blinding) emits [WARNING] in
        # Section 9 but never incremented FINDINGS, so the section verdict read
        # CLEAN. Assert it now flips. (If Defender is unavailable on the runner,
        # Add-MpPreference throws and the harness SKIPs the case -- not a
        # regression -- because Get-MpPreference would then also be unavailable.)
        Expect = '\[SECTION 9/18 RESULT: ISSUES FOUND'
        MaySkip = 'Defender is not available on this host (Server Core, or a third-party AV owns protection), so Add-MpPreference cannot plant an exclusion'
        Plant  = { Add-MpPreference -ExclusionPath $defExclPath -EA Stop }
        Cleanup= { Remove-MpPreference -ExclusionPath $defExclPath -EA SilentlyContinue }
    },
    @{
        Name   = 'Winlogon Notify package -> flagged (logon/unlock persistence)'
        LockScreenRisk = 'registers a Winlogon Notify handler on the logon/lock path pointing at a missing DLL'
        Attack = @('T1547.004')
        Tier   = 'required'
        Touches= @('registry:HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify\dz_selftest_evil|Winlogon\Notify')
        Affects= @('logon')
        Expect = '(?im)Winlogon Notify subkey[^\r\n]*dz_selftest_evil'
        Plant  = { New-Item -Path $notifyKey -Force | Out-Null
                   Set-ItemProperty -Path $notifyKey -Name DllName -Value 'C:\Users\Public\dz_evil_notify.dll' -Force }
        Cleanup= { Remove-Item -Path $notifyKey -Recurse -Force -EA SilentlyContinue }
    },
    @{
        Name   = 'Rogue Network Provider (NPPSPY) -> flagged (cleartext cred capture)'
        LockScreenRisk = 'network providers are enumerated during logon; a rogue entry pointing at a missing DLL is a known cause of logon hangs'
        Attack = @('T1556.008')
        Tier   = 'required'
        Touches= @('registry:HKLM:\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order\ProviderOrder',
                   'registry:HKLM:\SYSTEM\CurrentControlSet\Services\dz_selftest_np')
        Affects= @('logon', 'network')
        Expect = '(?im)network provider .?dz_selftest_np'
        Plant  = { $script:npPrevOrder = (Get-ItemProperty -Path $npOrderKey -Name ProviderOrder -EA Stop).ProviderOrder
                   Set-ItemProperty -Path $npOrderKey -Name ProviderOrder -Value ($script:npPrevOrder + ',dz_selftest_np') -Force
                   New-Item -Path ("{0}\NetworkProvider" -f $npSvcKey) -Force | Out-Null
                   Set-ItemProperty -Path ("{0}\NetworkProvider" -f $npSvcKey) -Name ProviderPath -Value 'C:\Users\Public\dz_evil_np.dll' -Force }
        Cleanup= { if ($null -ne $script:npPrevOrder) { Set-ItemProperty -Path $npOrderKey -Name ProviderOrder -Value $script:npPrevOrder -Force }
                   Remove-Item -Path $npSvcKey -Recurse -Force -EA SilentlyContinue }
    },
    @{
        Name   = 'Rogue Credential Provider DLL -> flagged (logon/unlock capture)'
        LockScreenRisk = 'registers a credential provider LogonUI must load; a missing DLL here can break the unlock screen'
        Attack = @('T1547')
        Tier   = 'required'
        Touches= @('registry:HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{deadbeef-0000-0000-0000-00000000d123}',
                   'registry:HKLM:\SOFTWARE\Classes\CLSID\{deadbeef-0000-0000-0000-00000000d123}')
        Affects= @('logon')
        Expect = '(?im)Credential provider [^\r\n]*deadbeef'
        Plant  = { New-Item -Path $cpKey -Force | Out-Null
                   New-Item -Path ("{0}\InprocServer32" -f $cpClsidKey) -Force | Out-Null
                   Set-ItemProperty -Path ("{0}\InprocServer32" -f $cpClsidKey) -Name '(default)' -Value 'C:\Users\Public\dz_evil_cp.dll' -Force }
        Cleanup= { Remove-Item -Path $cpKey -Recurse -Force -EA SilentlyContinue
                   Remove-Item -Path $cpClsidKey -Recurse -Force -EA SilentlyContinue }
    },
    @{
        Name   = 'Rogue LSA Notification package -> flagged (lsass credential capture)'
        LockScreenRisk = 'lsass loads Notification Packages at boot; a bogus one sits directly on the authentication path'
        Attack = @('T1556.002')
        Tier   = 'required'
        Touches= @('registry:HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\Notification Packages')
        Affects= @('logon', 'boot')
        Expect = "(?im)LSA Notification Packages package 'dz_selftest_lsa'"
        # Inert until reboot (lsass only re-reads at boot); restored in cleanup.
        Plant  = { $cur = @((Get-ItemProperty -Path $lsaKey -Name 'Notification Packages' -EA Stop).'Notification Packages')
                   $script:lsaPrevNotify = $cur
                   Set-ItemProperty -Path $lsaKey -Name 'Notification Packages' -Value ($cur + 'dz_selftest_lsa') -Type MultiString -Force }
        Cleanup= { if ($null -ne $script:lsaPrevNotify) { Set-ItemProperty -Path $lsaKey -Name 'Notification Packages' -Value $script:lsaPrevNotify -Type MultiString -Force } }
    },
    @{
        Name   = 'Malicious screensaver (SCRNSAVE.EXE staging path) -> flagged'
        LockScreenRisk = 'points SCRNSAVE.EXE at a nonexistent .scr that fires on idle -- exactly when a machine locks'
        Attack = @('T1546.002')
        Tier   = 'required'
        Touches= @('registry:HKCU:\Control Panel\Desktop\SCRNSAVE.EXE')
        Affects= @('logon')
        Expect = '(?im)Screensaver SCRNSAVE\.EXE -> C:\\Users\\Public\\dz_evil\.scr'
        # NEVER restore a captured value that is the plant itself. If a previous
        # run was interrupted after planting, the "previous" value read here is
        # C:\Users\Public\dz_evil.scr -- and restoring it would permanently
        # register a code-load path under a world-writable directory on the
        # developer's machine. Same defect as the firewall case fixed earlier;
        # it was fixed there only for that one case.
        Plant  = { $script:scrPrev = (Get-ItemProperty -Path $scrDeskKey -Name 'SCRNSAVE.EXE' -EA SilentlyContinue).'SCRNSAVE.EXE'
                   Set-ItemProperty -Path $scrDeskKey -Name 'SCRNSAVE.EXE' -Value 'C:\Users\Public\dz_evil.scr' -Force }
        Cleanup= { if ($script:scrPrev -and ("$script:scrPrev" -notmatch 'dz_evil|\\Users\\Public\\')) {
                       Set-ItemProperty -Path $scrDeskKey -Name 'SCRNSAVE.EXE' -Value $script:scrPrev -Force
                   } else {
                       if ($script:scrPrev) { Write-Host "  NOTE: prior SCRNSAVE.EXE read as '$script:scrPrev' (a leftover plant); removing rather than restoring it." }
                       Remove-ItemProperty -Path $scrDeskKey -Name 'SCRNSAVE.EXE' -EA SilentlyContinue
                   } }
    },
    @{
        Name   = 'UserInitMprLogonScript logon script -> flagged'
        LockScreenRisk = 'runs a script at every logon; pointing it at a nonexistent .bat can stall the logon sequence'
        Attack = @('T1037.001')
        Tier   = 'required'
        Touches= @('registry:HKCU:\Environment\UserInitMprLogonScript')
        Affects= @('logon')
        Expect = '(?im)UserInitMprLogonScript is set'
        Plant  = { Set-ItemProperty -Path $envKey -Name UserInitMprLogonScript -Value 'C:\Users\Public\dz_evil.bat' -Force }
        Cleanup= { Remove-ItemProperty -Path $envKey -Name UserInitMprLogonScript -EA SilentlyContinue }
    },
    @{
        Name   = 'A password-protected two-part RAR set with no download mark in the Public folder -> Section 14 CRITICAL (T1560)'
        Attack = @('T1560')
        Tier   = 'required'  # archive_staging.ps1; the rar -hp -v shape, inert bytes
        Touches= @('file:C:\Users\Public\dz_selftest_arch\collected.part1.rar (42 inert bytes shaped like a password-protected RAR 5.0 volume)|dz_selftest_arch',
                   'file:C:\Users\Public\dz_selftest_arch\collected.part2.rar (the same)|dz_selftest_arch')
        Affects= @()
        Expect = $archExpect
        Plant  = { New-Item -ItemType Directory -Path $archDir -Force | Out-Null
                   [System.IO.File]::WriteAllBytes((Join-Path $archDir 'collected.part1.rar'), $archRar5Hp)
                   [System.IO.File]::WriteAllBytes((Join-Path $archDir 'collected.part2.rar'), $archRar5Hp) }
        Cleanup= { Remove-Item -LiteralPath $archDir -Recurse -Force -EA SilentlyContinue }
    },
    @{
        Name   = 'A plain zip made by Compress-Archive beside it -> NOT a Section 14 archive finding (benign twin)'
        Tier   = 'required'
        Touches= @('file:C:\Users\Public\dz_selftest_arch\holiday_photos.zip (a plain Compress-Archive zip of one text file)|dz_selftest_arch')
        Affects= @()
        Invert = $true
        Expect = '(?s)--- \[T1560\] Archives made on this machine(?:(?!--- NTFS Alternate Data Streams).)*?\[(WARNING|CRITICAL)\][^\r\n]*dz_selftest_arch\\holiday_photos\.zip'
        TestableIf       = { [regex]::IsMatch($text, $archExpect) }
        UntestableReason = 'the RAR set did not reach Section 14 either, so the archive check graded nothing this run'
        Plant  = { New-Item -ItemType Directory -Path $archDir -Force | Out-Null
                   $src = Join-Path $archDir 'holiday_notes.txt'
                   Set-Content -LiteralPath $src -Value 'dz_selftest: a plain text file, zipped the way Explorer does it' -Encoding ASCII
                   Compress-Archive -LiteralPath $src -DestinationPath (Join-Path $archDir 'holiday_photos.zip') -Force
                   Remove-Item -LiteralPath $src -Force -EA SilentlyContinue }
        Cleanup= { Remove-Item -LiteralPath $archDir -Recurse -Force -EA SilentlyContinue }
    }
)

# ---- Blast-radius manifest: validated BEFORE anything is planted ----------
# The static twin of this check is tests\safety_invariants.ps1 (CI and
# manual_ci step 1). This runtime check exists so that running the harness by
# hand, outside either gate, still cannot plant an undeclared artifact.
$dzKinds = @('registry', 'file', 'service', 'account', 'network', 'firewall', 'defender', 'hosts')
$dzAxes  = @('logon', 'boot', 'network', 'defense')
$manifestErrors = @()
foreach ($c in $cases) {
    if (-not $c.ContainsKey('Touches')) { $manifestErrors += ("{0}: no Touches declaration" -f $c.Name); continue }
    if (-not $c.ContainsKey('Affects')) { $manifestErrors += ("{0}: no Affects declaration" -f $c.Name); continue }
    $t = @($c.Touches); $a = @($c.Affects)
    $plantEmpty = ([string]$c.Plant).Trim().Length -eq 0
    if ($plantEmpty -and $t.Count)        { $manifestErrors += ("{0}: declares Touches but plants nothing" -f $c.Name) }
    if (-not $plantEmpty -and -not $t.Count) { $manifestErrors += ("{0}: plants something but declares no Touches" -f $c.Name) }
    foreach ($e in $t) {
        if ($e -notmatch '^(registry|file|service|account|network|firewall|defender|hosts):\S') { $manifestErrors += ("{0}: malformed Touches entry '{1}'" -f $c.Name, $e) }
    }
    foreach ($x in $a) { if ($dzAxes -notcontains $x) { $manifestErrors += ("{0}: unknown Affects axis '{1}'" -f $c.Name, $x) } }
    $hasLogon = ($a -contains 'logon')
    if ($hasLogon -and -not $c.LockScreenRisk) { $manifestErrors += ("{0}: Affects logon but has no LockScreenRisk reason" -f $c.Name) }
    if ($c.LockScreenRisk -and -not $hasLogon) { $manifestErrors += ("{0}: has LockScreenRisk but does not declare Affects logon -- it would NOT be skipped by -NoLockScreenRisk" -f $c.Name) }
}
if ($manifestErrors.Count) {
    Write-Host ("[FAIL] blast-radius manifest is incomplete ({0} problem(s)) -- refusing to plant anything:" -f $manifestErrors.Count)
    $manifestErrors | ForEach-Object { Write-Host ("  - " + $_) }
    exit 1
}

function Get-LatestReport {
    param([string]$Dir)
    Get-ChildItem -LiteralPath $Dir -Filter 'SecurityReport_*.txt' -EA SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
}

$planted = @()
$runExit = $null
try {
    # Capture a REAL baseline BEFORE planting, so the audit's automatic diff
    # sees exactly the planted artifacts as NEW. Calling the tool directly
    # (rather than running the whole audit with -baseline) keeps the harness to
    # one audit run while still exercising the real snapshot format.
    Write-Host "== Seeding baseline (pre-plant state) =="
    try {
        # C:\SecurityAudit is made by the guard, as the bats make it: New-Item
        # -Force would create it open to every account, and the audit below
        # would then report that as a finding of its own. Called even when
        # the folder is there: one an earlier version left open is replaced
        # here, before the baseline goes in, not by the audit after it.
        if ($OutDir -like 'C:\SecurityAudit\*') {
            & (Join-Path (Split-Path -Parent $PSCommandPath) '..\tools\outdir_guard.ps1') -Path 'C:\SecurityAudit' | Out-Null
        }
        if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
        $bl = Join-Path (Split-Path -Parent $PSCommandPath) '..\tools\baseline_diff.ps1'
        & $bl -Mode Save -Path $baselineFile -MarkerDir $env:TEMP | Out-Null
        $blRecs = @(Get-Content -LiteralPath $baselineFile -EA SilentlyContinue | Where-Object { $_ -notmatch '^#' }).Count
        Write-Host ("  baseline captured: {0} record(s)" -f $blRecs)
    } catch {
        Write-Host ("  WARNING: baseline seed failed: {0}" -f $_.Exception.Message)
    }

    # Plant per-case with a catch so one bad plant cannot abort the whole run
    # (and only cases that actually planted get asserted / cleaned up).
    # Blast radius, declared by every case and printed BEFORE the first plant,
    # so the person running this sees what it is about to do to their machine.
    $kindCounts = @{}; $axisCounts = @{}; $axisSkipped = @{}
    foreach ($c in $cases) {
        foreach ($e in @($c.Touches)) { $k = ($e -split ':', 2)[0]; $kindCounts[$k] = 1 + [int]$kindCounts[$k] }
        $isLogon = (@($c.Affects) -contains 'logon')
        foreach ($x in @($c.Affects)) {
            $axisCounts[$x] = 1 + [int]$axisCounts[$x]
            if ($NoLockScreenRisk -and $isLogon) { $axisSkipped[$x] = 1 + [int]$axisSkipped[$x] }
        }
    }
    $kindLine = @(); foreach ($k in $dzKinds) { if ($kindCounts[$k]) { $kindLine += ("{0} {1}" -f $k, $kindCounts[$k]) } }
    $axisLine = @()
    foreach ($x in $dzAxes) {
        if (-not $axisCounts[$x]) { continue }
        $s = "{0} {1}" -f $x, $axisCounts[$x]
        if ($axisSkipped[$x]) {
            if ($axisSkipped[$x] -eq $axisCounts[$x]) { $s += " (all SKIPPED: -NoLockScreenRisk)" } else { $s += (" ({0} SKIPPED: -NoLockScreenRisk)" -f $axisSkipped[$x]) }
        }
        $axisLine += $s
    }
    Write-Host "== Blast radius (declared by every plant) =="
    Write-Host ("   touches:    " + ($kindLine -join ' / '))
    Write-Host ("   can affect: " + ($axisLine -join ' / '))
    Write-Host "   if this run is interrupted: tests\cleanup_selftest.ps1 removes every item above by marker"
    Write-Host ""
    Write-Host "== Planting known-bad artifacts =="
    foreach ($c in $cases) {
        # Register for cleanup BEFORE planting, not after. A multi-step plant
        # that throws halfway (New-Item succeeds, Set-ItemProperty fails) has
        # already changed the machine; recording it only on success meant the
        # finally block skipped exactly the cases that left debris behind. The
        # cleanups are all idempotent -EA SilentlyContinue removals, so running
        # one for a plant that never happened is harmless.
        if ($NoLockScreenRisk -and (@($c.Affects) -contains 'logon')) {
            # Declared, loud, and counted as a SKIP below -- never a silent
            # drop that would let a green run imply coverage it did not have.
            $c.Planted = $false
            $c.MaySkip = ("-NoLockScreenRisk was passed: {0}" -f $c.LockScreenRisk)
            Write-Host ("  SKIPPED (lock-screen risk): {0}" -f $c.Name)
            continue
        }
        $planted += $c
        try {
            & $c.Plant
            $c.Planted = $true
            Write-Host ("  planted: {0}" -f $c.Name)
        } catch {
            $c.Planted = $false
            Write-Host ("  WARNING: could not plant [{0}] {1}: {2}" -f $c.Tier, $c.Name, $_.Exception.Message)
        }
    }

    Write-Host "== Running the audit (this takes a few minutes) =="
    # PowerShell launches the .bat directly and captures its exit code in
    # $LASTEXITCODE (no cmd /c quoting hazard). -noConsoleLog skips the
    # self-tee re-exec so the exit code is the audit's own, not Tee-Object's.
    & $BatPath -dev -sdu -nosrp -resetTTP -noConsoleLog -selftest | Out-Null
    $runExit = $LASTEXITCODE
    Write-Host ("  audit exit code: {0}" -f $runExit)

    $report = Get-LatestReport -Dir $OutDir
    if (-not $report) { Write-Host "FAIL: no SecurityReport_*.txt produced"; exit 1 }
    $text = Get-Content -LiteralPath $report.FullName -Raw
    Write-Host ("  report: {0}" -f $report.FullName)

    # REQUIRED (Option B PR 2): converted sites must append to the ledger. The
    # HOSTS finding (Section 3) is planted every run, so the ledger must exist
    # and carry a WARNING|3| entry -- proving the :dz_finding plumbing works.
    $ledger = Get-ChildItem -LiteralPath $OutDir -Filter 'SecurityReport_*.ledger' -EA SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    $badLedger = $true
    if ($ledger) {
        $lg = @(Get-Content -LiteralPath $ledger.FullName -EA SilentlyContinue)
        # Converted sites that are reliably triggered by planted artifacts must
        # each appear as a ledger entry: HOSTS (3, PR2), persistence (5, PR3),
        # portproxy (17, PR3). Proves the :dz_finding conversions populate it.
        $has3  = [bool](@($lg | Where-Object { $_ -like 'WARNING|3|*'  }).Count)
        $has5  = [bool](@($lg | Where-Object { $_ -like 'WARNING|5|*'  }).Count)
        $has17 = [bool](@($lg | Where-Object { $_ -like 'WARNING|17|*' }).Count)
        $badLedger = -not ($has3 -and $has5 -and $has17)
    }

    # REQUIRED: the report filename must carry a real timestamp. On wmic-less
    # systems (Win11 24H2+/Server 2025) the old fallback produced garbage like
    # "SecurityReport_ =_.txt"; the wildcard match above would happily accept
    # that, so assert the shape explicitly. (NODATE_* is the script's
    # last-ditch fallback for a broken PowerShell -- on this runner PowerShell
    # provably works, so NODATE here would also be a regression.)
    $badName = $report.Name -notmatch '^SecurityReport_\d{8}_\d{6}(_r\d+)?\.txt$'

    # REQUIRED: a test-harness report must be unmistakable as one. -selftest
    # stamps a banner and quarantines output under selftest\; a real user opened
    # a planted report and asked how to fix their computer.
    $badBanner = $text -notmatch 'TEST RUN -- every finding below was planted by the test harness'
    $badDir    = $report.DirectoryName -notmatch '\\selftest$'

    # REQUIRED: the exit handler must report a non-zero findings count when
    # findings were planted -- this is the accumulator the section verdicts
    # and exit code now read from.
    $badFind = $text -notmatch '(?m)^\s*FINDINGS COUNTED: [1-9]'

    # REQUIRED: the end-of-run exit-8 escalation note must NOT be emitted as a
    # [CRITICAL] line. The planted WDigest CRITICAL drives exit 8, so the note
    # is emitted this run; if it carries a [CRITICAL] token, top_findings.ps1
    # (which collects ^\s*\[(CRITICAL|WARNING)\]) re-lists it as a phantom
    # finding. It must read [INFO].
    $badCrit = [bool]([regex]::IsMatch($text, '(?im)\[CRITICAL\][^\r\n]*section-level CRITICAL finding'))

    # REQUIRED (Div-2): FINDINGS COUNTED must not under-report the dashboard's
    # own tally. Dashboard ck checks (firewall/SMBv1/RDP/...) can raise the exit
    # code without a section bumping FINDINGS; the reconciliation floor keeps the
    # two consistent (no "FINDINGS COUNTED: 0" next to a code-8 exit). Compare
    # FINDINGS COUNTED against the dashboard's "N CRITICAL / M WARNING" line.
    $badFloor = $false
    $dash = [regex]::Match($text, '(\d+)\s+CRITICAL\s*/\s*(\d+)\s+WARNING')
    if ($dash.Success) {
        $dashCount = [int]$dash.Groups[1].Value + [int]$dash.Groups[2].Value
        $fcM = [regex]::Match($text, '(?m)^\s*FINDINGS COUNTED:\s*(\d+)')
        $fc  = if ($fcM.Success) { [int]$fcM.Groups[1].Value } else { -1 }
        $badFloor = ($fc -lt $dashCount)
    }

    # REQUIRED: no section may print a finding it never raised.
    #
    # This is the invariant that a retrospective found broken on ~25 checks at
    # once. A check would write '[CRITICAL] ...' straight into the report while
    # the ledger -- which drives the section verdict, FINDINGS COUNTED and the
    # exit code -- knew nothing about it, so the same section could print a
    # Cobalt Strike named pipe and then declare itself "CLEAN -- no issues
    # detected". Every one of this harness's own Expect patterns matched report
    # TEXT, so they all passed while the finding never reached a verdict.
    #
    # The rule: within a section body, a line that OPENS with [CRITICAL] or
    # [WARNING] is a finding, and that section's verdict must therefore read
    # ISSUES FOUND. Prose that merely mentions a tag does not open with it, and
    # anything before the first section banner (the TOP FINDINGS block, INIT) is
    # outside every section body and is skipped.
    $sectionMismatch = @()
    $curSec = 0
    $secHasFinding = $false
    foreach ($ln in ($text -split "`r?`n")) {
        $banner = [regex]::Match($ln, '^\s*\[(\d{1,2})/18\]\s')
        if ($banner.Success) {
            $curSec = [int]$banner.Groups[1].Value
            $secHasFinding = $false
            continue
        }
        if ($curSec -eq 0) { continue }
        $verdict = [regex]::Match($ln, '^\s*\[SECTION (\d{1,2})/18 RESULT:\s*(\S+)')
        if ($verdict.Success) {
            if ($secHasFinding -and $verdict.Groups[2].Value -notmatch '^ISSUES') {
                $sectionMismatch += ("Section {0} printed a finding but its verdict reads '{1}'" -f $verdict.Groups[1].Value, $verdict.Groups[2].Value)
            }
            $curSec = 0
            $secHasFinding = $false
            continue
        }
        if ($ln -match '^\s*\[(CRITICAL|WARNING)\]') { $secHasFinding = $true }
    }
    $badSectionSync = ($sectionMismatch.Count -gt 0)

    Write-Host ""
    Write-Host "== Detection scoreboard =="
    $requiredFail = 0
    $promote = 0
    $skippedRequired = @()
    foreach ($c in $cases) {
        if (-not $c.Planted) {
            # A plant that fails silently is a detection that stopped being
            # tested -- and a green job then means "we checked nothing here",
            # which is indistinguishable from "we checked and it was fine".
            # Only a case that DECLARES it may legitimately skip (because the
            # feature genuinely may be absent on a host) is allowed to; every
            # other failed plant is a harness regression and fails the job.
            if ($c.MaySkip) {
                Write-Host ("  [ SKIP     ] {0}  -- {1}" -f $c.Name, $c.MaySkip)
            } else {
                Write-Host ("  [ REGRESS  ] {0}  -- could not be planted, so this detection was NOT tested this run (undeclared skip)" -f $c.Name)
                $skippedRequired += $c.Name
                $requiredFail++
            }
            continue
        }
        # A case may declare TestableIf: a precondition, read after the audit,
        # without which its verdict means nothing -- a benign twin is "not
        # matched" trivially when the matcher never matched anything. Reported
        # as SKIP, never as a pass.
        if ($c.TestableIf) {
            $testable = $false
            try { $testable = [bool](& $c.TestableIf) } catch { $testable = $false }
            if (-not $testable) {
                Write-Host ("  [ SKIP     ] {0}  -- NOT TESTED this run: {1}" -f $c.Name, $c.UntestableReason)
                continue
            }
        }
        $hit  = [bool]([regex]::IsMatch($text, $c.Expect))
        # Invert cases plant a BENIGN state: the pattern must be ABSENT
        # (false-positive guard); a match means the audit cried wolf.
        $pass = if ($c.Invert) { -not $hit } else { $hit }
        # A case may declare VoidIf: a post-audit test for "the environment
        # undid my plant while the audit was running", which means the detector
        # was never given anything to detect. Only consulted when the detection
        # did NOT fire, and it reads LIVE state rather than trusting a flag --
        # so a genuine regression (planted state still in place, detector
        # silent) still fails. Reported as SKIP, never as a pass: an untested
        # detection must never look like a verified one.
        if ((-not $pass) -and $c.VoidIf) {
            $voided = $false
            try { $voided = [bool](& $c.VoidIf) } catch { $voided = $false }
            if ($voided) {
                Write-Host ("  [ SKIP     ] {0}  -- NOT TESTED this run: {1}" -f $c.Name, $c.VoidReason)
                continue
            }
        }
        if ($c.Tier -eq 'required') {
            if ($pass) { Write-Host ("  [ OK       ] {0}" -f $c.Name) }
            elseif ($c.Invert) { Write-Host ("  [ REGRESS  ] {0}  -- false positive fired on a benign state" -f $c.Name); $requiredFail++ }
            else       { Write-Host ("  [ REGRESS  ] {0}  -- required detection no longer fires" -f $c.Name); $requiredFail++ }
        } else {
            if ($pass) { Write-Host ("  [ PROMOTE  ] {0}  -- now detected; move to the required tier" -f $c.Name); $promote++ }
            else       { Write-Host ("  [ gap      ] {0}  -- still a known gap (see code review)" -f $c.Name) }
        }
    }

    if ($skippedRequired.Count -gt 0) {
        Write-Host ""
        Write-Host ("  {0} required detection(s) went UNTESTED this run because their plant failed:" -f $skippedRequired.Count)
        foreach ($n in $skippedRequired) { Write-Host ("    - {0}" -f $n) }
    }

    Write-Host ""
    Write-Host "== Report integrity =="
    if ($badName) { Write-Host ("  [ REGRESS  ] report filename lacks a valid timestamp: '{0}' -- timestamp derivation broke (see the wmic-less fallback fix)" -f $report.Name); $requiredFail++ }
    else          { Write-Host ("  [ OK       ] report filename timestamp is well-formed ({0})" -f $report.Name) }
    if ($badBanner) { Write-Host "  [ REGRESS  ] test-run report carries no TEST RUN banner -- a planted report could be mistaken for a real audit"; $requiredFail++ }
    else { Write-Host "  [ OK       ] test-run report is banner-stamped as planted" }
    if ($badDir) { Write-Host ("  [ REGRESS  ] test-run report landed outside selftest\ ({0}) -- it would sit beside real audits" -f $report.DirectoryName); $requiredFail++ }
    else { Write-Host "  [ OK       ] test-run report is quarantined under selftest\" }
    # Benign look-alike corpus: the planted Invert twins are in this report, so
    # no QUIET entry may be reported above its allowed severity here either.
    $bcTool = Join-Path (Split-Path -Parent $PSCommandPath) '..\tools\benign_corpus_check.ps1'
    if (Test-Path -LiteralPath $bcTool) {
        $bcOut = (& $bcTool -Mode Report -Report $report.FullName -AllowTestRun *>&1 | ForEach-Object { "$_" }) -join "`n"
        if ($LASTEXITCODE -eq 0 -and $bcOut -match 'observed \d+ of \d+ corpus entries') {
            Write-Host "  [ OK       ] benign corpus: no known look-alike reported above its allowed severity"
        } else {
            Write-Host "  [ REGRESS  ] benign corpus: a known benign look-alike is reported as a finding (or the check did not run):"
            ($bcOut -split "`n") | ForEach-Object { Write-Host ("               " + $_) }
            $requiredFail++
        }
    } else {
        Write-Host "  [ REGRESS  ] tools\benign_corpus_check.ps1 is missing -- the false-positive corpus was not checked"; $requiredFail++
    }
    if ($badFind) { Write-Host "  [ REGRESS  ] FINDINGS COUNTED missing or zero despite planted findings -- findings accumulator broke"; $requiredFail++ }
    else          { Write-Host "  [ OK       ] exit handler reports a non-zero findings count" }
    if ($badCrit) { Write-Host "  [ REGRESS  ] exit-8 escalation note emitted as [CRITICAL] -- top_findings.ps1 will re-list it as a phantom finding (should be [INFO])"; $requiredFail++ }
    else          { Write-Host "  [ OK       ] exit-8 escalation note is not a [CRITICAL] line (no phantom finding)" }
    if ($badFloor) { Write-Host ("  [ REGRESS  ] FINDINGS COUNTED ({0}) is below the dashboard tally ({1}) -- Div-2 reconciliation floor broke" -f $fc, $dashCount); $requiredFail++ }
    else           { Write-Host "  [ OK       ] FINDINGS COUNTED is not below the dashboard's CRITICAL/WARNING tally (Div-2 floor)" }
    if ($badLedger) { Write-Host "  [ REGRESS  ] findings ledger missing or has no WARNING|3| (HOSTS) entry -- :dz_finding plumbing broke (Option B PR 2)"; $requiredFail++ }
    else            { Write-Host "  [ OK       ] findings ledger populated by converted sites (HOSTS WARNING|3| present)" }
    if ($badSectionSync) {
        Write-Host "  [ REGRESS  ] a section printed a finding that never reached the ledger -- the section verdict, FINDINGS COUNTED and the exit code all understate what the audit saw:"
        foreach ($m in $sectionMismatch) { Write-Host ("               {0}" -f $m) }
        $requiredFail++
    }
    else { Write-Host "  [ OK       ] every section that printed a finding also declared ISSUES FOUND (nothing printed-but-unraised)" }

    # False-positive guard with a dynamic expectation: the summary's firewall
    # verdict must agree with what Get-NetFirewallProfile actually reports.
    # The old netsh text-scrape said "Firewall DISABLED" on any non-English
    # Windows (localized State strings); comparing against ground truth
    # catches any such divergence on whatever state this runner is in.
    Write-Host ""
    Write-Host "== False-positive guards (ground truth) =="
    # ActiveStore: the effective state, which is what Section 8 grades.
    $fwp = @(Get-NetFirewallProfile -PolicyStore ActiveStore -EA SilentlyContinue)
    if ($fwp.Count -gt 0) {
        # Enum-robust (GpoBoolean): "True" means enabled; anything else is off.
        # Must NOT use `-not $_.Enabled` -- that is the idiom under test, so the
        # ground truth has to be computed independently of it.
        $fwAllOn = (@($fwp | Where-Object { "$($_.Enabled)" -ne 'True' }).Count -eq 0)
        $saysOn  = [bool]([regex]::IsMatch($text, 'All firewall profiles enabled'))
        $saysOff = [bool]([regex]::IsMatch($text, 'Firewall DISABLED on'))
        if (($fwAllOn -and $saysOn -and -not $saysOff) -or (-not $fwAllOn -and $saysOff -and -not $saysOn)) {
            Write-Host ("  [ OK       ] firewall verdict matches Get-NetFirewallProfile ground truth (all profiles on: {0})" -f $fwAllOn)
        } else {
            Write-Host ("  [ REGRESS  ] firewall verdict disagrees with ground truth (all on: {0}; report says PASS: {1}, CRIT: {2})" -f $fwAllOn, $saysOn, $saysOff)
            $requiredFail++
        }
    } else {
        Write-Host "  [ SKIP     ] Get-NetFirewallProfile unavailable on this host -- consistency check skipped"
    }
    # Option B (dashboard retrofit): Section 8 now owns the firewall verdict, so
    # a disabled profile must flip Section 8's OWN verdict to ISSUES FOUND and
    # land a CRITICAL|8| ledger entry -- not just appear in the dashboard rollup
    # (the flagship "Section 8 CLEAN while firewall disabled" divergence, fixed).
    if ($fwp.Count -gt 0 -and -not $fwAllOn) {
        $s8issues = [bool]([regex]::IsMatch($text, '\[SECTION 8/18 RESULT: ISSUES FOUND'))
        $lg8 = $false
        if ($ledger) { $lg8 = [bool](@(Get-Content -LiteralPath $ledger.FullName -EA SilentlyContinue | Where-Object { $_ -like 'CRITICAL|8|*' }).Count) }
        if ($s8issues -and $lg8) { Write-Host "  [ OK       ] Section 8 firewall verdict is ISSUES FOUND + ledger has CRITICAL|8| (dashboard retrofit)" }
        else { Write-Host ("  [ REGRESS  ] disabled firewall did not flip Section 8's own verdict/ledger (verdict={0} ledger={1})" -f $s8issues, $lg8); $requiredFail++ }
    }
    # Option B retrofit (PR 7): Section 12 now evaluates WDigest in-section, so
    # the planted UseLogonCredential=1 must flip Section 12's OWN verdict and
    # land a CRITICAL|12| ledger entry (previously only the dashboard saw it).
    $s12issues = [bool]([regex]::IsMatch($text, '\[SECTION 12/18 RESULT: ISSUES FOUND'))
    $lg12 = $false
    if ($ledger) { $lg12 = [bool](@(Get-Content -LiteralPath $ledger.FullName -EA SilentlyContinue | Where-Object { $_ -like 'CRITICAL|12|*' }).Count) }
    if ($s12issues -and $lg12) { Write-Host "  [ OK       ] Section 12 WDigest verdict is ISSUES FOUND + ledger has CRITICAL|12| (dashboard retrofit)" }
    else { Write-Host ("  [ REGRESS  ] planted WDigest did not flip Section 12's own verdict/ledger (verdict={0} ledger={1})" -f $s12issues, $lg12); $requiredFail++ }
    # Sections 18a, 18c, 18d, 18f, 18h and the Section 4 parent rules: a planted match must reach the ledger under its OWN
    # section and technique (Section 3 also raises T1071.004, so the section is
    # part of the check). Gated on the plant having taken: a plant that could
    # not run is reported by the scoreboard above, not here.
    foreach ($chk in @(@{ Case = 'Section 18a Process IOC match'; Row = 'WARNING|18|T1057|Process IOC match' },
                       @{ Case = 'Section 18c Service IOC match'; Row = 'WARNING|18|T1543|Service IOC match' },
                       @{ Case = 'Section 18d staging file match'; Row = 'CRITICAL|18|T1074|Known malware staging files found' },
                       @{ Case = 'Section 18f C2 domain match';   Row = 'WARNING|18|T1071.004|C2 domain IOC match in DNS cache' },
                       @{ Case = 'Section 18h registry IOC match'; Row = 'WARNING|18|T1112|Registry IOC match' },
                       # The two svchost.exe plants raise through ONE marker, so they
                       # share this row: each case checks that its own plant printed
                       # (its Expect), and the row that the rule's marker reached the
                       # ledger. The wininit.exe plant has a row of its own, which
                       # no other plant can write.
                       @{ Case = 'svchost.exe started by a living wrong parent'; Row = 'WARNING|4|T1036|System-process name started by a parent Windows never uses' },
                       @{ Case = 'svchost.exe whose parent exited'; Row = 'WARNING|4|T1036|System-process name started by a parent Windows never uses' },
                       @{ Case = 'A second wininit.exe'; Row = 'WARNING|4|T1036|System process Windows runs once seen twice or in the wrong session' },
                       # Section 12's dump-settings check: its own row, which no
                       # other plant can write.
                       @{ Case = 'A file that looks like a memory dump of LSASS'; Row = 'CRITICAL|12|T1003.001|LSASS is configured to have its memory dumped, or a dump of it is on disk' },
                       # Section 14's archive-staging check: its own row under
                       # Collection, which no other plant can write.
                       @{ Case = 'A password-protected two-part RAR set'; Row = 'CRITICAL|14|T1560|Archive made on this machine in a staging folder is password-protected, split into volumes, or packs credential files - collected data packed to leave' })) {
        $cs = @($cases | Where-Object { $_.Name -like ('*' + $chk.Case + '*') -and -not $_.Invert })[0]
        if (-not ($cs -and $cs.Planted)) { Write-Host ("  [ SKIP     ] {0}: the plant did not take, so its ledger row is not checked" -f $chk.Case); continue }
        # The check is "printed but not counted": with nothing printed (a
        # voided plant, or a regression the scoreboard already reported) there
        # is nothing to count.
        if (-not [regex]::IsMatch($text, $cs.Expect)) { Write-Host ("  [ SKIP     ] {0}: the match was not printed (see the scoreboard), so its ledger row is not checked" -f $chk.Case); continue }
        $row = $false
        if ($ledger) { $row = [bool](@(Get-Content -LiteralPath $ledger.FullName -EA SilentlyContinue | Where-Object { $_ -eq $chk.Row }).Count) }
        if ($row) { Write-Host ("  [ OK       ] {0}: the ledger holds {1}" -f $chk.Case, $chk.Row) }
        else { Write-Host ("  [ REGRESS  ] {0}: no ledger row {1} -- the match printed but was not counted" -f $chk.Case, $chk.Row); $requiredFail++ }
    }
    # Section 18's summary prints its tally when a category matched. The goto
    # rewrite in PR #241 left the tally behind an IOC_HITS==0 test, which is
    # never true on that branch, so with matches the summary printed nothing
    # and no test read it.
    if ([regex]::IsMatch($text, $ioc18aExpect) -or [regex]::IsMatch($text, $ioc18fExpect)) {
        if ([regex]::IsMatch($text, '--- \[18 SUMMARY\] IOC Sweep Results ---\s*\r?\n\[INFO\] [1-9]\d* IOC category matches found')) {
            Write-Host "  [ OK       ] Section 18 summary prints its match tally"
        } else { Write-Host "  [ REGRESS  ] an IOC match was printed but the Section 18 summary printed no tally"; $requiredFail++ }
    } else { Write-Host "  [ SKIP     ] Section 18 summary tally: no 18a or 18f match was printed, so there is no tally to check" }
    # None of the harness plants takes away a list or a listing, so a Section 18
    # gap row here is a gap raised on a healthy machine: a false WARNING.
    $s18gaps = @()
    if ($ledger) { $s18gaps = @(Get-Content -LiteralPath $ledger.FullName -EA SilentlyContinue | Where-Object { $_ -match '^\w+\|18\|[^|]*\|.*NOT performed' }) }
    if ($s18gaps.Count -eq 0) { Write-Host "  [ OK       ] no Section 18 IOC match raised a NOT-performed gap on this healthy runner" }
    else { Write-Host ("  [ REGRESS  ] Section 18 raised {0} gap row(s) on a healthy runner: {1}" -f $s18gaps.Count, ($s18gaps -join ' ; ')); $requiredFail++ }

    # Option B retrofit (PR 10): Section 5 now evaluates Winlogon Userinit in
    # -section. Compare against the live value (read-only ground truth -- we
    # never repoint Userinit on the runner; that could break logon).
    $wlUi = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name Userinit -EA SilentlyContinue).Userinit
    if ($wlUi) {
        $uiModified = ($wlUi.Trim().TrimEnd(',') -ine (Join-Path $env:SystemRoot 'system32\userinit.exe'))
        $rptUi = [bool]([regex]::IsMatch($text, '\[CRITICAL\] Winlogon Userinit MODIFIED'))
        if ($uiModified -eq $rptUi) { Write-Host ("  [ OK       ] Section 5 Winlogon Userinit verdict matches live value (modified: {0})" -f $uiModified) }
        else { Write-Host ("  [ REGRESS  ] Section 5 Userinit verdict disagrees with live value (modified: {0}; report flags: {1})" -f $uiModified, $rptUi); $requiredFail++ }
    } else {
        Write-Host "  [ SKIP     ] Winlogon Userinit not readable -- Section 5 check skipped"
    }

    # REQUIRED (Option B flip step 1 of 2): section verdicts and FINDINGS
    # COUNTED now derive from the ledger. Cross-check all 18 sections: a
    # section with >=1 ledger entry must report ISSUES FOUND, a section with
    # none must not -- on whatever state this runner is in, planted or organic.
    if ($ledger) {
        $secBad = 0
        for ($n = 1; $n -le 18; $n++) {
            $inLedger = [bool](@($lg | Where-Object { $_ -match ('^(CRITICAL|WARNING)\|{0}\|' -f $n) }).Count)
            $issues = [bool]([regex]::IsMatch($text, ('\[SECTION {0}/18 RESULT: ISSUES FOUND' -f $n)))
            if ($inLedger -ne $issues) {
                Write-Host ("  [ REGRESS  ] Section {0}: ledger has findings={1} but report verdict shows issues={2} -- ledger-derived verdict diverged" -f $n, $inLedger, $issues)
                $secBad++
            }
        }
        if ($secBad -eq 0) { Write-Host "  [ OK       ] all 18 section verdicts agree with the ledger (flip step 1)" }
        else { $requiredFail++ }

        # REQUIRED: FINDINGS COUNTED must equal the ledger line count, and the
        # dashboard-divergence floor must NOT have fired -- the floor kicking
        # in means a dashboard condition is missing its in-section raise.
        $fcL = [regex]::Match($text, '(?m)^\s*FINDINGS COUNTED:\s*(\d+)')
        if ($fcL.Success -and ([int]$fcL.Groups[1].Value) -eq @($lg).Count) {
            Write-Host ("  [ OK       ] FINDINGS COUNTED ({0}) equals the ledger line count (flip step 1)" -f @($lg).Count)
        } else {
            Write-Host ("  [ REGRESS  ] FINDINGS COUNTED ({0}) != ledger line count ({1}) -- count is no longer ledger-derived" -f $fcL.Groups[1].Value, @($lg).Count)
            $requiredFail++
        }
        if ($text -match 'an in-section raise is missing') {
            Write-Host "  [ REGRESS  ] dashboard floor fired -- some dashboard condition has no in-section raise (retrofit gap)"; $requiredFail++
        } else {
            Write-Host "  [ OK       ] dashboard-vs-ledger divergence floor did not fire (retrofit coverage holds)"
        }

        # REQUIRED (Option B flip step 2 of 2): the exit code derives from
        # ledger MAXSEV. Recompute MAXSEV from the raw ledger lines, cross-check
        # the footer's LEDGER MAXSEV, and -- since the planted WDigest CRITICAL
        # guarantees MAXSEV=CRITICAL this run -- require EXIT CODE: 8.
        $lgMax = 'NONE'
        if (@($lg | Where-Object { $_ -like 'CRITICAL|*' }).Count) { $lgMax = 'CRITICAL' }
        elseif (@($lg).Count) { $lgMax = 'WARNING' }
        $ftMax = [regex]::Match($text, '(?m)^\s*LEDGER MAXSEV:\s*(\S+)')
        if ($ftMax.Success -and $ftMax.Groups[1].Value -eq $lgMax) {
            Write-Host ("  [ OK       ] footer LEDGER MAXSEV ({0}) matches the ledger contents (flip step 2)" -f $lgMax)
        } else {
            Write-Host ("  [ REGRESS  ] footer LEDGER MAXSEV '{0}' disagrees with ledger contents '{1}'" -f $ftMax.Groups[1].Value, $lgMax); $requiredFail++
        }
        $ecM = [regex]::Match($text, '(?m)^\s*EXIT CODE:\s*(\d+)')
        if ($lgMax -eq 'CRITICAL') {
            if ($ecM.Success -and [int]$ecM.Groups[1].Value -eq 8) {
                Write-Host "  [ OK       ] exit code is 8 with ledger MAXSEV=CRITICAL (flip step 2)"
            } else {
                Write-Host ("  [ REGRESS  ] ledger MAXSEV is CRITICAL but exit code is '{0}' (expected 8) -- MAXSEV derivation broke" -f $ecM.Groups[1].Value); $requiredFail++
            }
        }
        # The retired channels (report [CRITICAL] census, dashboard CRIT token)
        # survive only as divergence alarms; either alarm firing means a check
        # signals CRITICAL without a matching :dz_finding raise.
        if ($text -match 'a raise is missing; exit code unaffected') {
            Write-Host "  [ REGRESS  ] retired-channel divergence alarm fired -- a CRITICAL signal has no ledger raise"; $requiredFail++
        } else {
            Write-Host "  [ OK       ] retired exit-code channels agree with the ledger (no divergence alarm)"
        }
    }

    # Option B retrofit (PR 9): Section 16 now evaluates log-tampering /
    # account-change events in-section. Compare its 1102 (Security log cleared)
    # verdict against a live Get-WinEvent probe -- NEVER clear a log on the
    # runner, so this is read-only ground truth.
    $ev1102 = $null
    try { $ev1102 = Get-WinEvent -FilterHashtable @{LogName='Security';Id=1102} -MaxEvents 1 -EA Stop } catch {}
    $cleared = [bool]$ev1102
    # A clear under this runner's own name is CRITICAL; one made before the
    # image took its current name is the image-preparation WARNING. Either
    # is the report saying "this log was cleared".
    $rptCleared = [bool]([regex]::IsMatch($text, '\[CRITICAL\] Security event log was CLEARED|\[WARNING\] Security event log was cleared at [^\r\n]*before this PC took its current name'))
    if ($cleared -eq $rptCleared) { Write-Host ("  [ OK       ] Section 16 log-cleared verdict matches live Security 1102 state (cleared: {0})" -f $cleared) }
    else { Write-Host ("  [ REGRESS  ] Section 16 log-cleared verdict disagrees with live 1102 state (cleared: {0}; report flags: {1})" -f $cleared, $rptCleared); $requiredFail++ }

    # Option B retrofit (PR 8): Section 13 now evaluates UAC in-section. Compare
    # its verdict against the live EnableLUA value (non-invasive ground truth --
    # we never disable UAC on the runner).
    $lua = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -EA SilentlyContinue).EnableLUA
    if ($null -ne $lua) {
        $uacOff = ($lua -eq 0)
        $rptUacOff = [bool]([regex]::IsMatch($text, '\[CRITICAL\] UAC DISABLED'))
        if ($uacOff -eq $rptUacOff) { Write-Host ("  [ OK       ] Section 13 UAC verdict matches live EnableLUA (disabled: {0})" -f $uacOff) }
        else { Write-Host ("  [ REGRESS  ] Section 13 UAC verdict disagrees with EnableLUA (disabled: {0}; report flags: {1})" -f $uacOff, $rptUacOff); $requiredFail++ }
    } else {
        Write-Host "  [ SKIP     ] EnableLUA not readable -- Section 13 UAC check skipped"
    }

    # Option B retrofit (PR 6): Section 10 now evaluates WinRM in-section. Its
    # report line must agree with the live service state (non-invasive ground
    # truth) -- validates the retrofit eval logic without planting.
    $winrm = Get-Service WinRM -EA SilentlyContinue
    if ($winrm) {
        $wrun = ($winrm.Status -eq 'Running')
        $rptWinrm = [bool]([regex]::IsMatch($text, '\[WARNING\] WinRM RUNNING'))
        if ($wrun -eq $rptWinrm) { Write-Host ("  [ OK       ] Section 10 WinRM verdict matches live service state (running: {0})" -f $wrun) }
        else { Write-Host ("  [ REGRESS  ] Section 10 WinRM verdict disagrees with service state (running: {0}; report flags: {1})" -f $wrun, $rptWinrm); $requiredFail++ }
    } else {
        Write-Host "  [ SKIP     ] WinRM service not present -- Section 10 WinRM check skipped"
    }

    # Advanced-actor round: Section 16 audit-policy visibility must agree with
    # the live command-line-logging registry key (locale-independent ground
    # truth). We never toggle audit policy on the runner -- disabling auditing
    # is exactly what this check warns about -- so this is read-only.
    $cmdKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
    $cmdOn  = ((Get-ItemProperty -Path $cmdKey -Name 'ProcessCreationIncludeCmdLine_Enabled' -EA SilentlyContinue).ProcessCreationIncludeCmdLine_Enabled -eq 1)
    $rptCmdOn  = [bool]([regex]::IsMatch($text, 'command-line logging is ENABLED'))
    $rptCmdOff = [bool]([regex]::IsMatch($text, 'command-line logging is DISABLED'))
    if ($cmdOn -eq $rptCmdOn -and $cmdOn -ne $rptCmdOff) { Write-Host ("  [ OK       ] Section 16 audit-policy verdict matches live cmdline-logging key (enabled: {0})" -f $cmdOn) }
    else { Write-Host ("  [ REGRESS  ] Section 16 audit-policy verdict disagrees with cmdline key (live enabled: {0}; report ENABLED={1} DISABLED={2})" -f $cmdOn, $rptCmdOn, $rptCmdOff); $requiredFail++ }

    # Tier 0 truthful reporting: the preamble and the coverage block must be in
    # every report, and the at-risk-user referral must survive. A clean run that
    # silently drops these is a safety regression, so they are required.
    if ([regex]::IsMatch($text, 'READ THIS FIRST')) { Write-Host "  [ OK       ] Tier 0 preamble present (READ THIS FIRST)" }
    else { Write-Host "  [ REGRESS  ] Tier 0 preamble missing -- clean results could read as a safety guarantee"; $requiredFail++ }
    if ([regex]::IsMatch($text, 'COVERAGE & CONFIDENCE')) { Write-Host "  [ OK       ] Tier 0 COVERAGE & CONFIDENCE block present" }
    else { Write-Host "  [ REGRESS  ] Tier 0 COVERAGE & CONFIDENCE block missing"; $requiredFail++ }
    if ([regex]::IsMatch($text, 'accessnow\.org/help')) { Write-Host "  [ OK       ] at-risk-user expert-help referral present" }
    else { Write-Host "  [ REGRESS  ] expert-help referral missing from the report"; $requiredFail++ }

    # Baseline/diff (novel-actor detection): the seeded baseline lacks the
    # planted Run-key backdoor, so the audit's automatic diff must report it as
    # a NEW autorun. This proves the -baseline wiring end-to-end: snapshot read,
    # diff computed, finding raised into the ledger under section 17.
    if ([regex]::IsMatch($text, '(?im)NEW autorun/persistence value since baseline')) {
        Write-Host "  [ OK       ] baseline diff reported the planted autorun as NEW"
    } else {
        Write-Host "  [ REGRESS  ] baseline diff did not report a NEW autorun despite a seeded pre-plant baseline"; $requiredFail++
    }
    if ($ledger -and @($lg | Where-Object { $_ -like '*|17|BASELINE|*' }).Count) {
        Write-Host "  [ OK       ] baseline finding reached the ledger (section 17, BASELINE)"
    } else {
        Write-Host "  [ REGRESS  ] no BASELINE ledger entry -- baseline finding did not reach the finding model"; $requiredFail++
    }

    # Cross-API rootkit check + loaded-module inspection: both must RUN in the
    # audit (proving the bat wiring), and neither may cry rootkit on a healthy
    # runner. The false-positive half matters most here: process and service
    # tables churn constantly, so a cross-API check without working race
    # re-verification would fire on every clean machine and be worse than
    # useless -- users would learn to ignore it.
    if ([regex]::IsMatch($text, 'Process lists agree across .NET, WMI and tasklist')) {
        Write-Host "  [ OK       ] cross-API process check ran and agreed on a healthy runner"
    } elseif ([regex]::IsMatch($text, 'Process enumeration cross-check')) {
        Write-Host "  [ REGRESS  ] cross-API process check ran but did NOT agree -- phantom hidden process (race re-verification broken)"; $requiredFail++
    } else {
        Write-Host "  [ REGRESS  ] cross-API process check did not run -- Section 17 wiring broken"; $requiredFail++
    }
    if ([regex]::IsMatch($text, 'Service views agree across SCM, WMI and registry')) {
        Write-Host "  [ OK       ] cross-API service check ran and agreed on a healthy runner"
    } else {
        Write-Host "  [ REGRESS  ] cross-API service check missing or disagreeing on a healthy runner"; $requiredFail++
    }
    if ([regex]::IsMatch($text, 'Loaded-module inspection|unique module\(s\) across')) {
        Write-Host "  [ OK       ] loaded-module inspection ran (Section 4 wiring)"
    } else {
        Write-Host "  [ REGRESS  ] loaded-module inspection did not run -- Section 4 wiring broken"; $requiredFail++
    }
    # Tarrask: no task on a clean runner should be missing its security
    # descriptor. If this fires here it is either a real hidden task or a bug --
    # both need eyes, so it is required.
    if ([regex]::IsMatch($text, 'NO security descriptor')) {
        Write-Host "  [ REGRESS  ] a scheduled task on the runner has no SD (Tarrask indicator or false positive) -- investigate"; $requiredFail++
    } else {
        Write-Host "  [ OK       ] no Tarrask-style hidden task (all tasks carry a security descriptor)"
    }

    # Covert-monitoring module: the camera/mic/location inventory exists to
    # INFORM someone who may be monitored, not to accuse. Holding a webcam
    # permission is ordinary, so the audit must never turn that inventory into a
    # verdict -- a false accusation here lands on someone already frightened.
    if ([regex]::IsMatch($text, '(?im)^\s*\[(WARNING|CRITICAL)\][^\r\n]*application permission')) {
        Write-Host "  [ REGRESS  ] camera/mic permission inventory was raised as a finding -- it must stay informational"; $requiredFail++
    } else {
        Write-Host "  [ OK       ] camera/mic/location inventory stayed informational (no accusation from ordinary permissions)"
    }
    if ([regex]::IsMatch($text, 'Covert Monitoring|covert-monitoring|sign-in screen')) {
        Write-Host "  [ OK       ] covert-monitoring check ran (Section 10 wiring)"
    } else {
        Write-Host "  [ REGRESS  ] covert-monitoring check did not run -- Section 10 wiring broken"; $requiredFail++
    }

    # ATT&CK coverage matrix: it must appear in the report (Section wiring) and,
    # because a planted WDigest CRITICAL is T1550.002/T1003.001, at least one
    # technique must be marked as having fired this run -- proving the
    # per-run annotation reflects real findings, not a static list.
    if ([regex]::IsMatch($text, 'ATT&CK COVERAGE MATRIX')) {
        Write-Host "  [ OK       ] ATT&CK coverage matrix present in the report"
    } else {
        Write-Host "  [ REGRESS  ] ATT&CK coverage matrix missing -- attack_matrix wiring broken"; $requiredFail++
    }
    if ([regex]::IsMatch($text, 'Every technique the audit references is mapped')) {
        Write-Host "  [ OK       ] coverage matrix reports itself complete (no unmapped techniques)"
    } else {
        Write-Host "  [ REGRESS  ] coverage matrix reports unmapped techniques -- ttp_manifest drifted from the code"; $requiredFail++
    }

    # Emulation corpus consistency, checked live against the very sources and
    # harness this run used: every CORE detection must have a plant and no tag
    # may reference a technique the audit no longer detects. This is the
    # test-coverage analogue of the ATT&CK matrix's completeness gate.
    $ecTool = Join-Path (Split-Path -Parent $PSCommandPath) '..\tools\emulation_coverage.ps1'
    if (Test-Path -LiteralPath $ecTool) {
        $ecRepo = (Resolve-Path (Join-Path (Split-Path -Parent $PSCommandPath) '..')).Path
        $ecOut = (& $ecTool -SourceDir $ecRepo) -join "`n"
        if ($ecOut -match 'Emulation corpus is consistent') {
            Write-Host "  [ OK       ] emulation corpus is consistent (every core detection has a plant; no stale tags)"
        } else {
            Write-Host "  [ REGRESS  ] emulation corpus drifted -- a core detection lost its plant or a tag is stale"; $requiredFail++
        }
    }

    # Boot-chain audit (T1542): read-only ground truth. Compare the report's
    # nointegritychecks verdict against live bcdedit -- we never toggle boot
    # integrity flags on the runner (they need a reboot and can break boot).
    $bcdOut = ''
    try { $bcdOut = (& bcdedit /enum ALL 2>$null | Out-String) } catch {}
    if ($bcdOut) {
        $niLive = [bool]([regex]::IsMatch($bcdOut, '(?im)^\s*nointegritychecks\s+Yes\b'))
        $niRpt  = [bool]([regex]::IsMatch($text, 'nointegritychecks = Yes'))
        if ($niLive -eq $niRpt) { Write-Host ("  [ OK       ] boot-chain nointegritychecks verdict matches live bcdedit (set: {0})" -f $niLive) }
        else { Write-Host ("  [ REGRESS  ] boot-chain nointegritychecks verdict disagrees with bcdedit (live: {0}; report flags: {1})" -f $niLive, $niRpt); $requiredFail++ }
    } else {
        Write-Host "  [ SKIP     ] bcdedit unavailable -- boot-chain nointegritychecks ground-truth check skipped"
    }
    if ([regex]::IsMatch($text, 'Boot-chain configuration audit')) {
        Write-Host "  [ OK       ] boot-chain audit ran (Section 13 wiring)"
    } else {
        Write-Host "  [ REGRESS  ] boot-chain audit did not run -- Section 13 wiring broken"; $requiredFail++
    }

    # RETROSPECTIVE REGRESSION GUARDS. A three-pass retrospective found the tool
    # still asserting safety it cannot verify, in the most-read part of the
    # report. Tier 0 exists to prevent exactly that, so these are required: the
    # phrasing must never come back, in any section, on any run.
    foreach ($claim in @('System appears clean', 'No active compromise found', 'security posture is good')) {
        if ([regex]::IsMatch($text, [regex]::Escape($claim))) {
            Write-Host ("  [ REGRESS  ] report asserts unverifiable safety: '{0}' -- a user-mode audit cannot support this claim" -f $claim); $requiredFail++
        } else {
            Write-Host ("  [ OK       ] report does not assert '{0}'" -f $claim)
        }
    }
    # The ATT&CK matrix's per-run FIRED annotation must come from the ledger, not
    # from grepping report text: ~14 section headers print technique ids
    # unconditionally, so a text scan marks every technique as fired even on a
    # clean machine. Assert the matrix never claims MORE techniques fired than
    # the ledger actually recorded.
    if ($ledger) {
        $ledgerCodes = @{}
        foreach ($l in $lg) { $lf = $l.Split('|'); if ($lf.Count -ge 3 -and $lf[2] -match '^T1\d{3}(\.\d{3})?$') { $ledgerCodes[$lf[2]] = $true } }
        $firedM = [regex]::Match($text, '(?m)^Of those, (\d+) raised at least one finding')
        if ($firedM.Success) {
            $claimedFired = [int]$firedM.Groups[1].Value
            if ($claimedFired -le @($ledgerCodes.Keys).Count) {
                Write-Host ("  [ OK       ] ATT&CK matrix fired-count ({0}) is consistent with the ledger ({1} technique codes)" -f $claimedFired, @($ledgerCodes.Keys).Count)
            } else {
                Write-Host ("  [ REGRESS  ] ATT&CK matrix claims {0} techniques fired but the ledger records only {1} -- fired-annotation is not ledger-derived" -f $claimedFired, @($ledgerCodes.Keys).Count); $requiredFail++
            }
        }
    }

    # Exit-code architecture (code-review W1-W3): a planted CRITICAL (WDigest=1)
    # must drive the process exit code to 8. PROMOTED to required 2026-07-18
    # after it fired on CI -- the path is exactly the fragile summary block W3
    # warns about, which is why it needs a tripwire: anyone touching that block
    # and losing CRITICAL propagation fails this job immediately.
    Write-Host ""
    Write-Host "== Exit-code accounting =="
    if ($runExit -eq 8) { Write-Host "  [ OK       ] planted CRITICAL drove the exit code to 8" }
    elseif ($runExit -ne 0 -and $runExit -ne $null) { Write-Host ("  [ REGRESS  ] audit exited {0}, not 8 -- CRITICAL severity was lost on the way to the exit code" -f $runExit); $requiredFail++ }
    else { Write-Host "  [ REGRESS  ] audit exited clean (0) despite planted findings"; $requiredFail++ }

    Write-Host ""
    if ($requiredFail -gt 0) {
        Write-Host ("FAIL: {0} required detection(s) regressed." -f $requiredFail)
        exit 1
    }
    if ($promote -gt 0) {
        Write-Host ("OK (with {0} case(s) ready to PROMOTE from pending to required)." -f $promote)
    } else {
        Write-Host "OK: all required detections fired; known gaps unchanged."
    }
    exit 0
}
finally {
    Write-Host ""
    Write-Host "== Cleanup =="
    foreach ($c in $planted) {
        try { & $c.Cleanup; Write-Host ("  removed: {0}" -f $c.Name) }
        catch { Write-Host ("  WARNING: cleanup failed for {0}: {1}" -f $c.Name, $_.Exception.Message) }
    }
    # The seeded baseline is harness state, not a planted case -- remove it so
    # the runner is left exactly as found.
    if (Test-Path -LiteralPath $baselineFile) {
        Remove-Item -LiteralPath $baselineFile -Force -EA SilentlyContinue
        Write-Host "  removed: seeded baseline snapshot"
    }
}
