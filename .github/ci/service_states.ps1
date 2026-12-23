# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It writes throwaway keys under HKLM:\SOFTWARE shaped like the Services key
# and the Svchost groups key (one service key with a deny rule), and a scratch
# folder under C:\ProgramData holding unsigned files and one file with a deny
# rule. It never creates, changes or starts a service: everything planted is
# read through the tool's -CiServicesKey / -CiSvchostKey hooks. Do not run it
# on a machine you use. It lives in .github/ so it never reaches a USB stick.
#
# Services through tools\boot_activesetup_check.ps1 -Part Service on Windows
# PowerShell 5.1 -- real registry, real disk, real Authenticode, real version
# resources -- the judgement Active Setup, Run and Startup use (2026-12-20):
#   - MEASURED FIRST: the signer and built-in name of every program and DLL
#     the cases lean on, and the runner's own services as graded, printed
#     before anything is asserted;
#   - the runner's own services: no CRITICAL, no gap, and the services raised
#     are exactly the runner image's own third-party software, measured
#     2026-12-20 (Apache, MongoDB and nssm's nginx unsigned, dockerd unsigned
#     in System32, PostgreSQL handed a value) -- a clean runner's raised set
#     is a claim to pin, not a variable to branch on; Spooler, a svchost
#     service (Appinfo), DoSvc (its ServiceDll on the key itself) and the
#     lsass-hosted VaultSvc are [OK]; a 64-bit and a 32-bit PowerShell agree;
#   - [OK] / [INFO], never raised: spoolsv, a svchost DLL from Parameters and
#     one from the key itself, lsass with Windows' vaultsvc.dll, a stale
#     entry under Program Files, a signed vendor handed a plain switch; a
#     driver and a key with no Type are counted, not graded;
#   - raised: cmd /c (disabled, and the line says so), encoded PowerShell
#     (CRITICAL), C:\Users\Public (CRITICAL), an unsigned program, a network
#     path (named, not opened), a value that is not text, a plain-text value
#     holding a %variable%, a stale entry in a folder users can write to, a
#     signed vendor handed a path, a program this account may not read,
#     svchost loading a DLL from C:\Users\Public (CRITICAL) or an unsigned
#     one, a group Windows does not define, a service its group does not
#     list, svchost handed another argument, lsass told to load an unsigned
#     DLL;
#   - a service key this account may not read, and a Svchost key that is not
#     there, are raised gaps on an administrator's token, with the done marker.
# Every expectation is checked and reported together (lib\expect.ps1). A case
# this runner cannot stage is a declared [SKIP].
# A terminating error ends this body with exit 1. A statement-terminating
# error inside `try { } finally { $ErrorActionPreference = 'Continue' }`
# otherwise resumes AFTER the finally, and the body runs its own exit 0:
# #327's 18k step read success that way. lint.yml enforces this line.
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
$ErrorActionPreference = 'Stop'
. .\.github\ci\lib\expect.ps1
function Skip([string]$What, [string]$Why) { Write-Host "[SKIP] $What -- $Why" }

$scr = Join-Path $env:TEMP ("dz_ci_svc_{0}" -f $PID)
$md = Join-Path $scr 'm'
# Unsigned payloads live OUTSIDE every staging folder (%TEMP% is one), so the
# rules under test are the signature rules, not the staging rule.
$pd = Join-Path $env:ProgramData ("dz_ci_svc_{0}" -f $PID)
$lmSub = "SOFTWARE\dz_ci_svc_$PID"; $lm = "HKLM:\$lmSub"
$deniedKeys = @(); $deniedFiles = @()
New-Item -ItemType Directory -Path $md -Force | Out-Null
function Clear-M { Get-ChildItem -LiteralPath $md -Filter 'dz_*' -EA SilentlyContinue | Remove-Item -Force }
function Has([string]$n) { Test-Path (Join-Path $md "dz_$n.txt") }
function Sev([string]$n) { if (Has $n) { (Get-Content -LiteralPath (Join-Path $md "dz_$n.txt") -TotalCount 1).Trim() } else { '(no marker)' } }
function LineOf([string]$Text, [string]$Name) { (($Text -split "`r?`n") | Where-Object { $_ -match [regex]::Escape("Service '$Name'") }) -join "`n" }
# One planted service key: Type, Start, ImagePath of the given kind, and a
# ServiceDll under Parameters (or on the key itself with -DllOnKey).
function Put-Svc([string]$Root, [string]$Name, $Image, [string]$Kind = 'ExpandString', [int]$Type = 16, [int]$Start = 3, [string]$Dll = '', [string]$DllKind = 'ExpandString', [switch]$DllOnKey, [switch]$NoType) {
  $k = "$Root\$Name"
  New-Item -Path $k -Force | Out-Null
  if (-not $NoType) { New-ItemProperty -LiteralPath $k -Name Type -PropertyType DWord -Value $Type -Force | Out-Null }
  New-ItemProperty -LiteralPath $k -Name Start -PropertyType DWord -Value $Start -Force | Out-Null
  if ($null -ne $Image) { New-ItemProperty -LiteralPath $k -Name ImagePath -PropertyType $Kind -Value $Image -Force | Out-Null }
  if ($Dll) {
    $dk = $k; if (-not $DllOnKey) { $dk = "$k\Parameters"; New-Item -Path $dk -Force | Out-Null }
    New-ItemProperty -LiteralPath $dk -Name ServiceDll -PropertyType $DllKind -Value $Dll -Force | Out-Null
  }
}
# A service's failure actions as Windows stores them (hex, measured on the
# runner 2026-12-21) and its failure command.
function Put-Fc([string]$Root, [string]$Name, [string]$Hex, $Cmd, [string]$CmdKind = 'String') {
  $k = "$Root\$Name"
  if ($Hex) {
    $b = New-Object byte[] ($Hex.Length / 2)
    for ($i = 0; $i -lt $b.Length; $i++) { $b[$i] = [Convert]::ToByte($Hex.Substring(2 * $i, 2), 16) }
    New-ItemProperty -LiteralPath $k -Name FailureActions -PropertyType Binary -Value $b -Force | Out-Null
  }
  if ($null -ne $Cmd) { New-ItemProperty -LiteralPath $k -Name FailureCommand -PropertyType $CmdKind -Value $Cmd -Force | Out-Null }
}
function FcLineOf([string]$Text, [string]$Name) { (($Text -split "`r?`n") | Where-Object { $_ -match ('^\[\w+\] Service ' + [regex]::Escape("'$Name'") + ' failure command ') }) -join "`n" }
# MSiSCSI's own (restart, restart, none; offset 20), Schedule's (4, restart,
# none), a .NET optimisation service's (offset field 0x700F31F9: the
# actions are at byte 20 whatever it says), and one run-a-program action.
$faStock = '504600000100000001000000030000001400000001000000C0D4010001000000E09304000000000000000000'
$faSched = '805101000000000000000000030000001400000004000000000000000100000060EA00000000000000000000'
$faOddOffset = '84030000000000000000000003000000F9310F7001000000C0D4010001000000E09304000000000000000000'
$faRun = '00000000000000000000000001000000140000000300000000000000'
# One action of kind 4 (measured only as Schedule's first), one of kind 0x80000003
# (too large for an [int]), and a count of 200 that the value does not hold.
$faKind4 = '00000000000000000000000001000000140000000400000000000000'
$faHigh = '00000000000000000000000001000000140000000300008000000000'
$faCount = '000000000000000000000000C8000000140000000100000000000000'
function Put-Groups([string]$Key, [hashtable]$Groups) {
  New-Item -Path $Key -Force | Out-Null
  foreach ($g in $Groups.Keys) { New-ItemProperty -LiteralPath $Key -Name $g -PropertyType MultiString -Value ([string[]]$Groups[$g]) -Force | Out-Null }
}
function Deny-LmKey([string]$Rel) {
  $a = Get-Acl -Path "HKLM:\$Rel"; $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
  $a.AddAccessRule((New-Object Security.AccessControl.RegistryAccessRule($me, 'ReadKey', 'Deny')))
  $script:deniedKeys += $Rel; Set-Acl -Path "HKLM:\$Rel" -AclObject $a
}
function Deny-File([string]$Path) {
  $fi = New-Object IO.FileInfo $Path; $a = $fi.GetAccessControl('Access'); $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
  $a.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($me, 'ReadData, ReadAttributes, ReadExtendedAttributes', 'Deny')))
  $script:deniedFiles += $Path; $fi.SetAccessControl($a)
}
$script:toolErrors = @()
function Run-Tool([hashtable]$With) {
  $all = @(& .\tools\boot_activesetup_check.ps1 -Part Service @With 2>&1)
  $script:toolErrors = @($all | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
  return ((@($all | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] }) | ForEach-Object { [string]$_ }) -join "`n")
}
function Facts([string]$Path) {
  $r = @{ Status = ''; CN = ''; Built = '' }
  try {
    $s = Get-AuthenticodeSignature -LiteralPath $Path
    $r.Status = [string]$s.Status
    if ($s.SignerCertificate) {
      $cn = [string]$s.SignerCertificate.Subject
      if ($cn -cmatch '(?:^|,\s*)CN=(.+?)(?:,\s*[A-Za-z0-9.]+=|$)') { $cn = $Matches[1].Trim(' ').Trim('"') }
      $r.CN = $cn
    }
  } catch { $r.Status = 'error: ' + $_.Exception.Message }
  try { $r.Built = [string]([System.Diagnostics.FileVersionInfo]::GetVersionInfo($Path)).OriginalFilename } catch { $r.Built = 'error: ' + $_.Exception.Message }
  return $r
}

$sys32 = Join-Path $env:SystemRoot 'System32'
$chrome = Join-Path $env:ProgramFiles 'Google\Chrome\Application\chrome.exe'
# The runner image's own services that a clean runner raises, measured
# 2026-12-20 (runner-facts on fe44a20 and a dry run of the judgement over
# it): its third-party software, not Windows'.
$runnerRaised = @('Apache', 'docker', 'MongoDB', 'nginx', 'postgresql-x64-17')
try {
  # ---- MEASURED FIRST ----
  Write-Host '---- MEASURED: signer and built-in name of the programs and DLLs the cases lean on ----'
  foreach ($f in @((Join-Path $sys32 'SecurityHealthSystray.exe'), (Join-Path $sys32 'spoolsv.exe'), (Join-Path $sys32 'svchost.exe'), (Join-Path $sys32 'lsass.exe'), (Join-Path $sys32 'appinfo.dll'), (Join-Path $sys32 'dosvc.dll'), (Join-Path $sys32 'vaultsvc.dll'), (Join-Path $sys32 'cmd.exe'), $chrome)) {
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { Write-Host ("  {0}: not on this runner" -f $f); continue }
    $x = Facts $f
    Write-Host ("  {0}: {1}, signed by '{2}', built as '{3}'" -f $f, $x.Status, $x.CN, $x.Built)
  }
  # Defender's platform updates itself under a new version folder (the
  # runner moved from 4.18.26100.4-0 to 4.18.26110.10-0 on 2026-12-20):
  # what signs each of its service programs, and the name each was built
  # under, in every platform folder present.
  foreach ($pfd in @(Get-ChildItem -LiteralPath (Join-Path $env:ProgramData 'Microsoft\Windows Defender\Platform') -Directory -EA SilentlyContinue)) {
    foreach ($exe in 'MsMpEng.exe', 'NisSrv.exe', 'MpDefenderCoreService.exe') {
      $fp = Join-Path $pfd.FullName $exe
      if (-not (Test-Path -LiteralPath $fp -PathType Leaf)) { Write-Host ("  {0}: not there" -f $fp); continue }
      $x = Facts $fp
      Write-Host ("  {0}: {1}, signed by '{2}', built as '{3}'" -f $fp, $x.Status, $x.CN, $x.Built)
    }
  }
  Write-Host '---- end of measured facts ----'

  # ---- the runner itself ----
  Clear-M
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $o = Run-Tool @{ MarkerDir = $md }
  $sw.Stop()
  Write-Host ("---- MEASURED: the runner's own services, as graded ({0:N1} s) ----" -f $sw.Elapsed.TotalSeconds)
  Write-Host $o
  Write-Host '---- end of the runner''s own services ----'
  $script:realRunPathNote = @($o -split "`r?`n" | Where-Object { $_ -match "^\[INFO\] Services: the machine's search path" })
  if ($script:realRunPathNote.Count -eq 0) { $script:realRunPathNote = @('all administrators'' folders') }
  Expect ($script:toolErrors.Count -eq 0) 'the run on the runner''s own services wrote nothing to the error stream' (($script:toolErrors | ForEach-Object { [string]$_ }) -join "`n")
  $raisedLines = @($o -split "`r?`n" | Where-Object { $_ -match '^\[(WARNING|CRITICAL)\]' })
  $raisedNames = @($raisedLines | ForEach-Object { if ($_ -match "^\[(?:WARNING|CRITICAL)\] Service '([^']+)'") { $Matches[1] } else { '(not a service line) ' + $_ } })
  $unexpected = @($raisedNames | Where-Object { $runnerRaised -notcontains $_ })
  Expect ($unexpected.Count -eq 0) 'the runner raises only its image''s own third-party services (measured 2026-12-20); a Windows service raised here is a false positive' ($unexpected -join "`n")
  Expect ((Sev 'cmdline_svc') -ne 'CRITICAL') "the runner's own services raise no CRITICAL (got $(Sev 'cmdline_svc'))" (($raisedLines | Where-Object { $_ -match '^\[CRITICAL\]' }) -join "`n")
  Expect (-not (Has 'cmdline_svc_gap')) 'the runner''s own services raise no gap' (($o -split "`r?`n" | Where-Object { $_ -match 'NOT performed' }) -join "`n")
  Expect (Has 'cmdline_svc_done') 'the runner run wrote its done marker'
  Expect ((LineOf $o 'Spooler') -match "^\[OK\] Service 'Spooler': .*spoolsv\.exe \(signed by Microsoft Windows\) <- \S") 'the print spooler is [OK], with its raw command' (LineOf $o 'Spooler')
  Expect ((LineOf $o 'Appinfo') -match "^\[OK\] Service 'Appinfo': .*appinfo\.dll \(signed by Microsoft Windows\), loaded by svchost\.exe -k netsvcs") 'a svchost service (Appinfo) is [OK] by the DLL svchost loads' (LineOf $o 'Appinfo')
  Expect ((LineOf $o 'DoSvc') -match "^\[OK\] Service 'DoSvc': .*dosvc\.dll .*loaded by svchost\.exe") 'DoSvc, whose ServiceDll is on the service key itself, is [OK] by that DLL' (LineOf $o 'DoSvc')
  Expect ((LineOf $o 'VaultSvc') -match "^\[OK\] Service 'VaultSvc': .*vaultsvc\.dll .*loaded by lsass\.exe") 'VaultSvc, which lsass hosts, is [OK] by the DLL lsass loads' (LineOf $o 'VaultSvc')
  # The old check's guard, kept: the ImagePath of services every runner has
  # (env variables, \SystemRoot\, svchost lines) must never read as absent.
  $absentWk = @(foreach ($wk in 'WinDefend', 'EventLog', 'Schedule', 'BITS', 'Dhcp', 'Dnscache') { $l = LineOf $o $wk; if ($l -eq '' -or $l -match 'not on disk') { "${wk}: $l" } })
  Expect ($absentWk.Count -eq 0) 'well-known Windows services are found and graded, never read as not on disk' ($absentWk -join "`n")
  foreach ($fcw in @(@('KPSSVC', 'not used'), @('WEPHOSTSVC', 'not used'), @('MSiSCSI', 'customScript.cmd'))) {
    $fl = FcLineOf $o $fcw[0]
    if ($o -notmatch ("(?m)^\[\w+\] Service '" + [regex]::Escape($fcw[0]) + "'")) { Skip ("Windows' own failure command on {0} is [OK]" -f $fcw[0]) 'that service is not on this runner'; continue }
    Expect ($fl -match ("^\[OK\] Service '" + [regex]::Escape($fcw[0]) + "' failure command is Windows' own text \(" + [regex]::Escape($fcw[1]) + "\), and none of its failure actions runs it")) ("Windows' own failure command on {0} ({1}, measured: no failure action runs it) is [OK]" -f $fcw[0], $fcw[1]) $fl
  }
  Expect ((LineOf $o 'SamSs') -match "^\[OK\] Service 'SamSs': .*lsass\.exe") 'SamSs (lsass with no ServiceDll) is [OK] by its line' (LineOf $o 'SamSs')
  Expect ($o -match '(?m)^\[INFO\] Services: [1-9]\d\d+ service\(s\) graded; [1-9]\d+ driver\(s\) left to the driver audit, \d+ per-user instance\(s\) graded under their template, \d+ key\(s\) holding no service; \d+ failure command\(s\) graded, \d+ of them Windows'' own text that no failure action runs, \d+ listed\.') 'the closing line graded the runner''s services and counts drivers, per-user instances, keys with no service and failure commands' (($o -split "`r?`n" | Where-Object { $_ -match '^\[\w+\] Services:' }) -join "`n")
  $stray = @($o -split "`r?`n" | Where-Object { $_ -and $_ -notmatch '^(\[(OK|INFO|WARNING|CRITICAL|DEFERRED - ADMIN REQUIRED)\] |--- \[T1543\.|  )' })
  Expect ($stray.Count -eq 0) 'every line the tool printed is a tagged line, a section header or an indented note' ($stray -join "`n")

  # ---- the same services through a 32-bit PowerShell ----
  $ps32 = Join-Path $env:SystemRoot 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'
  if ([Environment]::Is64BitProcess -and (Test-Path -LiteralPath $ps32 -PathType Leaf)) {
    $md32 = Join-Path $scr 'm32'; New-Item -ItemType Directory -Path $md32 -Force | Out-Null
    $out32 = Join-Path $scr 'out32.txt'; $err32 = Join-Path $scr 'err32.txt'
    $tool = (Resolve-Path -LiteralPath '.\tools\boot_activesetup_check.ps1').Path
    $null = Start-Process -FilePath $ps32 -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $tool + '"'), '-Part', 'Service', '-MarkerDir', ('"' + $md32 + '"')) -RedirectStandardOutput $out32 -RedirectStandardError $err32 -PassThru -NoNewWindow -Wait
    $o32 = ''; $e32 = ''
    try { $o32 = [IO.File]::ReadAllText($out32) } catch {}
    try { $e32 = [IO.File]::ReadAllText($err32) } catch {}
    Expect ($e32.Trim().Length -eq 0) 'the 32-bit run wrote nothing to the error stream' $e32
    $l64 = @($o -split "`r?`n" | Where-Object { $_ -match '^\[(OK|INFO|WARNING|CRITICAL)\] ' })
    $l32 = @($o32 -split "`r?`n" | Where-Object { $_ -match '^\[(OK|INFO|WARNING|CRITICAL)\] ' })
    $diff = @(Compare-Object -ReferenceObject $l64 -DifferenceObject $l32 -CaseSensitive | ForEach-Object { $_.SideIndicator + ' ' + $_.InputObject })
    if ($diff.Count) { Write-Host '---- MEASURED: the lines a 32-bit PowerShell graded differently ----'; $diff | ForEach-Object { Write-Host $_ } }
    Expect ($diff.Count -eq 0 -and $l32.Count -gt 0) 'a 32-bit PowerShell grades the same services to the same lines (the Services key through its 64-bit view, System32 through Sysnative)' ($diff -join "`n")
  } else { Skip 'a 32-bit PowerShell grades the same services to the same lines' 'this step is not running in a 64-bit PowerShell, or there is no 32-bit one' }

  # ---- planted files ----
  New-Item -ItemType Directory -Path $pd -Force | Out-Null
  Set-Content -LiteralPath (Join-Path $pd 'agent.exe') -Value 'not a signed file' -Encoding ASCII
  Set-Content -LiteralPath (Join-Path $pd 'x.dll') -Value 'not a signed file' -Encoding ASCII
  $locked = Join-Path $pd 'locked.exe'
  Copy-Item -LiteralPath (Join-Path $sys32 'spoolsv.exe') -Destination $locked -Force
  Deny-File $locked
  $haveChrome = Test-Path -LiteralPath $chrome -PathType Leaf
  $absentPf = Join-Path $env:ProgramFiles ("dz_ci_svc_absent_{0}\updater.exe" -f $PID)

  # ---- what must NOT be raised ----
  $bs = "$lm\B\Services"; $bg = "$lm\B\Svchost"
  Put-Svc $bs 'b_spool' '%SystemRoot%\System32\spoolsv.exe' -Start 2
  # One extra NUL at the end hides nothing: read as its text alone.
  Put-Svc $bs 'b_spool_nul' ('%SystemRoot%\System32\spoolsv.exe' + [string][char]0 + [string][char]0) -Start 2
  Put-Svc $bs 'b_appinfo' '%SystemRoot%\system32\svchost.exe -k dzcigrp -p' -Type 32 -Dll '%SystemRoot%\System32\appinfo.dll'
  Put-Svc $bs 'b_dosvc' '%SystemRoot%\System32\svchost.exe -k dzcigrp -p' -Type 32 -Dll '%SystemRoot%\system32\dosvc.dll' -DllOnKey
  Put-Svc $bs 'b_vault' '%SystemRoot%\system32\lsass.exe' -Type 32 -Dll (Join-Path $sys32 'vaultsvc.dll') -DllKind String
  Put-Svc $bs 'b_stale' ('"' + $absentPf + '" --svc')
  Put-Svc $bs 'b_driver' '\SystemRoot\System32\drivers\dz_ci_absent.sys' -Type 1
  # A per-user service template and its instance, as Windows writes them
  # (measured: the instance carries the template's line expanded, no DLL).
  Put-Svc $bs 'b_tmpl' '%SystemRoot%\system32\svchost.exe -k dzcigrp -p' -Type 96 -Dll '%SystemRoot%\System32\appinfo.dll'
  Put-Svc $bs 'b_tmpl_bb7bf' ($env:SystemRoot + '\system32\svchost.exe -k dzcigrp -p') -Type 224
  Put-Svc $bs 'b_notype' $null -NoType
  # Windows' own failure commands, as stored: three action shapes, none of
  # which runs the command.
  Put-Svc $bs 'MSiSCSI' '%SystemRoot%\System32\spoolsv.exe'; Put-Fc $bs 'MSiSCSI' $faStock 'customScript.cmd'
  Put-Svc $bs 'KPSSVC' '%SystemRoot%\System32\spoolsv.exe'; Put-Fc $bs 'KPSSVC' $faStock 'not used'
  Put-Svc $bs 'WEPHOSTSVC' '%SystemRoot%\System32\spoolsv.exe'; Put-Fc $bs 'WEPHOSTSVC' $faOddOffset 'not used'
  # A Windows program the services table does not hold (the owner's rule:
  # listed, not cleared, until a real PC's Section 7 is pinned).
  Put-Svc $bs 'b_winprog' '%SystemRoot%\System32\SecurityHealthSystray.exe'
  if ($haveChrome) { Put-Svc $bs 'b_vendor' ('"' + $chrome + '" --no-startup-window') }
  else { Skip 'a signed vendor handed a plain switch is [INFO]' 'Chrome is not on this runner' }
  Put-Groups $bg @{ dzcigrp = @('b_appinfo', 'b_dosvc', 'b_tmpl') }
  Clear-M
  $swb = [Diagnostics.Stopwatch]::StartNew()
  # (A machine search path of administrators' folders only, pinned: the
  # runner's own holds tool folders. The other answer is pinned below.)
  $safePath = "$env:SystemRoot\system32;$env:SystemRoot;$env:SystemRoot\System32\Wbem"
  # A machine variable that only ends in NULs (and a space): it hides
  # nothing, so the benign run must stay silent about it. (Removed right
  # after this run, and in the finally below.)
  $nek = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true)
  $nek.SetValue('DZ_CI_NULT', ($env:SystemRoot + [string][char]0 + [string][char]0 + ' '), [Microsoft.Win32.RegistryValueKind]::String)
  $script:nulEnvSet = $true
  $ntBack = [string]$nek.GetValue('DZ_CI_NULT'); $nek.Close()
  Write-Host ("MEASURED: DZ_CI_NULT (two NULs and a space written) reads back as {0} character(s), NUL at {1}" -f $ntBack.Length, $ntBack.IndexOf([char]0))
  Expect ($ntBack.IndexOf([char]0) -ge 0) 'the benign trailing-NUL machine variable still holds a NUL when read back (else the case tests nothing)' $ntBack.Length
  $o = Run-Tool @{ MarkerDir = $md; CiServicesKey = $bs; CiSvchostKey = $bg; CiMachinePath = $safePath }
  $nek = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true); $nek.DeleteValue('DZ_CI_NULT', $false); $nek.Close()
  Expect ($o -cnotmatch "Machine environment value 'DZ_CI_NULT'" -and -not (Has 'cmdline_svc_env')) 'a machine variable that only ends in NULs is not said, and raises no row' (($o -split "`r?`n" | Where-Object { $_ -match 'DZ_CI_NULT' }) -join "`n")
  $swb.Stop()
  Write-Host ("---- the benign plants, as graded ({0:N1} s) ----" -f $swb.Elapsed.TotalSeconds); Write-Host $o
  Expect ($script:toolErrors.Count -eq 0) 'the benign run wrote nothing to the error stream' (($script:toolErrors | ForEach-Object { [string]$_ }) -join "`n")
  Expect (-not (Has 'cmdline_svc') -and -not (Has 'cmdline_svc_gap') -and (Has 'cmdline_svc_done')) 'the benign plants raise nothing and the run writes its done marker' $o
  Expect ((LineOf $o 'b_spool') -match '^\[OK\] .*spoolsv\.exe \(signed by Microsoft Windows\)') 'spoolsv as Windows writes it is [OK]' (LineOf $o 'b_spool')
  $bsn = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey((($bs -replace '^HKLM:\\', '') + '\b_spool_nul'))
  $bsv = [string]$bsn.GetValue('ImagePath', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); $bsn.Close()
  Write-Host ("MEASURED: b_spool_nul's ImagePath (two extra NULs written) reads back as {0} character(s), NUL at {1}" -f $bsv.Length, $bsv.IndexOf([char]0))
  Expect ($bsv.IndexOf([char]0) -ge 0) 'the benign trailing-NUL ImagePath still holds a NUL when read back (else the case tests nothing)' $bsv.Length
  Expect ((LineOf $o 'b_spool_nul') -match '^\[OK\] .*spoolsv\.exe \(signed by Microsoft Windows\)' -and (LineOf $o 'b_spool_nul') -cnotmatch 'holds a NUL') 'spoolsv with extra NULs at the end of its ImagePath is [OK]' (LineOf $o 'b_spool_nul')
  Expect ((LineOf $o 'b_appinfo') -match '^\[OK\] .*appinfo\.dll \(signed by Microsoft Windows\), loaded by svchost\.exe -k dzcigrp') 'a svchost service its group lists, with Windows'' own DLL under Parameters, is [OK]' (LineOf $o 'b_appinfo')
  Expect ((LineOf $o 'b_dosvc') -match '^\[OK\] .*dosvc\.dll .*loaded by svchost\.exe -k dzcigrp') 'a ServiceDll on the service key itself (DoSvc''s shape) is read and [OK]' (LineOf $o 'b_dosvc')
  Expect ((LineOf $o 'b_vault') -match '^\[OK\] .*vaultsvc\.dll .*loaded by lsass\.exe') 'lsass told to load Windows'' vaultsvc.dll (a plain-text value, as measured) is [OK]' (LineOf $o 'b_vault')
  Expect ((LineOf $o 'b_stale') -match "^\[INFO\] Service 'b_stale' names .*which is not on disk -- a stale entry") 'a service whose program is gone from under Program Files is a stale [INFO] (the benign corpus'' [svc-stale-versioned-updater])' (LineOf $o 'b_stale')
  Expect ((LineOf $o 'b_winprog') -match "^\[INFO\] Service 'b_winprog' runs .*a Windows program built under its own name, in System32, that this check has no record of as a service") 'a Windows program not on the services table, handed nothing, is listed while the machine''s search path holds only administrators'' folders (the benign corpus'' [svc-windows-not-on-record])' (LineOf $o 'b_winprog')
  $o2 = Run-Tool @{ MarkerDir = $md; CiServicesKey = $bs; CiSvchostKey = $bg; CiMachinePath = ($safePath + ';C:\dz_ci_writable_path') }
  Expect ((LineOf $o2 'b_winprog') -match "^\[WARNING\] Service 'b_winprog' runs .*a Microsoft program this check knows no service use for.*It would be listed as a Windows program, but the machine's search path holds a folder a standard user may be able to write to \(C:\\dz_ci_writable_path\)") 'with a folder directly under C:\ on the machine''s search path, the same program is named, not listed, and the line names the folder (the benign corpus'' [svc-windows-search-path-writable])' (LineOf $o2 'b_winprog')
  Expect ($o2 -match "(?m)^\[INFO\] Services: the machine's search path holds a folder a standard user may be able to write to \(C:\\dz_ci_writable_path\)") 'and the report names that folder' (($o2 -split "`r?`n" | Where-Object { $_ -match 'search path' }) -join "`n")
  Write-Host ("MEASURED: the runner's own machine search path -- {0}" -f (@($script:realRunPathNote) -join ' '))
  if ($haveChrome) { Expect ((LineOf $o 'b_vendor') -match "^\[INFO\] Service 'b_vendor' runs .*another vendor's program handed nothing but plain switches") 'a signed vendor handed a plain switch is [INFO] (the benign corpus'' [svc-signer-not-on-allowlist])' (LineOf $o 'b_vendor') }
  foreach ($fcb in 'MSiSCSI', 'KPSSVC', 'WEPHOSTSVC') { Expect ((FcLineOf $o $fcb) -match "^\[OK\] Service '$fcb' failure command is Windows' own text") ("Windows' own failure command on {0}, read from a real FailureActions value that runs no command, is [OK]" -f $fcb) (FcLineOf $o $fcb) }
  Expect ((LineOf $o 'b_driver') -eq '' -and (LineOf $o 'b_notype') -eq '') 'a driver and a key with no Type are not graded' ((LineOf $o 'b_driver') + (LineOf $o 'b_notype'))
  Expect ($o -match '(?m)^\[OK\] Services: \d+ service\(s\) graded, none raised -- .*; 1 driver\(s\) left to the driver audit, 1 per-user instance\(s\) graded under their template, 1 key\(s\) holding no service; 3 failure command\(s\) graded, 3 of them Windows'' own text that no failure action runs, 0 listed\.') 'the benign run ends with its closing line, counting the driver, the per-user instance and the key with no service' (($o -split "`r?`n" | Where-Object { $_ -match '^\[\w+\] Services:' }) -join "`n")

  # ---- what must be raised ----
  $ms = "$lm\M\Services"; $mg = "$lm\M\Svchost"
  Put-Svc $ms 'm_cmd' '%SystemRoot%\System32\cmd.exe /c echo dz_ci' -Start 4
  Put-Svc $ms 'm_enc' 'powershell.exe -w hidden -enc ZQBjAGgAbwA='
  Put-Svc $ms 'm_public' 'C:\Users\Public\dz_ci_svc_absent.exe'
  Put-Svc $ms 'm_unsigned' ('"' + (Join-Path $pd 'agent.exe') + '"')
  Put-Svc $ms 'm_unc' '"\\192.0.2.1\share\svc.exe"'
  Put-Svc $ms 'm_dword' 1 -Kind DWord
  Put-Svc $ms 'm_regsz_var' '%windir%\system32\spoolsv.exe' -Kind String
  Put-Svc $ms 'm_stale_writable' ('"' + (Join-Path $pd 'gone\updater.exe') + '" --svc')
  Put-Svc $ms 'm_unread' ('"' + $locked + '"')
  if ($haveChrome) { Put-Svc $ms 'm_vendor_path' ('"' + $chrome + '" ' + (Join-Path $pd 'page.html')) }
  Put-Svc $ms 'm_dll_public' '%SystemRoot%\system32\svchost.exe -k dzcigrp -p' -Type 32 -Dll 'C:\Users\Public\dz_ci.dll'
  Put-Svc $ms 'm_dll_unsigned' '%SystemRoot%\system32\svchost.exe -k dzcigrp -p' -Type 32 -Dll (Join-Path $pd 'x.dll')
  Put-Svc $ms 'm_grp_unknown' '%SystemRoot%\system32\svchost.exe -k dzNoSuchGroup -p' -Type 32 -Dll '%SystemRoot%\System32\appinfo.dll'
  Put-Svc $ms 'm_notlisted' '%SystemRoot%\system32\svchost.exe -k dzcigrp -p' -Type 32 -Dll '%SystemRoot%\System32\appinfo.dll'
  Put-Svc $ms 'm_svchost_extra' '%SystemRoot%\system32\svchost.exe -k dzcigrp -x' -Type 32 -Dll '%SystemRoot%\System32\appinfo.dll'
  Put-Svc $ms 'm_lsass_dll' '%SystemRoot%\system32\lsass.exe' -Type 32 -Dll (Join-Path $pd 'x.dll')
  # A ServiceDll on a share: named, and never opened -- not by the grade, and
  # not by the when-line printed under a raised row.
  Put-Svc $ms 'm_dll_unc' '%SystemRoot%\system32\svchost.exe -k dzcigrp -p' -Type 32 -Dll '\\192.0.2.1\share\dz.dll'
  # A per-user instance carrying a DLL of its own: graded, never counted.
  Put-Svc $ms 'm_tmpl' '%SystemRoot%\system32\svchost.exe -k dzcigrp -p' -Type 96 -Dll '%SystemRoot%\System32\appinfo.dll'
  Put-Svc $ms 'm_tmpl_dz1' ($env:SystemRoot + '\system32\svchost.exe -k dzcigrp -p') -Type 224 -Dll (Join-Path $pd 'x.dll')
  # A variable only this process's environment defines (a user's own
  # variable is the same thing): Windows starts services with the machine's.
  $env:DZ_CI_USERVAR = $sys32
  Put-Svc $ms 'm_uservar' '%DZ_CI_USERVAR%\spoolsv.exe'
  Put-Svc $ms 'm_winprog_args' ('%SystemRoot%\System32\SecurityHealthSystray.exe ' + (Join-Path $pd 'x.cfg'))
  # Failure commands: run by a failure action, and the same text run by none.
  Put-Svc $ms 'm_fc_public' '%SystemRoot%\System32\spoolsv.exe'; Put-Fc $ms 'm_fc_public' $faRun 'C:\Users\Public\dz_ci_fc_absent.exe'
  Put-Svc $ms 'm_fc_armed' '%SystemRoot%\System32\spoolsv.exe'; Put-Fc $ms 'm_fc_armed' $faRun ('"' + (Join-Path $pd 'agent.exe') + '"')
  Put-Svc $ms 'm_fc_dormant' '%SystemRoot%\System32\spoolsv.exe'; Put-Fc $ms 'm_fc_dormant' $faStock 'C:\Users\Public\dz_ci_fc_absent.exe'
  # Windows' own text under failure actions that cannot be read (too short).
  Put-Svc $ms 'KPSSVC' '%SystemRoot%\System32\spoolsv.exe'; Put-Fc $ms 'KPSSVC' '0000000000000000' 'not used'
  # ... too few actions for the count it gives, kind 4 off Schedule, and a kind
  # too large for an [int] (the reader must not lose the service over it).
  Put-Svc $ms 'WEPHOSTSVC' '%SystemRoot%\System32\spoolsv.exe'; Put-Fc $ms 'WEPHOSTSVC' $faCount 'not used'
  Put-Svc $ms 'MSiSCSI' '%SystemRoot%\System32\spoolsv.exe'; Put-Fc $ms 'MSiSCSI' $faKind4 'customScript.cmd'
  # Schedule's own action shape (kind 4 first) runs no command, so a staging
  # command under it is the unarmed WARNING, not CRITICAL.
  Put-Svc $ms 'Schedule' '%SystemRoot%\System32\spoolsv.exe'; Put-Fc $ms 'Schedule' $faSched 'C:\Users\Public\dz_ci_fc_absent.exe'
  # A driver's key is left to the driver audit, but its failure command is not.
  Put-Svc $ms 'm_fc_drv' '\SystemRoot\System32\drivers\dz_ci_absent.sys' -Type 1; Put-Fc $ms 'm_fc_drv' $faRun 'C:\Users\Public\dz_ci_fc_absent.exe'
  # A NUL: the service manager reads the value only up to it (measured by
  # the probe step), so what is before it is graded and what follows named.
  # A machine variable holding a NUL: an environment block holds a value only
  # up to its first NUL, so %DZ_CI_NULV% is cmd.exe and the line runs the
  # staging program through it. (Removed in the finally below.)
  $nulEnvKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
  $nek = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($nulEnvKey, $true)
  $nek.SetValue('DZ_CI_NULV', ((Join-Path $env:SystemRoot 'System32\cmd.exe') + [string][char]0 + 'x'), [Microsoft.Win32.RegistryValueKind]::String); $nek.Close()
  $script:nulEnvSet = $true
  Put-Svc $ms 'm_nul_env' '%DZ_CI_NULV% /c C:\Users\Public\dz_ci_p.exe'
  Put-Svc $ms 'm_nul_img' ('C:\Users\Public\dz_ci_svc_absent.exe' + [string][char]0 + '%SystemRoot%\System32\spoolsv.exe')
  Put-Svc $ms 'm_nul_fc' '%SystemRoot%\System32\spoolsv.exe'; Put-Fc $ms 'm_nul_fc' $faRun ('C:\Users\Public\dz_ci_fc_absent.exe' + [string][char]0 + 'not used')
  Put-Svc $ms 'm_fc_high' '%SystemRoot%\System32\spoolsv.exe'; Put-Fc $ms 'm_fc_high' $faHigh 'C:\Users\Public\dz_ci_fc_absent.exe'
  Put-Groups $mg @{ dzcigrp = @('m_dll_public', 'm_dll_unsigned', 'm_svchost_extra', 'm_dll_unc', 'm_tmpl') }
  Clear-M
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $o = Run-Tool @{ MarkerDir = $md; CiServicesKey = $ms; CiSvchostKey = $mg }
  $nek = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true); $nek.DeleteValue('DZ_CI_NULV', $false); $nek.Close()
  $sw.Stop()
  Write-Host ("---- the malign plants, as graded ({0:N1} s) ----" -f $sw.Elapsed.TotalSeconds); Write-Host $o
  Expect ($script:toolErrors.Count -eq 0) 'the malign run wrote nothing to the error stream' (($script:toolErrors | ForEach-Object { [string]$_ }) -join "`n")
  Expect ((Sev 'cmdline_svc') -eq 'CRITICAL') "the malign plants raise a CRITICAL marker (got $(Sev 'cmdline_svc'))"
  Expect (Has 'cmdline_svc_done') 'the malign run wrote its done marker'
  Expect ($o -notmatch '(?m)^\[OK\] Services:') 'no all-clear is said over raised services' $o
  $cases = @(
      @('m_cmd', 'WARNING|CRITICAL', 'cmd /c as a service'),
      @('m_enc', 'CRITICAL', 'encoded PowerShell'),
      @('m_public', 'CRITICAL', 'a program in C:\Users\Public'),
      @('m_unsigned', 'WARNING|CRITICAL', 'an unsigned program in ProgramData'),
      @('m_unc', 'WARNING', 'a program on a network path (named, not opened)'),
      @('m_dword', 'WARNING', 'an ImagePath that is not text'),
      @('m_regsz_var', 'WARNING', 'a plain-text ImagePath (REG_SZ) holding a %variable%'),
      @('m_stale_writable', 'WARNING', 'a missing program in a folder a standard user may write to'),
      @('m_unread', 'WARNING', 'a program this account may not read'),
      @('m_dll_public', 'CRITICAL', 'svchost loading a DLL from C:\Users\Public'),
      @('m_dll_unsigned', 'WARNING|CRITICAL', 'svchost loading an unsigned DLL'),
      @('m_grp_unknown', 'WARNING', 'a svchost group Windows does not define'),
      @('m_notlisted', 'WARNING', 'a service its svchost group does not list'),
      @('m_svchost_extra', 'WARNING|CRITICAL', 'svchost handed another argument'),
      @('m_lsass_dll', 'WARNING|CRITICAL', 'lsass told to load an unsigned DLL'),
      @('m_dll_unc', 'WARNING', 'svchost told to load a DLL from a share (named, not opened)'),
      @('m_tmpl_dz1', 'WARNING|CRITICAL', 'a per-user instance carrying a DLL of its own'),
      @('m_uservar', 'WARNING', 'a variable only the auditing account defines'),
      @('m_winprog_args', 'WARNING', 'a Windows program not on the table, handed a path'))
  if ($haveChrome) { $cases += ,@('m_vendor_path', 'WARNING', 'a signed vendor handed a path') }
  $fl = FcLineOf $o 'm_fc_public'
  Expect ($fl -match "^\[CRITICAL\] Service 'm_fc_public' failure command runs ") 'a failure action that runs a program in C:\Users\Public is CRITICAL' $fl
  $fl = FcLineOf $o 'm_fc_armed'
  Expect ($fl -match "^\[(WARNING|CRITICAL)\] Service 'm_fc_armed' failure command ") 'a failure action that runs an unsigned program is raised' $fl
  $fl = FcLineOf $o 'm_fc_dormant'
  Expect ($fl -match "^\[WARNING\] Service 'm_fc_dormant' failure command \(no failure action runs it today\) ") 'the same staging command that no failure action runs is a WARNING that says so' $fl
  $fl = FcLineOf $o 'KPSSVC'
  Expect ($fl -match "^\[(WARNING|CRITICAL)\] Service 'KPSSVC' failure command .*Its failure actions could not be read \(it is shorter than the block Windows writes") 'Windows'' own text under failure actions too short to read is graded as run, and says so' $fl
  $fl = FcLineOf $o 'WEPHOSTSVC'
  Expect ($fl -match "^\[(WARNING|CRITICAL)\] Service 'WEPHOSTSVC' failure command .*Its failure actions could not be read \(it says it holds 200 action") 'Windows'' own text under a failure-action count the value does not hold is graded as run, and says so' $fl
  $fl = FcLineOf $o 'MSiSCSI'
  Expect ($fl -match "^\[(WARNING|CRITICAL)\] Service 'MSiSCSI' failure command .*of a kind Windows does not document \(4\)") 'action kind 4 on a service other than Schedule is graded as run, and says so' $fl
  $fl = FcLineOf $o 'Schedule'
  Expect ($fl -match "^\[WARNING\] Service 'Schedule' failure command \(no failure action runs it today\) ") 'Schedule''s own first action (kind 4, as measured) does not run its failure command' $fl
  $fl = FcLineOf $o 'm_fc_drv'
  Expect ($fl -match "^\[CRITICAL\] Service 'm_fc_drv' failure command ") 'a driver key''s failure command is graded (only the driver itself is left to the driver audit)' $fl
  $envLine = @($o -split "`r?`n" | Where-Object { $_ -cmatch "Machine environment value 'DZ_CI_NULV'" })
  Expect ($envLine.Count -eq 1 -and $envLine[0] -cmatch "^\[WARNING\] Machine environment value 'DZ_CI_NULV' \(HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment\) holds a NUL character, where Windows stops reading it: the 1 character\(s\) of text after it are hidden .*\(x\)\. What a service's line is filled in with: .*\\cmd\.exe -- ") 'a machine variable hiding text after a NUL is said once, as a WARNING that shows what it hides' ($envLine -join "`n")
  Expect ((Sev 'cmdline_svc_env') -eq 'WARNING') "and it is raised as its own row, through its own marker (got $(Sev 'cmdline_svc_env'))"
  Expect ((LineOf $o 'm_nul_env') -match "^\[CRITICAL\] Service 'm_nul_env' " -and (LineOf $o 'm_nul_env') -cnotmatch 'holds a NUL') 'a machine variable with a NUL inside is filled in up to the NUL: cmd.exe told to run a staging program is CRITICAL' (LineOf $o 'm_nul_env')
  Expect ((LineOf $o 'm_nul_img') -match "^\[CRITICAL\] Service 'm_nul_img' holds a NUL character, where Windows stops reading it: .*spoolsv\.exe.*What Windows reads: .*dz_ci_svc_absent\.exe") 'an ImagePath with a staging program before a NUL is CRITICAL, and what is hidden after it is named' (LineOf $o 'm_nul_img')
  $fl = FcLineOf $o 'm_nul_fc'
  Expect ($fl -match "^\[CRITICAL\] Service 'm_nul_fc' failure command holds a NUL character.*\(not used\)\. What Windows reads: .*dz_ci_fc_absent\.exe") 'a failure command with a staging program before a NUL is CRITICAL, and what is hidden after it is named' $fl
  $fl = FcLineOf $o 'm_fc_high'
  Expect ($fl -match "^\[CRITICAL\] Service 'm_fc_high' failure command .*does not document \(2147483651\)") 'an action kind too large for an [int] is read, graded as run, and the staging program it would run is CRITICAL' $fl
  foreach ($c in $cases) {
    $l = LineOf $o $c[0]
    Expect ($l -match ('^\[(' + $c[1] + ')\] Service ''' + [regex]::Escape($c[0]) + '''')) ("{0} is raised ({1})" -f $c[2], $c[1]) $l
  }
  Expect ((LineOf $o 'm_cmd') -match 'disabled now') 'a disabled hostile service is raised and says it is disabled' (LineOf $o 'm_cmd')
  Expect ((LineOf $o 'm_dword') -match 'not as text') 'the DWord ImagePath is named as not text' (LineOf $o 'm_dword')
  Expect ((LineOf $o 'm_stale_writable') -match 'which is not on disk') 'the missing program''s line reads as the stale twin''s, raised (the benign corpus'' [svc-unquoted-signed] signature)' (LineOf $o 'm_stale_writable')
  Expect ((LineOf $o 'm_unread') -match '(whose file could not be read|its signature could not be verified)') 'the unreadable program reads as the benign corpus'' [svc-binary-unreadable]' (LineOf $o 'm_unread')
  Expect ((LineOf $o 'm_grp_unknown') -match 'a group Windows does not define') 'the undefined group is named' (LineOf $o 'm_grp_unknown')
  Expect ((LineOf $o 'm_notlisted') -match 'does not include it') 'the group that does not list the service is named' (LineOf $o 'm_notlisted')
  Expect ((LineOf $o 'm_lsass_dll') -match 'lsass\.exe') 'the lsass line names lsass as the host' (LineOf $o 'm_lsass_dll')
  Expect ((LineOf $o 'm_uservar') -match "variable the machine's environment does not define") 'a variable only this account defines is named as one the machine does not, never filled in from this account' (LineOf $o 'm_uservar')
  Expect ((LineOf $o 'm_tmpl') -match "^\[OK\] Service 'm_tmpl'") 'the template itself is [OK]' (LineOf $o 'm_tmpl')
  if ($haveChrome) { Expect ((LineOf $o 'm_vendor_path') -match "^\[WARNING\] Service 'm_vendor_path' hands \S+ \(signed by [^)]+\) something this check cannot account for \(") 'a signed vendor handed a path reads as the benign corpus'' [svc-vendor-arguments]' (LineOf $o 'm_vendor_path') }
  # One SMB attempt to an address nothing answers waits about 20 s; the two
  # network plants would add that at least once if either were opened.
  Expect ($sw.Elapsed.TotalSeconds -lt ($swb.Elapsed.TotalSeconds + 15)) ("the run that names two network paths took {0:N1} s against the benign run's {1:N1} s (opening \\192.0.2.1 would wait on SMB)" -f $sw.Elapsed.TotalSeconds, $swb.Elapsed.TotalSeconds)
  Expect ((LineOf $o 'm_tmpl_dz1') -match 'not validly signed') 'the instance''s own DLL is what was graded (not the group rule)' (LineOf $o 'm_tmpl_dz1')
  Expect ((LineOf $o 'm_dll_unc') -match 'not a plain file on a local fixed drive') 'the share DLL is named as not opened' (LineOf $o 'm_dll_unc')
  Expect ($o -match 'timestomping') 'the raised services carry the when-line caveat' $o

  # ---- the MSIX block-map reader, against a package Windows installed ----
  # Test-BlockMapFile, lifted from the tool's syntax tree, on a copy of a
  # real package's block map and one of its files: the copy matches, the
  # copy with one byte changed does not, and a file the map does not list
  # is not listed. Nothing under WindowsApps is changed.
  $tAst = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path -LiteralPath '.\tools\boot_activesetup_check.ps1').Path, [ref]$null, [ref]$null)
  # (With the chain check it calls, and what that needs: the same text the
  # audit runs.)
  foreach ($fnName in 'Get-OneLine', 'Get-AsciiFold', 'Test-InList', 'Test-ChainStatusOk', 'Test-PinnedEnd', 'Get-StatusText', 'Get-PinnedRoots', 'Get-ImprintHasher', 'Test-PackageChain', 'Test-BlockMapFile') {
    $fnAst = $tAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $fnName }, $false)
    . ([scriptblock]::Create($fnAst.Extent.Text))
  }
  foreach ($vn in '$script:DzChainSource', '$script:MsRootThumbs', '$script:FoldEval') {
    $srcAst = $tAst.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -ceq $vn }, $false)
    . ([scriptblock]::Create($srcAst.Extent.Text))
  }
  $script:MaxBlockMapBytes = 268435456
  $pkgPick = $null
  $allPk = @(Get-AppxPackage -AllUsers -EA SilentlyContinue)
  # Every package with a signature file: its signer, read as a name, is its
  # publisher (else every Store service would read WARNING).
  Add-Type -AssemblyName System.Security -EA SilentlyContinue
  $pubMiss = @(); $pubSeen = 0
  foreach ($pk in $allPk) {
    $sg = if ($pk.InstallLocation) { Join-Path $pk.InstallLocation 'AppxSignature.p7x' } else { '' }
    if (-not $sg -or -not (Test-Path -LiteralPath $sg -PathType Leaf)) { continue }
    try {
      $sb = [IO.File]::ReadAllBytes($sg); $body = New-Object byte[] ($sb.Length - 4); [Array]::Copy($sb, 4, $body, 0, $body.Length)
      $cms = New-Object System.Security.Cryptography.Pkcs.SignedCms; $cms.Decode($body); $c = $cms.SignerInfos[0].Certificate
      $pubSeen++
      $ok = [string]::Equals([string]$c.Subject, [string]$pk.Publisher, [StringComparison]::Ordinal)
      if (-not $ok) { try { $ok = [string]::Equals((New-Object System.Security.Cryptography.X509Certificates.X500DistinguishedName([string]$pk.Publisher)).Format($false), $c.SubjectName.Format($false), [StringComparison]::Ordinal) } catch { $ok = $false } }
      if (-not $ok) { $pubMiss += ("{0}: publisher '{1}', signer '{2}'" -f $pk.PackageFullName, $pk.Publisher, $c.Subject) }
    } catch { $pubMiss += ("{0}: the signature file could not be decoded ({1})" -f $pk.PackageFullName, $_.Exception.Message) }
  }
  Write-Host ("MEASURED: {0} package(s) with a signature file; signer and publisher compared as names" -f $pubSeen)
  if ($pubSeen) { Expect ($pubMiss.Count -eq 0) 'every installed package''s signature-file signer is its publisher, compared as names' ($pubMiss -join "`n") }
  Write-Host '---- MEASURED: installed packages by signature kind, and how many carry a signature file ----'
  $allPk | Group-Object { [string]$_.SignatureKind } | ForEach-Object {
    $kindName = $_.Name; $withSig = @($_.Group | Where-Object { $_.InstallLocation -and (Test-Path -LiteralPath (Join-Path $_.InstallLocation 'AppxSignature.p7x') -PathType Leaf) }).Count
    Write-Host ("  {0}: {1} package(s), {2} with AppxSignature.p7x" -f $kindName, $_.Count, $withSig)
  }
  foreach ($pk in $allPk) {
    $loc = [string]$pk.InstallLocation
    if (-not $loc -or -not (Test-Path -LiteralPath (Join-Path $loc 'AppxBlockMap.xml') -PathType Leaf) -or -not (Test-Path -LiteralPath (Join-Path $loc 'AppxSignature.p7x') -PathType Leaf)) { continue }
    try { [xml]$bx = Get-Content -LiteralPath (Join-Path $loc 'AppxBlockMap.xml') -Raw } catch { continue }
    foreach ($fe in @($bx.DocumentElement.ChildNodes)) {
      if ($fe.LocalName -cne 'File') { continue }
      $nm = [string]$fe.GetAttribute('Name'); $sz = [long]$fe.GetAttribute('Size')
      if ($sz -gt 70000 -and $sz -lt 4000000 -and (Test-Path -LiteralPath (Join-Path $loc $nm) -PathType Leaf)) { $pkgPick = @{ Loc = $loc; Rel = $nm; Full = [string]$pk.PackageFullName; Publisher = [string]$pk.Publisher; Kind = [string]$pk.SignatureKind }; break }
    }
    if ($pkgPick) { break }
  }
  if ($pkgPick) {
    Write-Host ("MEASURED: block map of {0}, file {1}" -f $pkgPick.Full, $pkgPick.Rel)
    $bmDir = Join-Path $scr 'bm'; $bmFile = Join-Path $bmDir $pkgPick.Rel
    New-Item -ItemType Directory -Path (Split-Path -Parent $bmFile) -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $pkgPick.Loc 'AppxBlockMap.xml') -Destination (Join-Path $bmDir 'AppxBlockMap.xml') -Force
    Copy-Item -LiteralPath (Join-Path $pkgPick.Loc $pkgPick.Rel) -Destination $bmFile -Force
    $v1 = Test-BlockMapFile (Join-Path $bmDir 'AppxBlockMap.xml') $pkgPick.Rel $bmFile
    Expect ($v1 -ceq 'match') "a package's own file matches its block map, block by block (got $v1)"
    # The block map against the package's own signature file (offline).
    Copy-Item -LiteralPath (Join-Path $pkgPick.Loc 'AppxSignature.p7x') -Destination (Join-Path $bmDir 'AppxSignature.p7x') -Force
    try {
      Add-Type -AssemblyName System.Security -EA SilentlyContinue
      $cms = $null; $pickRaw = $null
      $sb = [IO.File]::ReadAllBytes((Join-Path $bmDir 'AppxSignature.p7x')); $pickRaw = [byte[]]$sb[4..($sb.Length - 1)]; $cms = New-Object System.Security.Cryptography.Pkcs.SignedCms; $cms.Decode($pickRaw)
      Write-Host ("MEASURED: package kind {0}; publisher '{1}'; signature file signer '{2}'" -f $pkgPick.Kind, $pkgPick.Publisher, [string]$cms.SignerInfos[0].Certificate.Subject)
    } catch { Write-Host ("MEASURED: the signature file could not be decoded here: {0}" -f $_.Exception.Message) }
    $v4 = Test-BlockMapFile (Join-Path $bmDir 'AppxBlockMap.xml') $pkgPick.Rel $bmFile (Join-Path $bmDir 'AppxSignature.p7x') $pkgPick.Publisher
    Expect ($v4 -ceq 'match') "the package's block map is the one its own signature file vouches for, its signer chains offline to a root this machine trusts, and is the package's publisher (got $v4)"
    Expect ($null -ne $cms) 'the picked package''s signature file was decoded here'
    $pc = Test-PackageChain $cms $pickRaw
    Write-Host ("MEASURED: the picked package's chain -- ok={0} status={1} root={2} stamped={3} at={4}" -f $pc.Ok, $pc.Status, $pc.Root, $pc.Stamped, $pc.At)
    Expect ($pc.Ok) "a real package's signature file chains, offline, to a pinned Microsoft root as a code signer ($($pc.Why))"
    Expect (@($script:MsRootThumbs | Where-Object { [string]::Equals($_, [string]$pc.RootThumb, [StringComparison]::OrdinalIgnoreCase) }).Count -eq 1) "and its chain ends at a pinned thumbprint (ended at $($pc.RootThumb))"
    $v5 = Test-BlockMapFile (Join-Path $bmDir 'AppxBlockMap.xml') $pkgPick.Rel $bmFile (Join-Path $bmDir 'AppxSignature.p7x') 'CN=Not The Publisher'
    Expect ($v5 -ceq 'nosig') "a signer that is not the package's publisher is refused (got $v5)"
    Add-Content -LiteralPath (Join-Path $bmDir 'AppxBlockMap.xml') -Value ' ' -Encoding ASCII
    $v6 = Test-BlockMapFile (Join-Path $bmDir 'AppxBlockMap.xml') $pkgPick.Rel $bmFile (Join-Path $bmDir 'AppxSignature.p7x') $pkgPick.Publisher
    Expect ($v6 -ceq 'nosig') "a block map changed after signing is refused (got $v6)"
    Copy-Item -LiteralPath (Join-Path $pkgPick.Loc 'AppxBlockMap.xml') -Destination (Join-Path $bmDir 'AppxBlockMap.xml') -Force
    $bytes = [IO.File]::ReadAllBytes($bmFile); $bytes[66000] = [byte](($bytes[66000] + 1) % 256); [IO.File]::WriteAllBytes($bmFile, $bytes)
    $v2 = Test-BlockMapFile (Join-Path $bmDir 'AppxBlockMap.xml') $pkgPick.Rel $bmFile
    Expect ($v2 -ceq 'nomatch') "the same file with one byte changed in its second block does not match (got $v2)"
    $v3 = Test-BlockMapFile (Join-Path $bmDir 'AppxBlockMap.xml') 'dz_ci_not_in_the_package.exe' $bmFile
    Expect ($v3 -ceq 'notlisted') "a file the block map does not list is not listed (got $v3)"
  } else { Skip 'the MSIX block-map reader against a real package' 'no installed package with a block map, a signature file and a file of 70 KB to 4 MB was found on this runner' }

  # ---- a forged signature file: a certificate that merely NAMES the publisher ----
  # Made in memory (no certificate store is touched): self-signed, its
  # subject Microsoft's own publisher name. The chain must be refused, so a
  # block map re-signed this way never reads as the package's.
  $forged = $null
  Add-Type -AssemblyName System.Security -EA SilentlyContinue
  # .NET Framework's CMS signer cannot reach the key of a certificate made
  # in memory ("Keyset does not exist"); a PFX round trip gives it one it
  # can. Not persisted: the key goes with the object.
  function DzSignable($Cert) {
    $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
    return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, 'dz'), 'dz', $flags)
  }
  try {
    $rsaKey = [System.Security.Cryptography.RSA]::Create(2048)
    $req = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest('CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US', $rsaKey, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $forgedCert = DzSignable ($req.CreateSelfSigned((Get-Date).AddDays(-1), (Get-Date).AddDays(30)))
    $ci = New-Object System.Security.Cryptography.Pkcs.ContentInfo(, [byte[]](0x41, 0x50, 0x50, 0x58))
    $forged = New-Object System.Security.Cryptography.Pkcs.SignedCms($ci)
    $fsigner = New-Object System.Security.Cryptography.Pkcs.CmsSigner($forgedCert)
    $fsigner.IncludeOption = [System.Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly
    $forged.ComputeSignature($fsigner)
  } catch { $forged = $null; Write-Host ("MEASURED: a forged signature could not be made here: {0}" -f $_.Exception.Message) }
  if ($forged) {
    $fc = Test-PackageChain $forged $forged.Encode()
    Write-Host ("MEASURED: the forged signature's chain -- ok={0} status={1} why={2}" -f $fc.Ok, $fc.Status, $fc.Why)
    Expect (-not $fc.Ok -and $fc.Why -match 'does not chain, offline, to a pinned Microsoft root') 'a self-signed certificate that names Microsoft''s publisher is refused: a name proves nothing' ($fc.Why)
    # The positive control: the same engine trusts that certificate when it
    # is the only root it is given, and not under the pinned roots -- so the
    # exclusive root store is what decides, not the machine's root list.
    if (-not ('DzChain' -as [type])) { Add-Type -TypeDefinition $script:DzChainSource }
    $only = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection; [void]$only.Add($forgedCert)
    $r1 = ''; $t1 = ''; $i1 = [long]0
    $own = [DzChain]::Build($forgedCert, $null, $only, '', 0, [ref]$r1, [ref]$t1, [ref]$i1)
    $r2 = ''; $t2 = ''; $i2 = [long]0
    $pin = [DzChain]::Build($forgedCert, $null, (Get-PinnedRoots), '', 0, [ref]$r2, [ref]$t2, [ref]$i2)
    Write-Host ("MEASURED: the forged certificate as the engine's only root -- status {0}; under the pinned roots -- status {1}" -f $own, $pin)
    Expect ($own -eq 0) "the private engine trusts a certificate given to it as its only root (the positive control; status $own)"
    Expect ($pin -ne 0) "the same certificate under the pinned roots is not trusted (status $pin)"
  } else { Skip 'a forged, self-signed signature file is refused' 'this runner could not make one in memory' }

  # ---- the timestamp's own checks, each made to decide alone ----
  # A signature file carrying a well-formed RFC 3161 token, made in memory:
  # the token's signature verifies and its TSTInfo reads, so only the check
  # under test can refuse it. The package signature is made twice with a
  # fixed signing time; RSA PKCS #1 v1.5 is deterministic, so the second
  # signature value -- the one the token must cover -- equals the first,
  # and that is asserted before anything rests on it.
  function DzDer([int]$Tag, [byte[]]$V) {
    $n = $V.Length
    if ($n -lt 128) { $l = @($n) } elseif ($n -lt 256) { $l = @(0x81, $n) } else { $l = @(0x82, ($n -shr 8), ($n -band 0xFF)) }
    return ,([byte[]](@($Tag) + $l + $V))
  }
  function DzStamped([byte[]]$Imprint) {
    $tsaKey = [System.Security.Cryptography.RSA]::Create(2048)
    $tsaReq = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest('CN=dz ci forged time-stamping authority', $tsaKey, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $ekus = New-Object System.Security.Cryptography.OidCollection; [void]$ekus.Add((New-Object System.Security.Cryptography.Oid('1.3.6.1.5.5.7.3.8')))
    $tsaReq.CertificateExtensions.Add((New-Object System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension($ekus, $true)))
    $tsaCert = DzSignable ($tsaReq.CreateSelfSigned((Get-Date).AddDays(-400), (Get-Date).AddDays(30)))
    $algId = DzDer 0x30 ([byte[]](0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00))
    $mi = DzDer 0x30 ([byte[]]($algId + (DzDer 0x04 $Imprint)))
    $gen = DzDer 0x18 ([Text.Encoding]::ASCII.GetBytes('20261201000000Z'))
    $tst = DzDer 0x30 ([byte[]]([byte[]](0x02, 0x01, 0x01, 0x06, 0x03, 0x2A, 0x03, 0x04) + $mi + [byte[]](0x02, 0x01, 0x01) + $gen))
    $tci = New-Object System.Security.Cryptography.Pkcs.ContentInfo((New-Object System.Security.Cryptography.Oid('1.2.840.113549.1.9.16.1.4')), $tst)
    $tok = New-Object System.Security.Cryptography.Pkcs.SignedCms($tci)
    $ts = New-Object System.Security.Cryptography.Pkcs.CmsSigner($tsaCert)
    $ts.IncludeOption = [System.Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly
    $tok.ComputeSignature($ts)
    return ,($tok.Encode())
  }
  $tsCases = $null
  try {
    if (-not ('DzChain' -as [type])) { Add-Type -TypeDefinition $script:DzChainSource }
    $fixed = New-Object System.Security.Cryptography.Pkcs.Pkcs9SigningTime([DateTime]::new(2026, 11, 30, 0, 0, 0, [DateTimeKind]::Utc))
    $mk = {
      param($Unsigned)
      $xc = New-Object System.Security.Cryptography.Pkcs.SignedCms((New-Object System.Security.Cryptography.Pkcs.ContentInfo(, [byte[]](0x41, 0x50, 0x50, 0x58))))
      $sg = New-Object System.Security.Cryptography.Pkcs.CmsSigner($forgedCert)
      $sg.IncludeOption = [System.Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly
      [void]$sg.SignedAttributes.Add($fixed)
      if ($Unsigned) {
        $oid = New-Object System.Security.Cryptography.Oid('1.3.6.1.4.1.311.3.3.1')
        $vals = New-Object System.Security.Cryptography.AsnEncodedDataCollection((New-Object System.Security.Cryptography.AsnEncodedData($oid, [byte[]]$Unsigned)))
        [void]$sg.UnsignedAttributes.Add((New-Object System.Security.Cryptography.CryptographicAttributeObject($oid, $vals)))
      }
      $xc.ComputeSignature($sg)
      return ,($xc.Encode())
    }
    $plain = & $mk $null
    $sigValue = [DzChain]::SignerSignature($plain)
    $sha = [System.Security.Cryptography.SHA256]::Create(); $cover = $sha.ComputeHash($sigValue); $sha.Dispose()
    $tsCases = @(
      @{ Name = 'a token that covers this signature, from a time-stamping authority that does not chain to a pinned root'; Raw = (& $mk (DzStamped $cover)); Want = 'as a time-stamping authority' },
      @{ Name = 'a token from the same kind of authority that covers some OTHER signature'; Raw = (& $mk (DzStamped (New-Object byte[] 32))); Want = "does not cover this package's signature" }
    )
  } catch { $tsCases = $null; Write-Host ("MEASURED: a forged timestamp could not be made here: {0}" -f $_.Exception.Message) }
  if ($tsCases) {
    foreach ($tc in $tsCases) {
      $same = [Convert]::ToBase64String([DzChain]::SignerSignature($tc.Raw)) -ceq [Convert]::ToBase64String($sigValue)
      Expect $same "the signature carrying the token kept the signature value it was made over ($($tc.Name))"
      $xd = New-Object System.Security.Cryptography.Pkcs.SignedCms; $xd.Decode($tc.Raw)
      $xr = Test-PackageChain $xd $tc.Raw
      Write-Host ("MEASURED: {0} -- stamped={1}; timestamp: {2}" -f $tc.Name, $xr.Stamped, $xr.TsWhy)
      Expect (-not $xr.Stamped -and -not $xr.Ok -and ([string]$xr.TsWhy).Contains($tc.Want)) "$($tc.Name) is refused for exactly that reason" ($xr.TsWhy)
    }
  } else { Skip 'a forged timestamp is refused by each of its checks' 'this runner could not make one in memory' }

  # ---- every real package whose signer has expired: accepted through its verified timestamp ----
  $expired = 0; $stampedOk = 0; $realPair = @()
  foreach ($xpk in @(Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue)) {
    $xloc = [string]$xpk.InstallLocation
    if (-not $xloc) { continue }
    $sgp = Join-Path $xloc 'AppxSignature.p7x'
    if (-not (Test-Path -LiteralPath $sgp -PathType Leaf)) { continue }
    try {
      $xsb = [IO.File]::ReadAllBytes($sgp); $xbody = New-Object byte[] ($xsb.Length - 4); [Array]::Copy($xsb, 4, $xbody, 0, $xbody.Length)
      $xc = New-Object System.Security.Cryptography.Pkcs.SignedCms; $xc.Decode($xbody)
    } catch { continue }
    $xleaf = $xc.SignerInfos[0].Certificate
    $hasTs = @($xc.SignerInfos[0].UnsignedAttributes | Where-Object { $_.Oid.Value -ceq '1.3.6.1.4.1.311.3.3.1' }).Count -gt 0
    if ($hasTs -and $realPair.Count -lt 2) { $realPair += , @($xc, $xbody) }
    if ($null -eq $xleaf -or $xleaf.NotAfter -ge (Get-Date) -or -not $hasTs) { continue }
    $expired++
    $xr = Test-PackageChain $xc $xbody
    if ($xr.Ok -and $xr.Stamped) { $stampedOk++ } else { Write-Host ("MEASURED: {0} (signer expired {1:yyyy-MM-dd}) -- ok={2} stamped={3}: {4} / {5}" -f $xpk.PackageFullName, $xleaf.NotAfter, $xr.Ok, $xr.Stamped, $xr.Why, $xr.TsWhy) }
  }
  Write-Host ("MEASURED: {0} installed package(s) have an expired signer and a timestamp; {1} read trusted through their verified timestamp" -f $expired, $stampedOk)
  Expect ($expired -gt 0) "this runner has packages whose signer has expired, so the timestamp path is exercised (found $expired)"
  Expect ($stampedOk -eq $expired) "every such package is accepted through its verified timestamp ($stampedOk of $expired)"
  if ($realPair.Count -eq 2) {
    $mix = Test-PackageChain $realPair[0][0] $realPair[1][1]
    Write-Host ("MEASURED: package A's real timestamp checked against package B's signature -- stamped={0}; timestamp: {1}" -f $mix.Stamped, $mix.TsWhy)
    Expect (-not $mix.Stamped -and ([string]$mix.TsWhy).Contains("does not cover this package's signature")) "a real Microsoft timestamp does not vouch for another package's signature" ($mix.TsWhy)
  } else { Skip 'a real timestamp against another signature' 'fewer than two installed packages carry a timestamp' }

  # ---- a service key this account may not read; no Svchost key at all ----
  $ds = "$lm\D\Services"
  Put-Svc $ds 'd_denied' '%SystemRoot%\System32\spoolsv.exe'
  Put-Svc $ds 'd_ok' '%SystemRoot%\System32\spoolsv.exe'
  Deny-LmKey "$lmSub\D\Services\d_denied"
  Clear-M
  $o = Run-Tool @{ MarkerDir = $md; CiServicesKey = $ds; CiSvchostKey = "$lm\D\NoSuchSvchost" }
  Write-Host '---- a denied key and a missing Svchost key, as graded ----'; Write-Host $o
  Expect ((Sev 'cmdline_svc_gap') -eq 'WARNING') 'a service key this account may not read is a raised gap on an administrator''s token' $o
  Expect ($o -match "(?m)^\[WARNING\] Service check NOT performed for 'd_denied' -- ") 'the gap names the key' $o
  Expect ($o -match '(?m)^\[WARNING\] Service check NOT performed in full -- the svchost group list') 'a Svchost key that cannot be read is a raised gap' $o
  Expect (-not (Has 'cmdline_svc_deferred')) 'an administrator''s refusal is not deferred' $o
  Expect ((LineOf $o 'd_ok') -match '^\[OK\] ') 'the readable service beside it is still graded' (LineOf $o 'd_ok')
  Expect ($o -notmatch '(?m)^\[OK\] Services:') 'no all-clear is said over a gap' $o
  Expect (Has 'cmdline_svc_done') 'the gap run still writes its done marker (it finished)'
} finally {
  if ($script:nulEnvSet) { try { $nek = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true); $nek.DeleteValue('DZ_CI_NULV', $false); $nek.DeleteValue('DZ_CI_NULT', $false); $nek.Close() } catch { Write-Host "cleanup of DZ_CI_NULV failed: $($_.Exception.Message)" } }
  # The deny rules first, or the keys and the file cannot go.
  foreach ($rel in $deniedKeys) {
    try {
      $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($rel, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]'ReadPermissions, ChangePermissions')
      $a = $k.GetAccessControl()
      foreach ($r in @($a.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.AccessControlType -eq 'Deny' })) { [void]$a.RemoveAccessRuleSpecific($r) }
      $k.SetAccessControl($a); $k.Close()
    } catch { Write-Host "registry undeny failed for ${rel}: $($_.Exception.Message)" }
  }
  foreach ($fp in $deniedFiles) {
    try {
      $fi = New-Object IO.FileInfo $fp; $a = $fi.GetAccessControl('Access')
      foreach ($r in @($a.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.AccessControlType -eq 'Deny' })) { [void]$a.RemoveAccessRuleSpecific($r) }
      $fi.SetAccessControl($a)
    } catch { Write-Host "file undeny failed for ${fp}: $($_.Exception.Message)" }
  }
  try { [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKeyTree($lmSub, $false) } catch { Write-Host "HKLM cleanup failed: $($_.Exception.Message)" }
  Remove-Item -LiteralPath $pd -Recurse -Force -EA SilentlyContinue
  Remove-Item -LiteralPath $scr -Recurse -Force -EA SilentlyContinue
  Remove-Item -LiteralPath Env:DZ_CI_USERVAR -EA SilentlyContinue
}
Complete-Expectations 'the services step'
