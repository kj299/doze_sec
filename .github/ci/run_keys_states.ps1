# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It writes throwaway Run keys under HKCU:\Software and HKLM:\Software (one
# with a deny ACL), a scratch folder under C:\ProgramData holding unsigned
# files, and a copy of a signed program under this account's AppData. It
# never writes the real Run or RunOnce keys: everything is read through the
# tool's -CiRunKeys hook. Do not run it on a machine you use. It lives in
# .github/ so it never reaches a USB stick.
#
# Run and RunOnce through tools\boot_activesetup_check.ps1 -Part Run on
# Windows PowerShell 5.1 -- real disk, real Authenticode, real version
# resources -- the judgement Active Setup uses (2026-12-12):
#   - MEASURED FIRST: the runner's own Run and RunOnce values (key, name,
#     kind, raw text, Group Policy's Run keys too) and the signer and built-in
#     name of every program the cases below lean on (pwsh.exe among them: the
#     tool takes its built-in name to be pwsh.dll), printed before anything
#     is asserted;
#   - the runner's own keys are graded and raise no finding and no gap, by a
#     64-bit and by a 32-bit PowerShell, which must agree; Windows Security's
#     tray program is [OK];
#   - [OK] / [INFO], never raised: SecurityHealth as Windows writes it
#     (%windir%, an expandable value), Chrome and Edge handed plain switches,
#     a signed program in this account's own AppData from its own key, a
#     value of only quotation marks, and the audit's own resume entry exactly
#     as the bats write it (the review of the first draft found it raised on
#     every run that is not -readonly);
#   - raised: rundll32 handed an unsigned DLL, an unsigned program, encoded
#     PowerShell (CRITICAL), a program in C:\Users\Public (CRITICAL), a
#     script host running a script (named WARNING, not CRITICAL -- the
#     benign corpus' [run-script-host]), a signed program handed a path, a
#     Microsoft tool in System32, a network path (named, not opened), a value
#     that is not text, a plain-text value holding a %variable%, Chrome handed
#     --gpu-launcher=<program>, the resume command under another value name,
#     and the same AppData program from an HKLM key;
#   - a RunOnce value says it runs once; a key this account may not read is
#     a raised gap on an administrator's token, with its done marker.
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

$scr = Join-Path $env:TEMP ("dz_ci_run_{0}" -f $PID)
$md = Join-Path $scr 'm'
# Unsigned payloads live OUTSIDE every staging folder (%TEMP% is one), so the
# rules under test are the signature rules, not the staging rule.
$pd = Join-Path $env:ProgramData ("dz_ci_run_{0}" -f $PID)
$ad = Join-Path $env:LOCALAPPDATA ("dz_ci_run_{0}" -f $PID)
$cuSub = "Software\dz_ci_run_$PID"; $cu = "HKCU:\$cuSub"
$lmSub = "Software\dz_ci_run_$PID"; $lm = "HKLM:\$lmSub"
$deniedKeys = @()
New-Item -ItemType Directory -Path $md -Force | Out-Null
function Clear-M { Get-ChildItem -LiteralPath $md -Filter 'dz_*' -EA SilentlyContinue | Remove-Item -Force }
function Has([string]$n) { Test-Path (Join-Path $md "dz_$n.txt") }
function Sev([string]$n) { if (Has $n) { (Get-Content -LiteralPath (Join-Path $md "dz_$n.txt") -TotalCount 1).Trim() } else { '(no marker)' } }
function LineOf([string]$Text, [string]$Name) { (($Text -split "`r?`n") | Where-Object { $_ -match [regex]::Escape("Run value '$Name' ") }) -join "`n" }
function Put([string]$Key, [string]$Name, [string]$Value, [string]$Kind = 'String') {
  if (-not (Test-Path -LiteralPath $Key)) { New-Item -Path $Key -Force | Out-Null }
  if ($Kind -eq 'DWord') { New-ItemProperty -LiteralPath $Key -Name $Name -PropertyType DWord -Value 1 -Force | Out-Null }
  else { New-ItemProperty -LiteralPath $Key -Name $Name -PropertyType $Kind -Value $Value -Force | Out-Null }
}
function Deny-Key([string]$Rel) {
  $a = Get-Acl -Path "HKCU:\$Rel"; $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
  $a.AddAccessRule((New-Object Security.AccessControl.RegistryAccessRule($me, 'ReadKey', 'Deny')))
  $script:deniedKeys += $Rel; Set-Acl -Path "HKCU:\$Rel" -AclObject $a
}
$script:toolErrors = @()
function Run-Tool([hashtable]$With) {
  $all = @(& .\tools\boot_activesetup_check.ps1 -Part Run @With 2>&1)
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
$edge = Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'
try {
  # ---- MEASURED FIRST ----
  Write-Host '---- MEASURED: the runner''s own Run and RunOnce values (key, name, kind, raw text) ----'
  $lm64 = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
  foreach ($spec in @(@('HKCU', 'Software\Microsoft\Windows\CurrentVersion\Run'), @('HKCU', 'Software\Microsoft\Windows\CurrentVersion\RunOnce'), @('HKLM', 'Software\Microsoft\Windows\CurrentVersion\Run'), @('HKLM', 'Software\Microsoft\Windows\CurrentVersion\RunOnce'), @('HKCU', 'Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'), @('HKLM', 'Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'), @('HKLM', 'Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'), @('HKCU', 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'), @('HKLM', 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'))) {
    $base = [Microsoft.Win32.Registry]::CurrentUser; if ($spec[0] -eq 'HKLM') { $base = $lm64 }
    $k = $null
    try { $k = $base.OpenSubKey($spec[1], $false) } catch { Write-Host ("  {0}\{1}: could not be read ({2})" -f $spec[0], $spec[1], $_.Exception.Message); continue }
    if ($null -eq $k) { Write-Host ("  {0}\{1}: no key" -f $spec[0], $spec[1]); continue }
    try {
      $names = @($k.GetValueNames())
      if ($names.Count -eq 0) { Write-Host ("  {0}\{1}: no values" -f $spec[0], $spec[1]) }
      foreach ($n in $names) { Write-Host ("  {0}\{1} :: '{2}' ({3}) :: {4}" -f $spec[0], $spec[1], $n, [string]$k.GetValueKind($n), [string]$k.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)) }
    } finally { $k.Close() }
  }
  Write-Host '---- MEASURED: signer and built-in name of the programs the cases lean on ----'
  foreach ($f in @((Join-Path $sys32 'SecurityHealthSystray.exe'), (Join-Path $env:SystemRoot 'AzureArcSetup\Systray\AzureArcSysTray.exe'), (Join-Path $env:SystemRoot 'SysWOW64\OneDriveSetup.exe'), $chrome, $edge, (Join-Path $sys32 'certutil.exe'), (Join-Path $sys32 'rundll32.exe'), (Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'))) {
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { Write-Host ("  {0}: not on this runner" -f $f); continue }
    $x = Facts $f
    Write-Host ("  {0}: {1}, signed by '{2}', built as '{3}'" -f $f, $x.Status, $x.CN, $x.Built)
  }
  Write-Host ("  USERPROFILE: {0}; LOCALAPPDATA: {1}" -f $env:USERPROFILE, $env:LOCALAPPDATA)
  Write-Host '---- end of measured facts ----'

  # ---- the runner itself ----
  Clear-M
  $o = Run-Tool @{ MarkerDir = $md }
  Write-Host '---- MEASURED: the runner''s own Run and RunOnce values, as graded (raw command after "<-") ----'
  Write-Host $o
  Write-Host '---- end of the runner''s own values ----'
  Expect ($script:toolErrors.Count -eq 0) 'the run on the runner''s own keys wrote nothing to the error stream' (($script:toolErrors | ForEach-Object { [string]$_ }) -join "`n")
  $raised = ($o -split "`r?`n" | Where-Object { $_ -match '^\[(WARNING|CRITICAL)\]' }) -join "`n"
  Expect (-not (Has 'cmdline_run')) 'the runner''s own Run values raise no finding (a benign Windows entry graded as one)' $raised
  Expect (-not (Has 'cmdline_run_gap')) 'the runner''s own Run keys raise no gap' $raised
  Expect (Has 'cmdline_run_done') 'the runner run wrote its done marker'
  Expect ($o -match "(?m)^\[OK\] Run value 'SecurityHealth' in HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run: .*SecurityHealthSystray\.exe \(signed by Microsoft Windows\) <- \S") 'Windows Security''s tray program (HKLM Run, SecurityHealth) is [OK], with its raw command' (($o -split "`r?`n" | Where-Object { $_ -match 'SecurityHealth' }) -join "`n")
  Expect ($o -match '(?m)^\[OK\] Run keys: [1-9]\d* command\(s\) graded, none raised -- [1-9]\d* known to a clean Windows, \d+ listed and not cleared') 'the closing line graded the runner''s values and counts them by tier' (($o -split "`r?`n" | Where-Object { $_ -match '^\[\w+\] Run keys:' }) -join "`n")
  $stray = @($o -split "`r?`n" | Where-Object { $_ -and $_ -notmatch '^(\[(OK|INFO|WARNING|CRITICAL|DEFERRED - ADMIN REQUIRED)\] |--- \[T1547\.|  )' })
  Expect ($stray.Count -eq 0) 'every line the tool printed is a tagged line, a section header or an indented note' ($stray -join "`n")

  # ---- the same keys through a 32-bit PowerShell ----
  $ps32 = Join-Path $env:SystemRoot 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'
  if ([Environment]::Is64BitProcess -and (Test-Path -LiteralPath $ps32 -PathType Leaf)) {
    $md32 = Join-Path $scr 'm32'; New-Item -ItemType Directory -Path $md32 -Force | Out-Null
    $out32 = Join-Path $scr 'out32.txt'; $err32 = Join-Path $scr 'err32.txt'
    $tool = (Resolve-Path -LiteralPath '.\tools\boot_activesetup_check.ps1').Path
    $null = Start-Process -FilePath $ps32 -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $tool + '"'), '-Part', 'Run', '-MarkerDir', ('"' + $md32 + '"')) -RedirectStandardOutput $out32 -RedirectStandardError $err32 -PassThru -NoNewWindow -Wait
    $o32 = ''; $e32 = ''
    try { $o32 = [IO.File]::ReadAllText($out32) } catch {}
    try { $e32 = [IO.File]::ReadAllText($err32) } catch {}
    Write-Host '---- MEASURED: the same run by a 32-bit PowerShell ----'
    Write-Host $o32
    Write-Host '---- end of the 32-bit run ----'
    Expect ($e32.Trim().Length -eq 0) 'the 32-bit run wrote nothing to the error stream' $e32
    $m32 = @(Get-ChildItem -LiteralPath $md32 -Filter 'dz_*' -EA SilentlyContinue | ForEach-Object { $_.Name })
    Expect ($m32.Count -eq 1 -and $m32[0] -eq 'dz_cmdline_run_done.txt') 'the 32-bit run raises nothing and writes its done marker' ($m32 -join ', ')
    $l64 = @($o -split "`r?`n" | Where-Object { $_ -match '^\[(OK|INFO|WARNING|CRITICAL)\] ' })
    $l32 = @($o32 -split "`r?`n" | Where-Object { $_ -match '^\[(OK|INFO|WARNING|CRITICAL)\] ' })
    $diff = @(Compare-Object -ReferenceObject $l64 -DifferenceObject $l32 | ForEach-Object { $_.SideIndicator + ' ' + $_.InputObject })
    Expect ($diff.Count -eq 0 -and $l32.Count -gt 0) 'a 32-bit PowerShell grades the same Run keys to the same lines as a 64-bit one (HKLM through its 64-bit view)' ($diff -join "`n")
  } else { Skip 'a 32-bit PowerShell grades the same keys to the same lines' 'this step is not running in a 64-bit PowerShell, or there is no 32-bit one' }

  # ---- planted files ----
  New-Item -ItemType Directory -Path $pd -Force | Out-Null
  Set-Content -LiteralPath (Join-Path $pd 'x.dll') -Value 'not a signed file' -Encoding ASCII
  Set-Content -LiteralPath (Join-Path $pd 'agent.exe') -Value 'not a signed file' -Encoding ASCII
  $ownBat = Join-Path $pd 'audit.bat'
  Set-Content -LiteralPath $ownBat -Value '@echo off' -Encoding ASCII
  $haveChrome = Test-Path -LiteralPath $chrome -PathType Leaf
  $haveEdge = Test-Path -LiteralPath $edge -PathType Leaf
  $adChrome = Join-Path $ad 'chrome.exe'
  # A Squirrel-style updater (Discord, Teams classic): a signed program named
  # Update.exe in its app's own folder in AppData, told which program to start.
  $sqDir = Join-Path $ad 'sq'; $sqUpd = Join-Path $sqDir 'Update.exe'
  if ($haveChrome) {
    New-Item -ItemType Directory -Path $ad -Force | Out-Null; Copy-Item -LiteralPath $chrome -Destination $adChrome -Force
    New-Item -ItemType Directory -Path $sqDir -Force | Out-Null; Copy-Item -LiteralPath $chrome -Destination $sqUpd -Force
  }

  # ---- what must NOT be raised ----
  $bk = "$cu\B\Run"
  Put $bk 'b_sechealth' '%windir%\system32\SecurityHealthSystray.exe' 'ExpandString'
  Put $bk 'b_quotes' '""'
  # One NUL at the end (some installers write the terminator twice): it
  # hides nothing, so the value reads as its text alone.
  $nul = [string][char]0
  Put $bk 'b_nul_trail' ('%windir%\system32\SecurityHealthSystray.exe' + $nul + $nul) 'ExpandString'
  if ($haveChrome) { Put $bk 'b_chrome' ('"' + $chrome + '" --no-startup-window'); Put $bk 'b_appdata' ('"' + $adChrome + '" --no-startup-window'); Put $bk 'b_prefetch' ('"' + $chrome + '" --no-startup-window /prefetch:5') }
  else { Skip 'Chrome handed plain switches is [INFO], and a copy in this account''s AppData from its own key' 'Chrome is not on this runner' }
  if ($haveEdge) { Put $bk 'b_edge' ('"' + $edge + '" --no-startup-window --win-session-start') }
  else { Skip 'Edge''s sign-in launch is [INFO]' 'Edge is not on this runner' }
  Clear-M
  $o = Run-Tool @{ MarkerDir = $md; CiRunKeys = @($bk) }
  Write-Host '---- the benign plants, as graded ----'; Write-Host $o
  Expect ($script:toolErrors.Count -eq 0) 'the benign run wrote nothing to the error stream' (($script:toolErrors | ForEach-Object { [string]$_ }) -join "`n")
  Expect (-not (Has 'cmdline_run') -and -not (Has 'cmdline_run_gap') -and (Has 'cmdline_run_done')) 'the benign plants raise nothing and the run writes its done marker' $o
  Expect ((LineOf $o 'b_sechealth') -match '^\[OK\] .*SecurityHealthSystray\.exe \(signed by Microsoft Windows\)') 'SecurityHealth as Windows writes it (%windir%, an expandable value) is [OK]' (LineOf $o 'b_sechealth')
  $bkn = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey(($bk -replace '^HKCU:\\', ''))
  $bnv = [string]$bkn.GetValue('b_nul_trail', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); $bkn.Close()
  # (.NET drops ONE trailing NUL on read, so the plant carries two: the
  # tool must be handed a NUL for this case to test anything.)
  Write-Host ("MEASURED: a value written with two extra NULs reads back as {0} character(s), NUL at {1}" -f $bnv.Length, $bnv.IndexOf([char]0))
  Expect ($bnv.IndexOf([char]0) -ge 0) 'the benign trailing-NUL plant still holds a NUL when read back (else the case tests nothing)' $bnv.Length
  Expect ((LineOf $o 'b_nul_trail') -match '^\[OK\] .*SecurityHealthSystray\.exe \(signed by Microsoft Windows\)' -and (LineOf $o 'b_nul_trail') -cnotmatch 'holds a NUL') 'Windows'' own tray program with extra NULs at its end is [OK] (a NUL that hides nothing)' (LineOf $o 'b_nul_trail')
  Expect ((LineOf $o 'b_quotes') -match '^\[INFO\] .*holds only quotation marks') 'a value of only quotation marks (deviceTRUST writes one) is [INFO]' (LineOf $o 'b_quotes')
  if ($haveChrome) {
    Expect ((LineOf $o 'b_chrome') -match "^\[INFO\] .*another vendor's program handed nothing but plain switches") 'Chrome handed a plain switch is [INFO], listed and not cleared' (LineOf $o 'b_chrome')
    Expect ((LineOf $o 'b_appdata') -match "^\[INFO\] .*another vendor's program handed nothing but plain switches") 'a signed program in this account''s own AppData, from its own key, is [INFO]' (LineOf $o 'b_appdata')
    Expect ((LineOf $o 'b_prefetch') -match '^\[INFO\] ') 'Chrome''s autostart line ending in /prefetch:5 is [INFO]' (LineOf $o 'b_prefetch')
  }
  if ($haveEdge) { Expect ((LineOf $o 'b_edge') -match "^\[INFO\] .*one of Microsoft's applications outside the Windows folder") 'Edge''s sign-in launch is [INFO]' (LineOf $o 'b_edge') }
  Expect ($o -match '(?m)^\[OK\] Run keys: \d+ command\(s\) graded, none raised') 'the benign run ends with its closing line' $o

  # ---- what must be raised ----
  $mk = "$cu\M\Run"
  Put $mk 'm_rundll' ('"' + (Join-Path $sys32 'rundll32.exe') + '" ' + (Join-Path $pd 'x.dll') + ',Start')
  Put $mk 'm_unsigned' ('"' + (Join-Path $pd 'agent.exe') + '" --silent')
  Put $mk 'm_enc' 'powershell.exe -w hidden -enc ZQBjAGgAbwA='
  Put $mk 'm_public' 'C:\Users\Public\dz_ci_run_absent.exe'
  Put $mk 'm_script' 'powershell -WindowStyle Hidden -File "C:\Program Files\Vendor\update.ps1"'
  Put $mk 'm_certutil' ((Join-Path $sys32 'certutil.exe') + ' -ping')
  Put $mk 'm_unc' '"\\192.0.2.1\share\x.exe" /s'
  Put $mk 'm_dword' '' 'DWord'
  Put $mk 'm_regsz_var' '%windir%\system32\SecurityHealthSystray.exe'
  # A NUL: Windows runs the program before it; a tool that prints the value
  # whole shows Windows' own tray program after it.
  Put $mk 'm_nul' ('C:\Users\Public\dz_ci_run_absent.exe' + [string][char]0 + '%windir%\system32\SecurityHealthSystray.exe')
  if ($haveChrome) {
    Put $mk 'm_vendor_path' ('"' + $chrome + '" ' + (Join-Path $pd 'page.html')); Put $mk 'm_launcher' ('"' + $chrome + '" --gpu-launcher=evil')
    Put $mk 'm_rdp' ('"' + $chrome + '" --remote-debugging-port')
    # The benign corpus' [run-squirrel-processstart], in both directions: the
    # program named after --processStart sits beside Update.exe, or elsewhere.
    Put $mk 'm_squirrel' ('"' + $sqUpd + '" --processStart chrome.exe')
    Put $mk 'm_squirrel_x' ('"' + $sqUpd + '" --processStart ' + (Join-Path $pd 'agent.exe'))
  }
  $ok1 = "$cu\M\RunOnce"
  Put $ok1 'm_once' ('"' + (Join-Path $pd 'agent.exe') + '"')
  # The audit's own resume entry, as the bats write it, named to the tool the
  # way the bats name it; and the same name pointing elsewhere.
  Put $ok1 '*dz_ci_resume' ('"' + $ownBat + '" -resume')
  Put $ok1 '*dz_ci_resume_x' ('"' + $ownBat + '" -resume')
  $lk = "$lm\Run"
  if ($haveChrome) { Put $lk 'm_hklm_appdata' ('"' + $adChrome + '" --no-startup-window') }
  Clear-M
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $o = Run-Tool @{ MarkerDir = $md; CiRunKeys = @($mk, $ok1, $lk); OwnResumeName = '*dz_ci_resume'; OwnResumePath = $ownBat; OwnResumeWritten = '1' }
  $sw.Stop()
  Write-Host ("---- the malign plants, as graded ({0:N1} s) ----" -f $sw.Elapsed.TotalSeconds); Write-Host $o
  Expect ($script:toolErrors.Count -eq 0) 'the malign run wrote nothing to the error stream' (($script:toolErrors | ForEach-Object { [string]$_ }) -join "`n")
  Expect ((Sev 'cmdline_run') -eq 'CRITICAL') "the malign plants raise a CRITICAL marker (got $(Sev 'cmdline_run'))"
  Expect (Has 'cmdline_run_done') 'the malign run wrote its done marker'
  Expect ($o -notmatch '(?m)^\[OK\] Run keys:') 'no all-clear is said over raised values' $o
  foreach ($c in @(
      @('m_rundll', 'WARNING|CRITICAL', 'rundll32 handed an unsigned DLL in ProgramData'),
      @('m_unsigned', 'WARNING|CRITICAL', 'an unsigned program in ProgramData'),
      @('m_enc', 'CRITICAL', 'encoded PowerShell'),
      @('m_public', 'CRITICAL', 'a program in C:\Users\Public'),
      @('m_script', 'WARNING', 'a script host running a script (named, not CRITICAL)'),
      @('m_certutil', 'WARNING', 'a Microsoft tool in System32'),
      @('m_unc', 'WARNING', 'a program on a network path (named, not opened)'),
      @('m_dword', 'WARNING', 'a value that is not text'),
      @('m_regsz_var', 'WARNING', 'a plain-text value (REG_SZ) holding a %variable%'),
      @('*dz_ci_resume_x', 'WARNING|CRITICAL', 'the resume command under another value name (graded, not the audit''s own)'),
      @('m_once', 'WARNING|CRITICAL', 'a RunOnce value'))) {
    $l = LineOf $o $c[0]
    Expect ($l -match ('^\[(' + $c[1] + ')\] Run value ')) ("{0} is raised ({1})" -f $c[2], $c[1]) $l
  }
  $mkn = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey(($mk -replace '^HKCU:\\', ''))
  $mnv = [string]$mkn.GetValue('m_nul', ''); $mkn.Close()
  Write-Host ("MEASURED: a Run value written with a NUL inside reads back through .NET as {0} character(s), NUL at {1} (Windows PowerShell 5.1)" -f $mnv.Length, $mnv.IndexOf([char]0))
  Expect ($mnv.IndexOf([char]0) -eq 36) '.NET hands back a REG_SZ whole, NUL and all, so the tool sees what is hidden after it' ("{0} chars" -f $mnv.Length)
  Expect ((LineOf $o 'm_nul') -match "^\[CRITICAL\] Run value 'm_nul' .* holds a NUL character, where Windows stops reading it: .*SecurityHealthSystray.*What Windows reads: .*dz_ci_run_absent\.exe") 'a staging program before a NUL is CRITICAL, and Windows'' own line hidden after it is named' (LineOf $o 'm_nul')
  Expect ((LineOf $o 'm_script') -match 'runs a script host') 'the script-host line says it runs a script host (the benign corpus'' [run-script-host] signature)' (LineOf $o 'm_script')
  Expect ((LineOf $o 'm_dword') -match 'is not text') 'the DWord value is named as not text' (LineOf $o 'm_dword')
  Expect ((LineOf $o '*dz_ci_resume') -match "^\[INFO\] .*is this audit's own resume entry") 'the audit''s own resume entry, exactly as the bats write it, is listed as its own' (LineOf $o '*dz_ci_resume')
  Expect ((LineOf $o 'm_once') -match "once, at this account's next sign-in as an administrator" -and (LineOf $o 'm_once') -match 'RunOnce ') 'the RunOnce value says it runs once, at this account''s next sign-in as an administrator (Microsoft: RunOnce runs only then), and names its key' (LineOf $o 'm_once')
  Expect ($sw.Elapsed.TotalSeconds -lt 60) ("the run that names a network path finished in {0:N1} s (opening \\192.0.2.1 would wait on SMB)" -f $sw.Elapsed.TotalSeconds)
  if ($haveChrome) {
    Expect ((LineOf $o 'm_vendor_path') -match '^\[WARNING\] ') 'a signed program handed a path is a WARNING (plain switches only)' (LineOf $o 'm_vendor_path')
    Expect ((LineOf $o 'm_launcher') -match '^\[WARNING\] ') 'Chrome handed --gpu-launcher=<program> is a WARNING (a value is not a plain switch)' (LineOf $o 'm_launcher')
    Expect ((LineOf $o 'm_rdp') -match '^\[WARNING\] ') 'Chrome handed --remote-debugging-port (no value) is a WARNING: it opens the browser to another program' (LineOf $o 'm_rdp')
    foreach ($sq in 'm_squirrel', 'm_squirrel_x') {
      Expect ((LineOf $o $sq) -match "^\[WARNING\] Run value '$sq' in HKCU\\\S+ hands update\.exe \(signed by [^)]+\) something this check cannot account for \(") "a Squirrel-style updater told which program to start reads as the benign corpus' [run-squirrel-processstart] line ($sq)" (LineOf $o $sq)
    }
    Expect ((LineOf $o 'm_hklm_appdata') -match '^\[WARNING\] Run value ''m_hklm_appdata'' in HKLM\\') 'the same AppData program from an HKLM key (every user''s sign-in) is a WARNING' (LineOf $o 'm_hklm_appdata')
  }
  if ($o -match '(?m)^  .*when:') { Write-Host 'MEASURED: the raised values carry when: lines' }
  Expect ($o -match 'timestomping') 'the raised values carry the when-line caveat' $o

  # ---- the same resume entry when this run did not write one ----
  Clear-M
  $o = Run-Tool @{ MarkerDir = $md; CiRunKeys = @($ok1); OwnResumeName = '*dz_ci_resume'; OwnResumePath = $ownBat; OwnResumeWritten = '0' }
  Expect ((LineOf $o '*dz_ci_resume') -match '^\[(WARNING|CRITICAL)\] ') 'a resume entry this run did not write (-readonly, or a failed write) is graded, not listed as the audit''s own' (LineOf $o '*dz_ci_resume')

  # ---- a key this account may not read ----
  $dk = "$cuSub\D\Run"
  Put "HKCU:\$dk" 'x' 'C:\Windows\System32\SecurityHealthSystray.exe'
  Deny-Key $dk
  Clear-M
  $o = Run-Tool @{ MarkerDir = $md; CiRunKeys = @("HKCU:\$dk") }
  Write-Host '---- a denied key, as graded ----'; Write-Host $o
  Expect ((Sev 'cmdline_run_gap') -eq 'WARNING' -and $o -match '(?m)^\[WARNING\] Run-key check NOT performed -- ') 'a Run key this account may not read is a raised gap on an administrator''s token' $o
  Expect (-not (Has 'cmdline_run_deferred')) 'an administrator''s refusal is not deferred' $o
  Expect ($o -notmatch '(?m)^\[(OK|INFO)\] Run keys:') 'no closing line is said over a gap' $o
  Expect (Has 'cmdline_run_done') 'the gap run still writes its done marker (it finished)'
} finally {
  # The deny rule first (as the I4b step lifts it), or the key cannot go.
  foreach ($rel in $deniedKeys) {
    try {
      $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($rel, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]'ReadPermissions, ChangePermissions')
      $a = $k.GetAccessControl()
      foreach ($r in @($a.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.AccessControlType -eq 'Deny' })) { [void]$a.RemoveAccessRuleSpecific($r) }
      $k.SetAccessControl($a); $k.Close()
    } catch { Write-Host "registry undeny failed for ${rel}: $($_.Exception.Message)" }
  }
  try { [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($cuSub, $false) } catch { Write-Host "HKCU cleanup failed: $($_.Exception.Message)" }
  try { [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKeyTree($lmSub, $false) } catch { Write-Host "HKLM cleanup failed: $($_.Exception.Message)" }
  Remove-Item -LiteralPath $pd -Recurse -Force -EA SilentlyContinue
  Remove-Item -LiteralPath $ad -Recurse -Force -EA SilentlyContinue
  Remove-Item -LiteralPath $scr -Recurse -Force -EA SilentlyContinue
}
Complete-Expectations 'the Run and RunOnce step'
