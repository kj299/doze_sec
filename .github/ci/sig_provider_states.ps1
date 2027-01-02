# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It CHANGES, one at a time and for a few seconds each, the registry entries
# that tell Windows who judges signatures, and puts each back in a finally;
# the last run must read clean again. Never run it on a PC somebody uses: cut
# short, it would leave Windows unable to tell a signed file from an altered
# one. It lives in .github/ so it never reaches a USB stick.
# A terminating error ends this body with exit 1. A statement-terminating
# error inside `try { } finally { $ErrorActionPreference = 'Continue' }`
# otherwise resumes AFTER the finally, and the body runs its own exit 0:
# #327's 18k step read success that way. lint.yml enforces this line.
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
$ErrorActionPreference = 'Stop'
. .\.github\ci\lib\expect.ps1
$sw = [Diagnostics.Stopwatch]::StartNew()
$st = (.\tools\sig_provider_check.ps1 -SelfTest) -join "`n"
if ($LASTEXITCODE -ne 0) { Write-Host $st; throw 'sig_provider_check -SelfTest failed' }
$n = @($st -split "`n" | Where-Object { $_ -match '^\[OK\]   ' }).Count
Write-Host "MEASURED: self-test, $n cases on 5.1 in $([int]$sw.Elapsed.TotalSeconds) s"
if ($n -lt 152) { throw "sig_provider_check self-test ran only $n case(s)" }

$psExe = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
# A process of its own each time, as the bats start it: Windows keeps the
# judges it has loaded for the life of a process.
function RunP {
  $md = Join-Path $env:TEMP ("dz_ci_prov_{0}_{1}" -f $PID, [guid]::NewGuid().ToString('N').Substring(0, 6)); New-Item -ItemType Directory -Path $md -Force | Out-Null
  try {
    $t = [Diagnostics.Stopwatch]::StartNew()
    $o = (& $psExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\tools\sig_provider_check.ps1 -MarkerDir $md) -join "`n"; Write-Host $o
    if ($o -match 'is not recognized|CategoryInfo') { throw "PowerShell error text: $o" }
    if (-not (Test-Path (Join-Path $md 'dz_sigprov_done.txt'))) { throw "no done marker: $o" }
    return @{ Ms = $t.ElapsedMilliseconds; Out = $o; Markers = (@(Get-ChildItem $md -Filter 'dz_*.txt' | Where-Object { $_.Name -notlike '*_done.txt' } | ForEach-Object { $_.BaseName -replace '^dz_sigprov_', '' } | Sort-Object) -join ',') }
  } finally { Remove-Item $md -Recurse -Force -EA SilentlyContinue }
}
$r = RunP
Write-Host "MEASURED: the runner as it is: markers [$($r.Markers)] in $($r.Ms) ms"
Expect ($r.Markers -eq '' -and $r.Out -match '(?m)^\[OK\] .*\((\d+) registrations compared\), and Windows refused an altered copy of a program and of a script\.') 'the runner''s own signature judges read clean, and both altered copies were refused' $r.Out
if ($r.Out -match '\((\d+) registrations compared') { Expect ([int]$Matches[1] -ge 600) 'over 600 registrations were compared' $r.Out }
Expect ($r.Out -notmatch '(?m)^\[INFO\] Entries that a clean Windows|entries the measured Windows has') 'the runner holds no entry outside the measured table, and lacks none' $r.Out

$crypt = 'SOFTWARE\Microsoft\Cryptography\'; $vid = 'OID\EncodingType 0\CryptSIPDllVerifyIndirectData\'
$pe = '{C689AAB8-8E78-11D0-8C47-00C04FC295EE}'; $ps = '{603BCC1F-4B59-4E08-B724-D2C6297EF351}'; $gen = '{00AAC56B-CD44-11D0-8CC2-00C04FC295EE}'; $new = '{D0CEC1C1-0000-4000-8000-00000000D2C1}'
$hk64 = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64'); $hk32 = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry32')
function With-Entry([Microsoft.Win32.RegistryKey]$Hive, [string]$Key, [string]$DllName, [string]$FuncName, [string]$Dll, [string]$Func) {
  $k = $Hive.OpenSubKey($crypt + $Key, $true); if (-not $k) { throw "$Key is not there" }
  $a = $k.GetValue($DllName, $null, 'DoNotExpandEnvironmentNames'); $b = $k.GetValue($FuncName, $null, 'DoNotExpandEnvironmentNames'); $ak = $k.GetValueKind($DllName)
  try { $k.SetValue($DllName, $Dll); $k.SetValue($FuncName, $Func); return (RunP) }
  finally { $k.SetValue($DllName, $a, $ak); $k.SetValue($FuncName, $b); $k.Close() }
}
$dir = "C:\dz_ci_prov_$PID"
try {
  $r = With-Entry $hk64 ($vid + $pe) 'Dll' 'FuncName' "$env:SystemRoot\System32\ntdll.dll" 'DbgUiContinue'
  Expect ($r.Markers -eq 'hit' -and $r.Out -match '(?m)^\[CRITICAL\] .*the signatures of programs \(64-bit programs\).*ntdll\.dll ! DbgUiContinue' -and $r.Out -match '(?m)^\[CRITICAL\] Windows accepts a program that was altered') 'the judge of programs replaced: CRITICAL by the setting AND by the effect' $r.Out
  $r = With-Entry $hk64 ($vid + $ps) 'Dll' 'FuncName' "$env:SystemRoot\System32\ntdll.dll" 'DbgUiContinue'
  Expect ($r.Markers -eq 'hit' -and $r.Out -match 'the signatures of PowerShell scripts \(64-bit' -and $r.Out -match '(?m)^\[CRITICAL\] Windows accepts a PowerShell script that was altered' -and $r.Out -notmatch 'accepts a program') 'the judge of scripts replaced: CRITICAL twice, programs unaffected' $r.Out
  $r = With-Entry $hk32 ($vid + $pe) 'Dll' 'FuncName' "$env:SystemRoot\SysWOW64\ntdll.dll" 'DbgUiContinue'
  Expect ($r.Markers -eq 'hit' -and $r.Out -match '32-bit programs\).*WOW6432Node' -and $r.Out -notmatch 'Windows accepts') 'the 32-bit view alone replaced: CRITICAL by the setting' $r.Out
  $r = With-Entry $hk64 ('Providers\Trust\FinalPolicy\' + $gen) '$DLL' '$Function' 'WINTRUST.DLL' 'SoftpubCleanup'
  Write-Host "MEASURED: FinalPolicy -> wintrust!SoftpubCleanup: $(@($r.Out -split "`n" | Where-Object { $_ -match 'Windows accepts|does not judge' }) -join ' | ')"
  Expect ($r.Markers -match '^hit' -and $r.Out -match 'every ordinary signature check') 'the final answer pointed elsewhere in wintrust.dll: CRITICAL' $r.Out
  # A decoy: the value of the other family's name holds the clean answer.
  $k = $hk64.OpenSubKey($crypt + $vid + $pe, $true); $a = $k.GetValue('FuncName')
  try { $k.SetValue('FuncName', 'CryptSIPGetCaps'); $k.SetValue('$Function', $a); $r = RunP } finally { $k.SetValue('FuncName', $a); $k.DeleteValue('$Function', $false); $k.Close() }
  Write-Host "MEASURED: programs -> wintrust!CryptSIPGetCaps: $(@($r.Out -split "`n" | Where-Object { $_ -match 'Windows accepts|does not judge' }) -join ' | ')"
  Expect ($r.Markers -match '^hit' -and $r.Out -match '! CryptSIPGetCaps') 'a decoy $Function beside the changed FuncName: CRITICAL with the real one' $r.Out
  # The revocation list with Windows' own DLL gone from it.
  $rv = 'OID\EncodingType 1\CertDllVerifyRevocation\DEFAULT'; $k = $hk64.OpenSubKey($crypt + $rv, $true); $a = [string[]]$k.GetValue('Dll')
  try { $k.SetValue('Dll', [string[]]@("$env:SystemRoot\System32\ntdll.dll"), 'MultiString'); $r = RunP } finally { $k.SetValue('Dll', $a, 'MultiString'); $k.Close() }
  Expect ($r.Markers -eq 'odd' -and $r.Out -match 'certdllverifyrevocation\|default') 'Windows'' own DLL taken off the revocation list: a WARNING' $r.Out
  # Removed.
  $par = $hk64.OpenSubKey($crypt + 'Providers\Trust\FinalPolicy', $true); $k = $par.OpenSubKey($gen); $a = $k.GetValue('$DLL'); $b = $k.GetValue('$Function'); $k.Close()
  try { $par.DeleteSubKeyTree($gen); $r = RunP } finally { $k = $par.CreateSubKey($gen); $k.SetValue('$DLL', $a); $k.SetValue('$Function', $b); $k.Close(); $par.Close() }
  Expect ($r.Markers -eq 'odd' -and $r.Out -match '1 of the entries Windows needs .*finalpolicy' -and $r.Out -match '(?m)^\[WARNING\] Windows does not judge the signature of a program') 'the final answer removed: a WARNING by the setting and by the effect' $r.Out
  # A kind of file that was added: unsigned, missing, and a key nobody may read.
  New-Item -ItemType Directory -Path $dir -Force | Out-Null; [IO.File]::WriteAllText("$dir\added.dll", 'not a program')
  $par = $hk64.OpenSubKey($crypt + $vid.TrimEnd('\'), $true); $par.CreateSubKey($new).Close()
  $k = $hk64.OpenSubKey($crypt + $vid + $new, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Security.AccessControl.RegistryRights]::FullControl)
  try {
    $k.SetValue('Dll', "$dir\added.dll"); $k.SetValue('FuncName', 'Verify'); $r = RunP
    Expect ($r.Markers -eq 'odd' -and $r.Out -match '(?m)^\[WARNING\] Code was added .*added\.dll') 'an added unsigned DLL: a WARNING' $r.Out
    $k.SetValue('Dll', "$dir\gone.dll"); $r = RunP
    Expect ($r.Markers -eq 'odd' -and $r.Out -match 'gone\.dll.*not in Program Files') 'an added DLL that is not there, where a user could put one: a WARNING' $r.Out
    $k.SetValue('Dll', "$env:ProgramFiles\dz_ci_gone\gone.dll"); $r = RunP
    Expect ($r.Markers -eq '' -and $r.Out -match '(?m)^\[INFO\] Entries that a clean Windows .*gone\.dll \(its DLL is not there, so nothing is loaded\) x1') 'the same in Program Files: [INFO]' $r.Out
    # Reached through a link, which must not be followed.
    $jn = "$env:ProgramFiles\dz_ci_link_$PID"; New-Item -ItemType Junction -Path $jn -Target $dir | Out-Null
    try { $k.SetValue('Dll', "$jn\added.dll"); $r = RunP } finally { [IO.Directory]::Delete($jn) }
    Expect ($r.Markers -eq 'odd' -and $r.Out -match 'through a link') 'an added DLL reached through a link: a WARNING, not followed' $r.Out
    $old = Join-Path $env:TEMP ('dz_sigtest_' + [guid]::NewGuid().ToString('N') + '.tmp'); [IO.File]::WriteAllText($old, 'x')
    $sec = $k.GetAccessControl(); $deny = New-Object Security.AccessControl.RegistryAccessRule('Everyone', 'QueryValues,EnumerateSubKeys', 'Deny'); $sec.AddAccessRule($deny); $k.SetAccessControl($sec)
    $r = RunP
    Expect ($r.Markers -eq 'gap' -and $r.Out -match 'D0CEC1C1.*Exception' -and $r.Out -notmatch '(?m)^\[OK\]') 'an entry that may not be read: a gap that names it, no [OK]' $r.Out
    Expect (-not (Test-Path -LiteralPath $old)) 'a copy an interrupted run left behind was deleted' $old
    [void]$sec.RemoveAccessRule($deny); $k.SetAccessControl($sec)
  } finally { $k.Close(); $par.DeleteSubKeyTree($new, $false); $par.Close() }
} finally {
  $hk64.Close(); $hk32.Close()
  if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
}
$r = RunP
Expect ($r.Markers -eq '' -and $r.Out -match '(?m)^\[OK\]') 'everything put back: clean again' $r.Out
$left = @(Get-ChildItem -Path ([IO.Path]::GetTempPath()) -Filter 'dz_sigtest_*' -Force)
Expect ($left.Count -eq 0) 'no altered test copy was left in the temporary folder' ($left.Name -join ', ')
Complete-Expectations 'the signature-judge step'
