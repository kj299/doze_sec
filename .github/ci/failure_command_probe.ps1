# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It CREATES, STARTS AND DELETES REAL SERVICES and sets a machine
# environment variable for the duration. Do not run it on a machine you
# use. It lives in .github/ so it never reaches a USB stick.
#
# MEASURED, NOT ASSUMED (2026-12-21): what the service manager does with a
# service's failure command (FailureCommand, the "run a program" recovery
# action). Microsoft documents that the command is handed to CreateProcess
# and runs under the service's own account, and says nothing about whether
# a %variable% in it is filled in, or from whose environment -- and a
# grader that fills one in from the wrong environment reads a hostile line
# as Windows' own (the ServiceDll lesson in CLAUDE.md). So:
#   - a small service is compiled here that crashes three seconds after it
#     starts (it kills its own process, so it never reports STOPPED: a failure, by Microsoft's
#     definition);
#   - two such services get one "run a program" action each through
#     sc.exe failure: A names cmd.exe as %SystemRoot%\System32\cmd.exe,
#     B (the control) by its full path; each command saves the environment
#     it was given;
#   - a machine environment variable is added first, after boot, so the
#     saved environment shows whether the service manager builds it fresh
#     or hands down its own from boot.
#   - (2026-12-22) two more read what the service manager does with a NUL
#     inside a value: C's failure command is B's form with a NUL and more
#     text after it, D's ImagePath is this exe with a NUL and a second
#     program after it. A registry string read by a Win32 program ends at
#     its first NUL; the audit grades the text before it on that basis.
# The control must run, or nothing else here means anything; the rest is
# pinned to what the first runs measured.
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
$ErrorActionPreference = 'Stop'
. .\.github\ci\lib\expect.ps1

$dir = Join-Path $env:ProgramData ('dz_ci_fc_' + $PID)
$exe = Join-Path $dir 'dzcrash.exe'
$names = @('dz_ci_fc_a', 'dz_ci_fc_b', 'dz_ci_fc_c', 'dz_ci_fc_d')
$envName = 'DZ_CI_FC_MACHINE'
$envKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
try {
  New-Item -ItemType Directory -Path $dir -Force | Out-Null
  $src = @'
using System;
using System.ServiceProcess;
using System.Threading;
public class DzCrash : ServiceBase {
    public static void Main(string[] args) { ServiceBase.Run(new DzCrash()); }
    protected override void OnStart(string[] args) {
        Thread t = new Thread(Crash); t.IsBackground = false; t.Start();
    }
    static void Crash() { Thread.Sleep(3000); System.Diagnostics.Process.GetCurrentProcess().Kill(); }
}
'@
  Add-Type -TypeDefinition $src -ReferencedAssemblies 'System.ServiceProcess' -OutputAssembly $exe -OutputType ConsoleApplication
  Expect (Test-Path -LiteralPath $exe -PathType Leaf) 'the crashing service was compiled'

  $mk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($envKey, $true)
  $mk.SetValue($envName, 'set-after-boot', [Microsoft.Win32.RegistryValueKind]::String); $mk.Close()

  $cmdA = '"%SystemRoot%\System32\cmd.exe" /c set > "' + (Join-Path $dir 'a.txt') + '"'
  $cmdB = '"' + (Join-Path $env:SystemRoot 'System32\cmd.exe') + '" /c set > "' + (Join-Path $dir 'b.txt') + '"'
  $cmdC = '"' + (Join-Path $env:SystemRoot 'System32\cmd.exe') + '" /c set > "' + (Join-Path $dir 'c.txt') + '"'
  $cmdD = '"' + (Join-Path $env:SystemRoot 'System32\cmd.exe') + '" /c set > "' + (Join-Path $dir 'd.txt') + '"'
  $cmds = @{ 'dz_ci_fc_a' = $cmdA; 'dz_ci_fc_b' = $cmdB; 'dz_ci_fc_c' = $cmdC; 'dz_ci_fc_d' = $cmdD }
  foreach ($n in $names) {
    $o = & sc.exe create $n binPath= ('"' + $exe + '"') start= demand 2>&1 | Out-String
    Write-Host ("sc create {0}: {1}" -f $n, ($o -replace '\s+', ' ').Trim())
    $o = & sc.exe failure $n reset= 0 actions= run/0 command= $cmds[$n] 2>&1 | Out-String
    Write-Host ("sc failure {0}: {1}" -f $n, ($o -replace '\s+', ' ').Trim())
    $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\' + $n)
    $kind = '-'; $val = ''
    if (@($k.GetValueNames()) -contains 'FailureCommand') { $kind = [string]$k.GetValueKind('FailureCommand'); $val = [string]$k.GetValue('FailureCommand', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
    $fa = $k.GetValue('FailureActions'); $k.Close()
    Write-Host ("MEASURED: {0} -- FailureCommand stored as {1}: {2}; FailureActions {3}" -f $n, $kind, $val, $(if ($fa -is [byte[]]) { ($fa | ForEach-Object { '{0:X2}' -f $_ }) -join '' } else { 'absent' }))
    $o = & sc.exe qfailure $n 2>&1 | Out-String
    Write-Host ("sc qfailure {0}: {1}" -f $n, ($o -replace '\s+', ' ').Trim())
  }
  # The NUL values, written after sc.exe (which cannot write one), and read
  # back to show the NUL is stored.
  $nul = [string][char]0
  $kc = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\dz_ci_fc_c', $true)
  $kc.SetValue('FailureCommand', ($cmdC + $nul + ' & echo read-past-the-NUL > "' + (Join-Path $dir 'hidden.txt') + '"'), [Microsoft.Win32.RegistryValueKind]::String)
  $rc = [string]$kc.GetValue('FailureCommand'); $kc.Close()
  $kd = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\dz_ci_fc_d', $true)
  $kd.SetValue('ImagePath', ('"' + $exe + '"' + $nul + '"C:\dz_ci_fc_absent.exe"'), [Microsoft.Win32.RegistryValueKind]::ExpandString)
  $rd = [string]$kd.GetValue('ImagePath', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); $kd.Close()
  Write-Host ("MEASURED: C's FailureCommand stored with a NUL at {0} of {1}; D's ImagePath with a NUL at {2} of {3}" -f $rc.IndexOf([char]0), $rc.Length, $rd.IndexOf([char]0), $rd.Length)
  Expect ($rc.IndexOf([char]0) -gt 0 -and $rd.IndexOf([char]0) -gt 0) 'both NUL values are stored and read back whole'
  foreach ($n in $names) {
    $o = & sc.exe start $n 2>&1 | Out-String
    Write-Host ("sc start {0}: {1}" -f $n, ($o -replace '\s+', ' ').Trim())
  }
  $deadline = (Get-Date).AddSeconds(90)
  while ((Get-Date) -lt $deadline -and -not ((Test-Path (Join-Path $dir 'b.txt')) -and (Test-Path (Join-Path $dir 'c.txt')) -and (Test-Path (Join-Path $dir 'd.txt')))) { Start-Sleep -Seconds 2 }
  Start-Sleep -Seconds 2
  foreach ($x in @('a', 'b', 'c', 'd')) {
    $f = Join-Path $dir ($x + '.txt')
    if (Test-Path -LiteralPath $f) {
      $lines = @(Get-Content -LiteralPath $f)
      $pick = @($lines | Where-Object { $_ -match '^(USERNAME|USERPROFILE|SystemRoot|TEMP|Path|DZ_CI_FC_MACHINE|COMPUTERNAME)=' })
      Write-Host ("MEASURED: command {0} RAN; {1} variable(s) in its environment; {2}; {3}" -f $x.ToUpper(), $lines.Count, ($pick -join ' | '), $(if (@($lines | Where-Object { $_ -match '^DZ_CI_FC_MACHINE=' }).Count) { 'the machine variable set after boot IS there' } else { 'the machine variable set after boot is NOT there' }))
    } else { Write-Host ("MEASURED: command {0} did NOT run within 90 s" -f $x.ToUpper()) }
  }
  $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; StartTime = (Get-Date).AddMinutes(-5) } -EA SilentlyContinue | Where-Object { $_.Message -match 'dz_ci_fc' } | Select-Object -First 16)
  foreach ($e in $ev) { Write-Host ("MEASURED: event {0}: {1}" -f $e.Id, ($e.Message -replace '\s+', ' ')) }
  Expect (Test-Path -LiteralPath (Join-Path $dir 'b.txt')) 'the control ran: a crashing service with a run-a-program action runs its command, so what A did means something'
  # Pinned from the first measurement (2026-12-21, Windows Server 2025): the
  # failure-command line in boot_activesetup_check says these things, so a
  # Windows that behaves otherwise must fail here, not leave the line wrong.
  Expect (-not (Test-Path -LiteralPath (Join-Path $dir 'a.txt'))) 'the service manager does not fill in a %variable% in a failure command (the program is looked for as written)'
  $ev7032 = @($ev | Where-Object { $_.Id -eq 7032 -and $_.Message -match 'dz_ci_fc_a' })
  Expect ($ev7032.Count -ge 1) 'and it says so: event 7032, the recovery program could not be run, for the service whose command holds a variable' (($ev | ForEach-Object { [string]$_.Id }) -join ',')
  $bEnv = @()
  if (Test-Path -LiteralPath (Join-Path $dir 'b.txt')) { $bEnv = @(Get-Content -LiteralPath (Join-Path $dir 'b.txt')) }
  Expect (@($bEnv | Where-Object { $_ -match '^USERNAME=SYSTEM$' }).Count -eq 1) 'the command runs as the service''s account (LocalSystem: USERNAME=SYSTEM)' (($bEnv | Where-Object { $_ -match '^USER' }) -join ' | ')
  Expect (@($bEnv | Where-Object { $_ -match '^DZ_CI_FC_MACHINE=' }).Count -eq 0) 'with the service manager''s environment from boot: a machine variable set after boot is not in it'
  Expect (Test-Path -LiteralPath (Join-Path $dir 'c.txt')) 'a failure command with a NUL inside runs the command before the NUL'
  # (Nothing after the NUL can run whatever the service manager reads: the
  # command goes to CreateProcess as a C string. So no check claims that.)
  Write-Host ("MEASURED: the text after C's NUL {0}" -f $(if (Test-Path -LiteralPath (Join-Path $dir 'hidden.txt')) { 'RAN' } else { 'did not run' }))
  Expect (Test-Path -LiteralPath (Join-Path $dir 'd.txt')) 'an ImagePath with a NUL inside starts the program before the NUL (it ran, crashed, and its failure command ran)'
} finally {
  foreach ($n in $names) {
    & sc.exe stop $n 2>&1 | Out-Null
    $o = & sc.exe delete $n 2>&1 | Out-String
    Write-Host ("cleanup sc delete {0}: {1}" -f $n, ($o -replace '\s+', ' ').Trim())
  }
  try { $mk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($envKey, $true); $mk.DeleteValue($envName, $false); $mk.Close() } catch { Write-Host "cleanup of $envName failed: $($_.Exception.Message)" }
  Start-Sleep -Seconds 2
  Remove-Item -LiteralPath $dir -Recurse -Force -EA SilentlyContinue
}
Complete-Expectations 'the failure-command probe'
