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
#   - (2026-12-23) a machine variable holding a NUL with text after it:
#     what does a service's own process get? Service E is cmd.exe itself
#     (no service at all: the service manager starts it, it saves its
#     environment and exits, and the start fails with a timeout or 1067),
#     and the same variable is read through CreateEnvironmentBlock, the
#     call that builds an environment from the registry. The service
#     manager's OWN environment, which ImagePath is filled in from, is
#     built at boot: a runner cannot be rebooted mid-job, so that reading
#     is not measured here. First measured 2026-12-23 (Windows Server 2025,
#     PR #339's run): E was given DZ_CI_FC_NUL=dz-head and so was
#     CreateEnvironmentBlock, dz-tail appeared in neither, and E's
#     environment held the variable set after boot -- a service's own
#     process gets one built fresh, unlike its failure command.
# The control must run, or nothing else here means anything; the rest is
# pinned to what the first runs measured, so a Windows that behaves
# otherwise fails here and prints what it did.
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
$ErrorActionPreference = 'Stop'
. .\.github\ci\lib\expect.ps1

$dir = Join-Path $env:ProgramData ('dz_ci_fc_' + $PID)
$exe = Join-Path $dir 'dzcrash.exe'
$names = @('dz_ci_fc_a', 'dz_ci_fc_b', 'dz_ci_fc_c', 'dz_ci_fc_d')
$allNames = @($names) + @('dz_ci_fc_e')
$envName = 'DZ_CI_FC_MACHINE'
$envNul = 'DZ_CI_FC_NUL'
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
  $mk.SetValue($envName, 'set-after-boot', [Microsoft.Win32.RegistryValueKind]::String)
  $mk.SetValue($envNul, ('dz-head' + [string][char]0 + 'dz-tail'), [Microsoft.Win32.RegistryValueKind]::String)
  $nulBack = [string]$mk.GetValue($envNul); $mk.Close()
  Write-Host ("MEASURED: {0} stored with a NUL at {1} of {2}" -f $envNul, $nulBack.IndexOf([char]0), $nulBack.Length)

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
  # Service E: cmd.exe as the service's program, written after sc.exe.
  $o = & sc.exe create dz_ci_fc_e binPath= ('"' + $exe + '"') start= demand 2>&1 | Out-String
  Write-Host ("sc create dz_ci_fc_e: {0}" -f ($o -replace '\s+', ' ').Trim())
  $ke = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\dz_ci_fc_e', $true)
  $ke.SetValue('ImagePath', ('"' + (Join-Path $env:SystemRoot 'System32\cmd.exe') + '" /c set > "' + (Join-Path $dir 'e.txt') + '"'), [Microsoft.Win32.RegistryValueKind]::ExpandString); $ke.Close()
  foreach ($n in $allNames) {
    $o = & sc.exe start $n 2>&1 | Out-String
    Write-Host ("sc start {0}: {1}" -f $n, ($o -replace '\s+', ' ').Trim())
  }
  $deadline = (Get-Date).AddSeconds(90)
  while ((Get-Date) -lt $deadline -and -not ((Test-Path (Join-Path $dir 'b.txt')) -and (Test-Path (Join-Path $dir 'c.txt')) -and (Test-Path (Join-Path $dir 'd.txt')) -and (Test-Path (Join-Path $dir 'e.txt')))) { Start-Sleep -Seconds 2 }
  Start-Sleep -Seconds 2
  foreach ($x in @('a', 'b', 'c', 'd', 'e')) {
    $f = Join-Path $dir ($x + '.txt')
    if (Test-Path -LiteralPath $f) {
      $lines = @(Get-Content -LiteralPath $f)
      $pick = @($lines | Where-Object { $_ -match '^(USERNAME|USERPROFILE|SystemRoot|TEMP|Path|DZ_CI_FC_MACHINE|DZ_CI_FC_NUL|COMPUTERNAME)=' })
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
  # The machine variable with a NUL inside, read two ways.
  $eEnv = @()
  if (Test-Path -LiteralPath (Join-Path $dir 'e.txt')) { $eEnv = @(Get-Content -LiteralPath (Join-Path $dir 'e.txt')) }
  Expect ($eEnv.Count -gt 0) 'service E ran: the service manager started cmd.exe as a service''s program, and it saved its environment'
  $eNul = @($eEnv | Where-Object { $_ -match ('^' + $envNul + '=') })
  $eTail = @($eEnv | Where-Object { $_ -match 'dz-tail' })
  # (Pinned 2026-12-23: a service's own process gets an environment built
  # fresh at its start, so a variable set after boot is in it -- unlike the
  # failure command's, checked above.)
  Expect (@($eEnv | Where-Object { $_ -match ('^' + $envName + '=') }).Count -eq 1) 'a service''s own process gets an environment built fresh: the machine variable set after boot is in it' (($eEnv | Where-Object { $_ -match '^DZ_CI_FC' }) -join ' | ')
  Write-Host ("MEASURED: a service's own process (E): {0}; {1}; the variable set after boot is {2}" -f $(if ($eNul.Count) { 'it was given ' + ($eNul -join ' | ') } else { "it was not given $envNul" }), $(if ($eTail.Count) { 'the text after the NUL appears: ' + ($eTail -join ' | ') } else { 'the text after the NUL appears nowhere' }), $(if (@($eEnv | Where-Object { $_ -match ('^' + $envName + '=') }).Count) { 'IN it (built fresh)' } else { 'not in it' }))
  $ceb = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class DzEnvBlock {
    [DllImport("userenv.dll", SetLastError = true)] static extern bool CreateEnvironmentBlock(out IntPtr env, IntPtr token, bool inherit);
    [DllImport("userenv.dll", SetLastError = true)] static extern bool DestroyEnvironmentBlock(IntPtr env);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr proc, uint access, out IntPtr token);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    public static string[] Read() {
        IntPtr tok; if (!OpenProcessToken(GetCurrentProcess(), 0x0008 | 0x0002, out tok)) { throw new System.ComponentModel.Win32Exception(); }
        IntPtr env;
        try { if (!CreateEnvironmentBlock(out env, tok, false)) { throw new System.ComponentModel.Win32Exception(); } } finally { CloseHandle(tok); }
        List<string> all = new List<string>();
        try {
            IntPtr p = env;
            while (true) { string e = Marshal.PtrToStringUni(p); if (e.Length == 0) { break; } all.Add(e); p = new IntPtr(p.ToInt64() + (e.Length + 1) * 2); }
        } finally { DestroyEnvironmentBlock(env); }
        return all.ToArray();
    }
}
'@
  Add-Type -TypeDefinition $ceb
  $blk = @([DzEnvBlock]::Read())
  $bNul = @($blk | Where-Object { $_ -match ('^' + $envNul + '=') })
  $bTail = @($blk | Where-Object { $_ -match 'dz-tail' })
  Write-Host ("MEASURED: CreateEnvironmentBlock ({0} entries): {1}; {2}" -f $blk.Count, $(if ($bNul.Count) { ($bNul -join ' | ') } else { "no $envNul" }), $(if ($bTail.Count) { 'the text after the NUL appears as: ' + ($bTail -join ' | ') } else { 'the text after the NUL appears nowhere' }))
  # The audit fills a machine variable in only up to its first NUL. Each
  # reading that holds the variable must agree, and at least one must hold
  # it, or nothing was measured.
  Expect (($eNul.Count + $bNul.Count) -gt 0) 'the machine variable with a NUL reached at least one environment, so the reading below measured something' (($eNul + $bNul) -join ' | ')
  Expect (@(@($eNul) + @($bNul) | Where-Object { $_ -cne ($envNul + '=dz-head') }).Count -eq 0) 'a machine variable is read only up to its first NUL: every environment that holds it holds dz-head, nothing after it' ((@($eNul) + @($bNul)) -join ' | ')
  # (Text after the NUL must not become an entry of its own either: hidden
  # 'foo=bar' would then be a variable the audit does not know.)
  Expect (($eTail.Count + $bTail.Count) -eq 0) 'the text after the NUL appears in no environment, not even as an entry of its own' ((@($eTail) + @($bTail)) -join ' | ')
} finally {
  foreach ($n in $allNames) {
    & sc.exe stop $n 2>&1 | Out-Null
    $o = & sc.exe delete $n 2>&1 | Out-String
    Write-Host ("cleanup sc delete {0}: {1}" -f $n, ($o -replace '\s+', ' ').Trim())
  }
  foreach ($vv in @($envName, $envNul)) {
    try { $mk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($envKey, $true); $mk.DeleteValue($vv, $false); $mk.Close() } catch { Write-Host "cleanup of ${vv} failed: $($_.Exception.Message)" }
  }
  Start-Sleep -Seconds 2
  Remove-Item -LiteralPath $dir -Recurse -Force -EA SilentlyContinue
}
Complete-Expectations 'the failure-command probe'
