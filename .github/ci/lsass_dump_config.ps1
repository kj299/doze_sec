# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner,
# from the step named:
#   lsass_dump_config.ps1 -SelfTest + a planted dump-on-exit setting (on a test image, never the runner's LSASS)
# It may plant test state on the machine it runs on; do not run it on a
# machine you use. It lives in .github/ so it never reaches a USB stick
# (make_usb_stick.ps1 excludes the directory), and outside the workflow file
# because GitHub refuses to run a workflow file over its size limit --
# silently: the jobs simply never appear. The body below is the step's own,
# moved unchanged.
# A terminating error ends this body with exit 1. A statement-terminating
# error inside `try { } finally { $ErrorActionPreference = 'Continue' }`
# otherwise resumes AFTER the finally, and the body runs its own exit 0:
# #327's 18k step read success that way. lint.yml enforces this line.
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
$ErrorActionPreference = 'Stop'
$st = (.\tools\lsass_dump_config.ps1 -SelfTest) -join "`n"
if ($LASTEXITCODE -ne 0) { Write-Host $st; throw 'lsass_dump_config.ps1 -SelfTest failed' }
$nst = @($st -split "`n" | Where-Object { $_ -match '^\[OK\]   ' }).Count
if ($nst -lt 147) { throw "lsass_dump_config self-test ran only $nst case(s)" }
Write-Host "lsass_dump_config -SelfTest OK ($nst cases)"
# The runner's real LSASS: nothing configured, nothing on disk.
$md = Join-Path $env:TEMP 'dz_ci_lsadump'
Remove-Item $md -Recurse -Force -EA SilentlyContinue
New-Item -ItemType Directory -Path $md | Out-Null
$out = (.\tools\lsass_dump_config.ps1 -MarkerDir $md) -join "`n"
Write-Host $out
if ($out -match 'Exception|is not recognized|CategoryInfo') { throw "PowerShell error text in the output: $out" }
if ($out -match 'could not be compiled') { throw "the tool's name or header reader did not compile on 5.1: $out" }
if (Test-Path (Join-Path $md 'dz_lsadump.txt')) { throw "the runner's LSASS was reported as configured for a dump: $out" }
if ($out -notmatch '\[OK\] Nothing is configured to write a memory dump of lsass\.exe') { throw "no OK line for a clean runner: $out" }
if ($out -notmatch 'and no such dump was found in .+(Temp|CrashDumps)' -and $out -notmatch 'no such dump was found in any of the documented dump folders \(.+do not exist on this machine\)') { throw 'the OK line does not say where it looked, nor which folders were absent' }
# The grading, proven on a HARMLESS test image: the real LSASS keys are
# never written, so a runner cannot be left watching its own LSASS exit.
# Touches: registry HKLM\...\Image File Execution Options\dz_ci_dumpcfg.exe,
# HKLM\...\SilentProcessExit\dz_ci_dumpcfg.exe and HKLM\...\Windows Error
# Reporting\LocalDumps\dz_ci_dumpcfg.exe, the same two for
# dz_ci_dumpcfg2.exe and dz_ci_dumpcfg3.exe (and LocalDumps itself when the
# runner had none), all removed in finally; files, junctions, directory
# links, a short name and a deny ACE under TEMP only (one link at
# TEMP\Silent Process Exit, only when the runner had none).
$ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\dz_ci_dumpcfg.exe'
$spe  = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\dz_ci_dumpcfg.exe'
$werRoot = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps'
$werKey = $werRoot + '\dz_ci_dumpcfg.exe'
# A second test image, for folders reached THROUGH a link on their path.
$spe2 = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\dz_ci_dumpcfg2.exe'
$werKey2 = $werRoot + '\dz_ci_dumpcfg2.exe'
$linkRoot = Join-Path $env:TEMP 'dz_ci_dumpcfg_links'
# A third test image: a folder named by its 8.3 short name whose real name
# ends in a dot, and a folder behind a step this account is denied.
$spe3 = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\dz_ci_dumpcfg3.exe'
$werKey3 = $werRoot + '\dz_ci_dumpcfg3.exe'
$snDir = Join-Path $env:TEMP 'dz_ci_sn.'
$denyRoot = Join-Path $env:TEMP 'dz_ci_deny'
$denyInner = Join-Path $denyRoot 'inner'
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$md3 = Join-Path $env:TEMP 'dz_ci_lsadump3'
$md2 = Join-Path $env:TEMP 'dz_ci_lsadump2'
$werRootWasThere = Test-Path $werRoot
$dumpDir = Join-Path $env:TEMP 'dz_ci_dumpcfg_dumps'
$jTarget = Join-Path $env:TEMP 'dz_ci_dumpcfg_jtarget'
$mdw = Join-Path $env:TEMP 'dz_ci_lsadumpw'
$devExt = Join-Path $env:TEMP 'dz_ci_devext'
# The runner's own default dump folder, %TEMP%\Silent Process Exit: planted
# as a link to a share (only when the runner has no such folder) to prove
# that the DEFAULT folders are walked before anything is opened.
$tempSpe = Join-Path $env:TEMP 'Silent Process Exit'
$tempSpeMade = $false
# cmd.exe with this step's Stop preference suspended: on 5.1 a line cmd
# writes to stderr would otherwise end the step, and the finally below must
# run every removal whatever an earlier one printed.
function Invoke-CiCmd {
  param([string]$Line)
  $ErrorActionPreference = 'Continue'
  $o = @(& cmd.exe /d /c $Line 2>&1 | ForEach-Object { [string]$_ })
  return @{ Code = $LASTEXITCODE; Out = ($o -join ' ') }
}
try {
  New-Item -Path $ifeo -Force | Out-Null
  New-ItemProperty -Path $ifeo -Name 'GlobalFlag' -Value 512 -PropertyType DWord -Force | Out-Null
  New-ItemProperty -Path $ifeo -Name 'AuditLevel' -Value 8 -PropertyType DWord -Force | Out-Null
  New-Item -Path $spe -Force | Out-Null
  New-ItemProperty -Path $spe -Name 'ReportingMode' -Value 2 -PropertyType DWord -Force | Out-Null
  # Written as Windows stores such a value -- REG_EXPAND_SZ, unexpanded --
  # so the line must print %TEMP% as written: the tool reads it as stored
  # and expands it as this account AND as SYSTEM, where LSASS writes.
  New-ItemProperty -Path $spe -Name 'LocalDumpFolder' -Value '%TEMP%\dz_ci_dumpcfg_dumps' -PropertyType ExpandString -Force | Out-Null
  New-ItemProperty -Path $spe -Name 'DumpType' -Value 2 -PropertyType DWord -Force | Out-Null
  New-Item -ItemType Directory -Path $dumpDir -Force | Out-Null
  # 'MDMP' first: the check grades the HEADER, so a file without it
  # is reported as named-like-a-dump rather than as one. Both shapes
  # are asserted below.
  Set-Content -LiteralPath (Join-Path $dumpDir 'dz_ci_dumpcfg-1234.dmp') -Value 'MDMP not a real dump' -Encoding ASCII -NoNewline
  Set-Content -LiteralPath (Join-Path $dumpDir 'dz_ci_dumpcfg-notadump.dmp') -Value 'plain text, not a dump' -Encoding ASCII -NoNewline
  # A dump in a subfolder of its own: the search reads one level down.
  $subDump = Join-Path $dumpDir 'dz_ci_dumpcfg.exe-(PID-4321)-77'
  New-Item -ItemType Directory -Path $subDump -Force | Out-Null
  Set-Content -LiteralPath (Join-Path $subDump 'dz_ci_dumpcfg.exe_sub.dmp') -Value 'MDMP not a real dump either' -Encoding ASCII -NoNewline
  # A subfolder whose name ends in a dot, made through \\?\ as an attacker
  # would: .NET cannot open it by that name, so the search must NAME it as
  # not searched, never skip it in silence.
  $oddSub = Join-Path $dumpDir 'dz_ci_dumpcfg_hidden.'
  & cmd.exe /d /c ('mkdir "\\?\' + $oddSub + '" && echo MDMP> "\\?\' + $oddSub + '\dz_ci_dumpcfg.exe_odd.dmp"') 2>&1 | Out-Null
  Write-Host ('MEASURED: dot-ended subfolder listed by its parent: ' + [bool](@([IO.Directory]::GetDirectories($dumpDir) | Where-Object { $_.EndsWith('_hidden.') }).Count))
  # A subfolder named NUL, with a dump inside: Windows lists it, and asking
  # for it by name answers with the device. c83a4be called that answer churn
  # and printed [OK]; it is now named as a device name and never asked for.
  # What 5.1 answers is printed, for the backlog item that would search it
  # through \\?\ instead.
  $nulDir = Join-Path $dumpDir 'NUL'
  $c = Invoke-CiCmd ('mkdir "\\?\' + $nulDir + '" && echo MDMP> "\\?\' + $nulDir + '\dz_ci_dumpcfg.exe_nul.dmp"')
  if ($c.Code -ne 0) { throw ('could not make the NUL subfolder: ' + $c.Out) }
  $m = ''
  try { $m = 'listed ' + @(Get-ChildItem -LiteralPath $nulDir -Force -ErrorAction Stop).Count + ' item(s)' } catch { $m = 'threw ' + $_.Exception.GetType().FullName + ': ' + $_.Exception.Message }
  $m2 = ''
  try { $m2 = 'listed ' + @([IO.Directory]::GetFileSystemEntries('\\?\' + $nulDir)).Count + ' entry(ies)' } catch { $m2 = 'threw ' + $_.Exception.GetType().FullName + ': ' + $_.Exception.Message }
  Write-Host ('MEASURED: NUL subfolder listed by its parent: ' + [bool](@([IO.Directory]::GetDirectories($dumpDir) | Where-Object { $_.EndsWith('\NUL') }).Count) + '; Get-ChildItem -LiteralPath on it ' + $m + '; [IO.Directory]::GetFileSystemEntries through \\?\ ' + $m2)
  # MEASURED, for the backlog: does this Windows build still read a device
  # name with an extension (con.x) as the device? The tool refuses both
  # forms as Windows 10 does; Windows 11 reportedly opens con.x as a folder.
  New-Item -ItemType Directory -Path $devExt -Force | Out-Null
  [void](Invoke-CiCmd ('mkdir "\\?\' + (Join-Path $devExt 'con.x') + '"'))
  Write-Host ('MEASURED: Windows ' + [Environment]::OSVersion.Version + ' -- a folder named con.x, asked for by name: Directory.Exists=' + [IO.Directory]::Exists((Join-Path $devExt 'con.x')) + ', Test-Path=' + (Test-Path -LiteralPath (Join-Path $devExt 'con.x')) + ' (listed by its parent: ' + [bool](@([IO.Directory]::GetDirectories($devExt) | Where-Object { $_.EndsWith('\con.x') }).Count) + ')')
  # A dump-named file whose name ends in a dot.
  $c = Invoke-CiCmd ('echo MDMP> "\\?\' + (Join-Path $dumpDir 'dz_ci_dumpcfg-dot.dmp.') + '"')
  if ($c.Code -ne 0) { throw ('could not make the dot-ended dump file: ' + $c.Out) }
  # Junction subfolders to a folder holding a dump, never followed -- the dump
  # behind them must not be reported as searched. One named like nothing of
  # this program's ([INFO]); one named like its dump subfolder (a raised gap).
  New-Item -ItemType Directory -Path $jTarget -Force | Out-Null
  Set-Content -LiteralPath (Join-Path $jTarget 'dz_ci_dumpcfg.exe_far.dmp') -Value 'MDMP behind a junction' -Encoding ASCII -NoNewline
  $c = Invoke-CiCmd ('mklink /J "' + (Join-Path $dumpDir 'dz_ci_jn_other') + '" "' + $jTarget + '"')
  if ($c.Code -ne 0) { throw ('could not make the junction: ' + $c.Out) }
  $c = Invoke-CiCmd ('mklink /J "' + (Join-Path $dumpDir 'dz_ci_dumpcfg.exe-(PID-9)-9') + '" "' + $jTarget + '"')
  if ($c.Code -ne 0) { throw ('could not make the dump-named junction: ' + $c.Out) }
  # Warm-up, untimed, BEFORE any network plant: the first run compiles the
  # tool's reparse-tag reader (Add-Type) on the junctions above, which the
  # timed runs must not pay for -- and with nothing on the network planted
  # yet, it cannot leave a remembered failed connection behind either.
  New-Item -ItemType Directory -Path $mdw -Force | Out-Null
  [void](.\tools\lsass_dump_config.ps1 -MarkerDir $mdw -ImageName 'dz_ci_dumpcfg.exe')
  # A dump-named LINK to a network path: named with where it points, never
  # opened -- opening it would connect to that address. 192.0.2.1 is
  # TEST-NET-1 (RFC 5737): nothing answers there, so a connection attempt
  # shows as a stall, which the timing below measures.
  $c = Invoke-CiCmd ('mklink "' + (Join-Path $dumpDir 'dz_ci_dumpcfg-link.dmp') + '" "\\192.0.2.1\dz_ci\x.dmp"')
  if ($c.Code -ne 0) { throw ('could not make the file link: ' + $c.Out) }
  if (Test-Path -LiteralPath $tempSpe) {
    Write-Host ('[ SKIP ] the default-folder link plant: ' + $tempSpe + ' already exists on this runner, and this step does not touch what it did not make.')
  } else {
    $c = Invoke-CiCmd ('mklink /D "' + $tempSpe + '" "\\192.0.2.1\dz_ci_spe"')
    if ($c.Code -ne 0) { throw ('could not make the default-folder link: ' + $c.Out) }
    $tempSpeMade = $true
  }
  # A dump folder the REGISTRY names on a network path: never opened.
  New-Item -Path $werKey -Force | Out-Null
  New-ItemProperty -Path $werKey -Name 'DumpFolder' -Value '\\192.0.2.1\dz_ci_dumps' -PropertyType ExpandString -Force | Out-Null
  New-ItemProperty -Path $werKey -Name 'DumpType' -Value 2 -PropertyType DWord -Force | Out-Null
  Remove-Item $md -Recurse -Force -EA SilentlyContinue
  New-Item -ItemType Directory -Path $md | Out-Null
  # The control: how long THIS runner takes to give up on an address where
  # nothing answers, asked before the timed runs and again after them (a
  # cached failure would make the second fast). It asks 198.51.100.1
  # (TEST-NET-2), never the planted 192.0.2.1, so the plants cannot shorten
  # it. The timing proof holds only when both are slow.
  # Each control asks its OWN address: #329's first run asked the same one
  # twice, and the second answered in 0 s from Windows' memory of the first
  # failure, which voided the proof.
  $timeCtl = {
    param([string]$Addr)
    $w = [Diagnostics.Stopwatch]::StartNew()
    $ans = $false
    try { $ans = [IO.Directory]::Exists('\\' + $Addr + '\dz_ci_ctl') } catch { }
    $w.Stop()
    Write-Host ('MEASURED: control -- asking for \\' + $Addr + '\dz_ci_ctl took ' + [Math]::Round($w.Elapsed.TotalSeconds, 1) + ' s (answer: ' + $ans + ')')
    $w.Elapsed.TotalSeconds
  }
  $ctl1 = & $timeCtl '198.51.100.1'
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $p = (.\tools\lsass_dump_config.ps1 -MarkerDir $md -ImageName 'dz_ci_dumpcfg.exe') -join "`n"
  $sw.Stop()
  Write-Host $p
  Write-Host ('MEASURED: the run with two network paths planted took ' + [Math]::Round($sw.Elapsed.TotalSeconds, 1) + ' s')
  $miss = New-Object System.Collections.ArrayList
  if ($p -notmatch '\[WARNING\] Dump search for dz_ci_dumpcfg\.exe NOT performed in full -- .*\\NUL has a name Windows reads as a device') { [void]$miss.Add('the NUL subfolder was not named as a device name') }
  if ($p -notmatch '\[CRITICAL\] A memory dump of dz_ci_dumpcfg\.exe is on disk: .*dz_ci_dumpcfg-dot\.dmp\., .*It was not opened: its name ends in a character this check cannot open it by') { [void]$miss.Add('the dot-ended dump file was not reported as an unread dump, saying why') }
  if ($p -notmatch '\[CRITICAL\] A memory dump of dz_ci_dumpcfg\.exe is on disk: .*dz_ci_dumpcfg-link\.dmp, .*It was not opened: a link, not followed; it points to .*192\.0\.2\.1') { [void]$miss.Add('the link named like a dump was not reported as an unread link with where it points') }
  if ($p -notmatch '\[INFO\] Dump search for dz_ci_dumpcfg\.exe: .*dz_ci_jn_other: a link, not followed; it points to .*dz_ci_dumpcfg_jtarget -- named, not searched') { [void]$miss.Add('the junction subfolder was not named in [INFO] as a link with where it points') }
  if ($p -notmatch '\[WARNING\] Dump search for dz_ci_dumpcfg\.exe NOT performed in full -- .*dz_ci_dumpcfg\.exe-\(PID-9\)-9: a link, not followed; it points to .*dz_ci_dumpcfg_jtarget') { [void]$miss.Add('the junction named like a dump subfolder was not a raised gap') }
  if ($p -notmatch '\[WARNING\] dz_ci_dumpcfg\.exe is configured to have its memory DUMPED when it exits: .*writing to %TEMP%\\dz_ci_dumpcfg_dumps \(DumpType 2\)') { [void]$miss.Add('the REG_EXPAND_SZ dump folder was not printed as stored (it was expanded in this account''s environment)') }
  if ($tempSpeMade -and $p -notmatch ('\[WARNING\] Dump search for dz_ci_dumpcfg\.exe NOT performed in full -- .*Silent Process Exit has a link on its path \(.*Silent Process Exit leads to \\\\192\.0\.2\.1\\dz_ci_spe\), and that path is not a plain path on a local drive')) { [void]$miss.Add('the DEFAULT dump folder planted as a link to a share was not refused with where it leads') }
  if ($p -match 'dz_ci_dumpcfg\.exe_far\.dmp') { [void]$miss.Add('the dump behind the junction was reported: the junction was followed') }
  if ($p -notmatch '\[WARNING\] Dump search for dz_ci_dumpcfg\.exe NOT performed in full -- \\\\192\.0\.2\.1\\dz_ci_dumps is not a plain path on a local drive') { [void]$miss.Add('the network dump folder from the registry was not named as not opened') }
  # Folders reached THROUGH a link on their path (a second test image): a
  # junction to a local folder is walked to its target and searched; a
  # directory link to a share is refused, and the line says where it leads.
  New-Item -ItemType Directory -Path (Join-Path $linkRoot 'real\sub') -Force | Out-Null
  Set-Content -LiteralPath (Join-Path $linkRoot 'real\sub\dz_ci_dumpcfg2.exe_j.dmp') -Value 'MDMP reached through a junction' -Encoding ASCII -NoNewline
  $c = Invoke-CiCmd ('mklink /J "' + (Join-Path $linkRoot 'jn') + '" "' + (Join-Path $linkRoot 'real') + '"')
  if ($c.Code -ne 0) { throw ('could not make the path junction: ' + $c.Out) }
  $c = Invoke-CiCmd ('mklink /D "' + (Join-Path $linkRoot 'net') + '" "\\192.0.2.1\dz_ci_share"')
  if ($c.Code -ne 0) { throw ('could not make the directory link to a share: ' + $c.Out) }
  $tShown = @()
  foreach ($ln in @('jn', 'net')) {
    try { $tShown += ($ln + ': ' + ((@((Get-Item -LiteralPath (Join-Path $linkRoot $ln) -Force -ErrorAction Stop).Target) | ForEach-Object { [string]$_ }) -join '; ')) }
    catch { $tShown += ($ln + ': threw ' + $_.Exception.Message) }
  }
  Write-Host ('MEASURED: what 5.1 reads as the link targets -- ' + ($tShown -join ' | '))
  New-Item -Path $werKey2 -Force | Out-Null
  New-ItemProperty -Path $werKey2 -Name 'DumpFolder' -Value (Join-Path $linkRoot 'jn\sub') -PropertyType ExpandString -Force | Out-Null
  New-Item -Path $spe2 -Force | Out-Null
  New-ItemProperty -Path $spe2 -Name 'ReportingMode' -Value 2 -PropertyType DWord -Force | Out-Null
  New-ItemProperty -Path $spe2 -Name 'LocalDumpFolder' -Value (Join-Path $linkRoot 'net\dumps') -PropertyType String -Force | Out-Null
  # Its own marker folder: the first image's markers are asserted below.
  New-Item -ItemType Directory -Path $md2 -Force | Out-Null
  $sw2 = [Diagnostics.Stopwatch]::StartNew()
  $p2 = (.\tools\lsass_dump_config.ps1 -MarkerDir $md2 -ImageName 'dz_ci_dumpcfg2.exe') -join "`n"
  $sw2.Stop()
  Write-Host $p2
  Write-Host ('MEASURED: the run with a link to a share on a dump folder''s path took ' + [Math]::Round($sw2.Elapsed.TotalSeconds, 1) + ' s')
  # The search lists the WALKED path: the junction's (checked) target.
  if ($p2 -notmatch '\[CRITICAL\] A memory dump of dz_ci_dumpcfg2\.exe is on disk: .*real\\sub\\dz_ci_dumpcfg2\.exe_j\.dmp') { [void]$miss.Add('the dump in a folder reached through a junction to a local folder was not found under the walked path') }
  if ($p2 -notmatch '\[WARNING\] Dump search for dz_ci_dumpcfg2\.exe NOT performed in full -- .*\\net\\dumps has a link on its path \(.*\\net leads to \\\\192\.0\.2\.1\\dz_ci_share\), and that path is not a plain path on a local drive') { [void]$miss.Add('the dump folder reached through a directory link to a share was not refused with where it leads') }
  # The third image: a short name over a dot-ended folder, and a folder
  # behind a step this account is denied with a link to a share past it.
  # #330's run measured that fsutil cannot set a short name on a dot-ended
  # folder (error 2: it does not take the \\?\ path). So the short name is
  # set on a plain folder, which is then renamed to the dot-ended name
  # through \\?\, and the step measures whether the short name survives.
  # #332's run measured that cmd's move renames the folder but DROPS the
  # short name. So the dot-ended folder is made through \\?\ and its short
  # name set through a HANDLE (SetFileShortNameW, which fsutil wraps; it
  # needs SeRestorePrivilege, enabled here). CI-only compiled code; a
  # declared SKIP if any step fails.
  $c = Invoke-CiCmd ('mkdir "\\?\' + $snDir + '" && echo MDMP> "\\?\' + $snDir + '\dz_ci_dumpcfg3.exe_sn.dmp"')
  if ($c.Code -ne 0) { throw ('could not make the dot-ended folder for the short name: ' + $c.Out) }
  $snMade = $false
  $snWhy = ''
  try {
    if (-not ('DzCi.ShortName' -as [type])) {
      Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
namespace DzCi {
    public static class ShortName {
        [StructLayout(LayoutKind.Sequential)] struct LUID { public uint lo; public int hi; }
        [StructLayout(LayoutKind.Sequential)] struct TOKEN_PRIVILEGES { public uint count; public LUID luid; public uint attrs; }
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr proc, uint access, out IntPtr token);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool LookupPrivilegeValueW(string sys, string name, out LUID luid);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr token, bool disable, ref TOKEN_PRIVILEGES np, uint len, IntPtr prev, IntPtr ret);
        [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool SetFileShortNameW(SafeFileHandle h, string shortName);
        // SeRestorePrivilege is enabled only around the call (attrs 2 =
        // ENABLED, 0 = disabled again), so the dump-search run later in this
        // process runs without it.
        static int Privilege(uint attrs) {
            IntPtr tok;
            if (!OpenProcessToken(GetCurrentProcess(), 0x28, out tok)) { return -Marshal.GetLastWin32Error(); }
            try {
                TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES(); tp.count = 1; tp.attrs = attrs;
                if (!LookupPrivilegeValueW(null, "SeRestorePrivilege", out tp.luid)) { return -Marshal.GetLastWin32Error(); }
                if (!AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) { return -Marshal.GetLastWin32Error(); }
                int e = Marshal.GetLastWin32Error(); if (e != 0) { return -e; }
                return 0;
            } finally { CloseHandle(tok); }
        }
        public static int Set(string extPath, string shortName) {
            int p = Privilege(2); if (p != 0) { return p; }
            try {
                // GENERIC_WRITE | DELETE, which SetFileShortNameW needs; share
                // none; OPEN_EXISTING; BACKUP_SEMANTICS for a folder handle.
                using (SafeFileHandle h = CreateFileW(extPath, 0x40000000 | 0x00010000, 0, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero)) {
                    if (h.IsInvalid) { return -Marshal.GetLastWin32Error(); }
                    if (!SetFileShortNameW(h, shortName)) { return -Marshal.GetLastWin32Error(); }
                }
                return 0;
            } finally { Privilege(0); }
        }
    }
}
'@
    }
    $rc = [DzCi.ShortName]::Set(('\\?\' + $snDir), 'DZCISN~1')
    $snWhy = 'SetFileShortNameW through a handle returned ' + $rc + $(if ($rc -lt 0) { ' (Win32 error ' + (-$rc) + ')' } else { '' })
  } catch { $snWhy = 'the short-name setter could not be compiled or run: ' + $_.Exception.Message }
  $byShort = @(); try { $byShort = @([IO.Directory]::GetFileSystemEntries($env:TEMP, 'DZCISN~1') | ForEach-Object { [IO.Path]::GetFileName($_) }) } catch { }
  Write-Host ('MEASURED: ' + $snWhy + '; the short name DZCISN~1 now stands for: ' + $(if ($byShort.Count) { ($byShort -join ', ') } else { 'nothing' }))
  $snMade = ($byShort -ccontains 'dz_ci_sn.')
  # A deny that never inherits, so no inheritance pass ever walks the link:
  # this account may not list the folder. The link's own attributes stay
  # readable, so the walk reaches the step and is refused its name on disk
  # (FindFirstFileW lists the folder): the denied-name path, on Windows.
  New-Item -ItemType Directory -Path $denyRoot -Force | Out-Null
  $c1 = Invoke-CiCmd ('icacls "' + $denyRoot + '" /deny *' + $sid + ':(RD)')
  $c2 = Invoke-CiCmd ('mklink /D "' + $denyInner + '" "\\192.0.2.2\dz_ci_deny"')
  Write-Host ('MEASURED: the denied-step plant -- deny list on the folder: exit ' + $c1.Code + ' (' + $c1.Out + '); the link inside: exit ' + $c2.Code + ' (' + $c2.Out + ')')
  $denyMade = ($c1.Code -eq 0 -and $c2.Code -eq 0)
  New-Item -Path $spe3 -Force | Out-Null
  New-ItemProperty -Path $spe3 -Name 'ReportingMode' -Value 2 -PropertyType DWord -Force | Out-Null
  New-ItemProperty -Path $spe3 -Name 'LocalDumpFolder' -Value (Join-Path $denyInner 'dumps') -PropertyType String -Force | Out-Null
  New-Item -Path $werKey3 -Force | Out-Null
  New-ItemProperty -Path $werKey3 -Name 'DumpFolder' -Value (Join-Path $env:TEMP 'DZCISN~1') -PropertyType ExpandString -Force | Out-Null
  New-Item -ItemType Directory -Path $md3 -Force | Out-Null
  $sw3 = [Diagnostics.Stopwatch]::StartNew()
  $p3 = (.\tools\lsass_dump_config.ps1 -MarkerDir $md3 -ImageName 'dz_ci_dumpcfg3.exe') -join "`n"
  $sw3.Stop()
  Write-Host $p3
  Write-Host ('MEASURED: the run with a short name and a denied step took ' + [Math]::Round($sw3.Elapsed.TotalSeconds, 1) + ' s')
  if ($snMade) {
    if ($p3 -notmatch 'DZCISN~1 has a folder written DZCISN~1 whose name on disk, dz_ci_sn\., ends in a character this check cannot open it by') { [void]$miss.Add('the folder named by a short name over a dot-ended name was not refused, naming both') }
    if ($p3 -match 'dz_ci_dumpcfg3\.exe_sn\.dmp') { [void]$miss.Add('the dump behind the short name was reported as searched') }
  } else {
    Write-Host '[ SKIP ] the short-name plant: no folder named dz_ci_sn. carries the short name DZCISN~1 on this runner (measured above); the self-test covers the rule.'
  }
  if ($denyMade) {
    if ($p3 -notmatch 'NOT performed in full -- .*dz_ci_deny\\inner\\dumps could not be checked for a link on its path: .*dz_ci_deny\\inner did not answer \(its name on disk could not be read \(access denied\)\)') { [void]$miss.Add('the folder behind a step whose name on disk is refused was not refused as unchecked') }
  } else {
    Write-Host '[ SKIP ] the denied-step plant: the link inside the denied folder could not be made (printed above); the self-test covers the rule.'
  }
  # The search lists the WALKED path: under an 8.3 TEMP the files it names
  # carry the long name, never the ~ form as written.
  if ($env:TEMP -match '~') {
    if ($p -match 'is on disk: [^\r\n]*~[^\r\n]*dz_ci_dumpcfg-1234\.dmp') { [void]$miss.Add('the dump was found under the 8.3 path as written, not under the walked long one') }
  } else {
    Write-Host ('[ SKIP ] the walked-long-path check: TEMP on this runner (' + $env:TEMP + ') has no 8.3 short name in it; the self-test covers the rule.')
  }
  # The compiled reader itself, on real files (it is loaded in this process
  # now): a link is never followed (-1), a dump header reads 1, a non-dump
  # reads 0, and a read allowed through a reparse point reads the data.
  $dio = 'DozeSec.DumpIo' -as [type]
  $rwS = 0
  if ($null -eq $dio) { [void]$miss.Add('the compiled reader was not loaded after the runs') }
  else {
    $rw = [Diagnostics.Stopwatch]::StartNew()
    $rl = $dio::ReadHead(('\\?\' + (Join-Path $dumpDir 'dz_ci_dumpcfg-link.dmp')), $false)
    $rw.Stop()
    $rwS = $rw.Elapsed.TotalSeconds
    $rd = $dio::ReadHead(('\\?\' + (Join-Path $dumpDir 'dz_ci_dumpcfg-1234.dmp')), $false)
    $rn = $dio::ReadHead(('\\?\' + (Join-Path $dumpDir 'dz_ci_dumpcfg-notadump.dmp')), $false)
    $ra = $dio::ReadHead(('\\?\' + (Join-Path $dumpDir 'dz_ci_dumpcfg-1234.dmp')), $true)
    Write-Host ('MEASURED: the compiled header reader -- the link to a share: ' + $rl + ' (' + [Math]::Round($rw.Elapsed.TotalSeconds, 1) + ' s); a dump: ' + $rd + '; a non-dump: ' + $rn + '; a dump read with reparse points allowed: ' + $ra)
    if ($rl -ne -1) { [void]$miss.Add('the header reader did not refuse a link (' + $rl + ')') }
    if ($rd -ne 1 -or $rn -ne 0 -or $ra -ne 1) { [void]$miss.Add('the header reader misread a plain file (dump ' + $rd + ', non-dump ' + $rn + ', allowed ' + $ra + ')') }
    $er = 0
    $dn = $dio::DiskName(('\\?\' + $env:TEMP), [ref]$er)
    Write-Host ('MEASURED: the name on disk of TEMP (' + $env:TEMP + '): ' + $dn + ' (error ' + $er + ')')
    if (-not $dn) { [void]$miss.Add('the name reader could not read TEMP''s name on disk (error ' + $er + ')') }
  }
  $ctl2 = & $timeCtl '203.0.113.1'
  $ref = [Math]::Min($ctl1, $ctl2)
  if ($ref -ge 5) {
    foreach ($run in @(@{ N = 'the first image''s run'; S = $sw.Elapsed.TotalSeconds }, @{ N = 'the link run'; S = $sw2.Elapsed.TotalSeconds }, @{ N = 'the short-name and denied-step run'; S = $sw3.Elapsed.TotalSeconds }, @{ N = 'the compiled reader''s read of the link to a share'; S = $rwS })) {
      if ($run.S -ge ($ref / 2)) { [void]$miss.Add($run.N + ' took ' + [Math]::Round($run.S, 1) + ' s, against ' + [Math]::Round($ref, 1) + ' s for one failed connection attempt: something tried to reach a planted address') }
    }
  } else {
    Write-Host ('[ SKIP ] the no-connection timing proof: this runner gave up on an address where nothing answers in ' + [Math]::Round($ref, 1) + ' s (the faster of two controls), so a fast run would not show that nothing tried to connect. The refusals are still asserted by their lines.')
  }
  if ($miss.Count -gt 0) { throw ('unmet: ' + ($miss -join '; ')) }
  # The rest of the assertions read the FIRST image's run.
  if ($p -notmatch '\[WARNING\] Silent-process-exit monitoring is ENABLED for dz_ci_dumpcfg\.exe: .*GlobalFlag = 0x200 has the 0x200 flag set') { throw "the planted GlobalFlag was not read from a real REG_DWORD: $p" }
  if ($p -notmatch '\[WARNING\] dz_ci_dumpcfg\.exe is configured to have its memory DUMPED when it exits: .*writing to %TEMP%\\dz_ci_dumpcfg_dumps') { throw "the planted dump setting was not reported with its folder: $p" }
  if ($p -notmatch '\[CRITICAL\] A memory dump of dz_ci_dumpcfg\.exe is on disk: .*dz_ci_dumpcfg-1234\.dmp') { throw "the planted dump file was not found where the setting points: $p" }
  if ($p -notmatch '\[WARNING\] A file named like a memory dump of dz_ci_dumpcfg\.exe is on disk, but it is not one: .*dz_ci_dumpcfg-notadump\.dmp') { throw "a file named like a dump without a minidump header was not reported as that: $p" }
  if ($p -notmatch '\[CRITICAL\] A memory dump of dz_ci_dumpcfg\.exe is on disk: .*dz_ci_dumpcfg\.exe-\(PID-4321\)-77\\dz_ci_dumpcfg\.exe_sub\.dmp') { throw "a dump in a subfolder of the dump folder was not found: $p" }
  if ($p -notmatch '\[WARNING\] Dump search for dz_ci_dumpcfg\.exe NOT performed in full -- .*dz_ci_dumpcfg_hidden\. has a name this check cannot open') { throw "a dot-ended subfolder of the dump folder was not named as unsearched: $p" }
  if ((Get-Content (Join-Path $md 'dz_lsadump_gap.txt') -EA SilentlyContinue) -notmatch 'WARNING') { throw 'the unsearched subfolder did not write the gap marker' }
  if ($p -notmatch '\[INFO\] Image File Execution Options\\dz_ci_dumpcfg\.exe\\AuditLevel = 8 -- the LSA-protection audit setting') { throw "AuditLevel was not named as the ordinary setting: $p" }
  if ((Get-Content (Join-Path $md 'dz_lsadump.txt')).Trim() -ne 'CRITICAL') { throw 'the dump file did not drive a CRITICAL marker' }
  if ($p -match 'credential|LSASS') { throw 'the test image borrowed LSASS''s wording' }
  Write-Host 'lsass_dump_config live OK: a real REG_DWORD GlobalFlag, a dump setting and a dump file are all graded, on a test image'
} finally {
  # Every removal runs whatever an earlier one printed (Invoke-CiCmd), and a
  # failure of one cannot replace the step's real error.
  $ErrorActionPreference = 'Continue'
  Remove-Item -Path $ifeo, $spe, $werKey, $spe2, $werKey2, $spe3, $werKey3 -Recurse -Force -EA SilentlyContinue
  # The denied folder: the link first (its own rights were never touched),
  # then the folder's deny (nothing is inside it any more to be walked).
  $u2 = Invoke-CiCmd ('rmdir "' + $denyInner + '"')
  $u3 = Invoke-CiCmd ('icacls "' + $denyRoot + '" /remove:d *' + $sid)
  Write-Host ('cleanup of the denied-step plant: link removed ' + $u2.Code + ' (' + $u2.Out + '), folder deny removed ' + $u3.Code + ' (' + $u3.Out + ')')
  [void](Invoke-CiCmd ('rmdir /s /q "\\?\' + $snDir + '"'))
  if (-not $werRootWasThere) { Remove-Item -Path $werRoot -Recurse -Force -EA SilentlyContinue }
  # The junction first, by cmd: Remove-Item -Recurse on 5.1 can follow a
  # junction and empty its target. The odd names go through \\?\; Remove-Item
  # cannot open them.
  [void](Invoke-CiCmd ('rmdir "' + (Join-Path $dumpDir 'dz_ci_jn_other') + '"'))
  [void](Invoke-CiCmd ('rmdir "' + (Join-Path $dumpDir 'dz_ci_dumpcfg.exe-(PID-9)-9') + '"'))
  if ($tempSpeMade) { [void](Invoke-CiCmd ('rmdir "' + $tempSpe + '"')) }
  [void](Invoke-CiCmd ('rmdir "' + (Join-Path $linkRoot 'jn') + '"'))
  [void](Invoke-CiCmd ('rmdir "' + (Join-Path $linkRoot 'net') + '"'))
  [void](Invoke-CiCmd ('rmdir /s /q "\\?\' + (Join-Path $dumpDir 'dz_ci_dumpcfg_hidden.') + '"'))
  [void](Invoke-CiCmd ('rmdir /s /q "\\?\' + (Join-Path $dumpDir 'NUL') + '"'))
  [void](Invoke-CiCmd ('del /f /q "\\?\' + (Join-Path $dumpDir 'dz_ci_dumpcfg-dot.dmp.') + '"'))
  Remove-Item -Path $dumpDir, $jTarget, $linkRoot -Recurse -Force -EA SilentlyContinue
  [void](Invoke-CiCmd ('rmdir /s /q "\\?\' + (Join-Path $devExt 'con.x') + '"'))
  Remove-Item $md, $md2, $md3, $mdw, $devExt, $denyRoot -Recurse -Force -EA SilentlyContinue
}
# This step's own cleanup is CHECKED, not assumed: -EA
# SilentlyContinue hides a failed removal, and a leftover key would
# make every later run of this job start dirty.
foreach ($k in @($ifeo, $spe, $werKey, $spe2, $werKey2, $spe3, $werKey3)) { if (Test-Path $k) { throw "this step did not clean up after itself: $k still exists" } }
if ($tempSpeMade -and (Test-Path -LiteralPath $tempSpe)) { throw "this step did not clean up after itself: $tempSpe still exists" }
if ([IO.Directory]::Exists('\\?\' + $snDir)) { throw "this step did not clean up after itself: $snDir still exists" }
foreach ($x in @($dumpDir, $jTarget, $linkRoot, $devExt, $denyRoot)) { if (Test-Path $x) { throw "this step did not clean up after itself: $x still exists" } }
if (-not $werRootWasThere -and (Test-Path $werRoot)) { throw 'this step left a LocalDumps key the runner did not have' }
# The real LSASS keys must be untouched by this step.
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\lsass.exe') { throw 'this step must never create the SilentProcessExit key for the real lsass.exe' }
exit 0
