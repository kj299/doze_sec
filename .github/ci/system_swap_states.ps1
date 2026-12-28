# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It reads the runner's real System32 and SysWOW64 and builds a scratch folder
# C:\dz_ci_swap_<pid> holding copies of Windows programs under other names
# (removed in finally and proven gone). Nothing in a real system folder is
# touched. It lives in .github/ so it never reaches a USB stick.
# A terminating error ends this body with exit 1. A statement-terminating
# error inside `try { } finally { $ErrorActionPreference = 'Continue' }`
# otherwise resumes AFTER the finally, and the body runs its own exit 0:
# #327's 18k step read success that way. lint.yml enforces this line.
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
$ErrorActionPreference = 'Stop'
$st = (.\tools\system_swap_check.ps1 -SelfTest) -join "`n"
if ($LASTEXITCODE -ne 0) { Write-Host $st; throw 'system_swap_check -SelfTest failed' }
$n = @($st -split "`n" | Where-Object { $_ -match '^\[OK\]   ' }).Count
if ($n -lt 105) { throw "system_swap_check self-test ran only $n case(s)" }
function RunW([hashtable]$Extra) {
  $md = Join-Path $env:TEMP ("dz_ci_swap_{0}_{1}" -f $PID, [guid]::NewGuid().ToString('N').Substring(0, 6)); New-Item -ItemType Directory -Path $md -Force | Out-Null
  try {
    $o = (& .\tools\system_swap_check.ps1 -MarkerDir $md @Extra) -join "`n"; Write-Host $o
    if ($o -match 'is not recognized|CategoryInfo') { throw "PowerShell error text: $o" }
    if (-not (Test-Path (Join-Path $md 'dz_sysswap_done.txt'))) { throw "no done marker: $o" }
    return @{ Out = $o; Markers = (@(Get-ChildItem $md -Filter 'dz_*.txt' | Where-Object { $_.Name -notlike '*_done.txt' } | ForEach-Object { $_.BaseName } | Sort-Object) -join ',') }
  } finally { Remove-Item $md -Recurse -Force -EA SilentlyContinue }
}
# Windows' plain calls: a name ending in a space cannot be written otherwise.
Add-Type -TypeDefinition 'using System.Runtime.InteropServices; public static class DzCiRaw { [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] public static extern bool CopyFileW(string a, string b, bool f); [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] public static extern bool DeleteFileW(string a); }'
# LIVE: the runner's own folders. Nothing raised, and hundreds were read.
# Docker is the one product there whose names are not on the list.
$sw = [Diagnostics.Stopwatch]::StartNew()
$r = RunW @{}
Write-Host "MEASURED: the runner's System32 and SysWOW64: markers [$($r.Markers)] in $([int]$sw.Elapsed.TotalSeconds) s"
if ($r.Markers -or $r.Out -notmatch '(?m)^\[OK\] No shell or script runner was found under another name \((\d+) programs read') { throw "the runner's own system folders did not read clean: [$($r.Markers)] $($r.Out)" }
if ([int]$Matches[1] -lt 600) { throw "only $($Matches[1]) programs were read, and System32 alone holds over 600" }
$dir = "C:\dz_ci_swap_$PID"
$sys = Join-Path $env:SystemRoot 'System32'
try {
  New-Item -ItemType Directory -Path "$dir\a" -Force | Out-Null
  # The benign twins, copied with the names Windows gives them.
  foreach ($f in 'cmd.exe', 'wermgr.exe', 'systeminfo.exe', 'pcalua.exe', 'rundll32.exe', 'w32tm.exe') { Copy-Item -LiteralPath (Join-Path $sys $f) -Destination "$dir\a" }
  $w = @{ Dirs = @("$dir\a") }
  $r = RunW $w
  if ($r.Markers -or $r.Out -match 'listed, not cleared' -or $r.Out -notmatch '\(6 programs read') { throw "genuine copies did not read clean: [$($r.Markers)] $($r.Out)" }
  # The swap: real bytes, a valid Microsoft signature, another name.
  foreach ($c in @(@('cmd.exe', 'Cmd.Exe'), @('WindowsPowerShell\v1.0\powershell.exe', 'PowerShell.EXE'), @('mshta.exe', 'MSHTA.EXE'), @('rundll32.exe', 'RUNDLL32.EXE'), @('taskmgr.exe', 'Taskmgr.exe'))) {
    Copy-Item -LiteralPath (Join-Path $sys $c[0]) -Destination "$dir\a\wermgr.exe" -Force
    if ((Get-AuthenticodeSignature -LiteralPath "$dir\a\wermgr.exe").Status -ne 'Valid') { throw "$($c[0]) copied to wermgr.exe is not validly signed, so this case proves nothing" }
    $r = RunW $w
    if ($r.Markers -ne 'dz_sysswap_hit' -or $r.Out -notmatch ('(?m)^\[CRITICAL\] ' + [regex]::Escape("$dir\a\wermgr.exe") + ' was built as ' + [regex]::Escape($c[1]) + ':.*\(signature: Valid, CN=Microsoft Windows')) { throw "$($c[0]) under the name wermgr.exe was not the finding: [$($r.Markers)] $($r.Out)" }
  }
  # The same swap with one byte changed: its signature is gone, the name is not.
  $bytes = [IO.File]::ReadAllBytes((Join-Path $sys 'cmd.exe')); $bytes[0x50] = $bytes[0x50] -bxor 0xFF   # the DOS stub: the names stay
  [IO.File]::WriteAllBytes("$dir\a\wermgr.exe", $bytes)
  $r = RunW $w
  if ($r.Markers -ne 'dz_sysswap_hit' -or $r.Out -match 'signature: Valid') { throw "an altered cmd.exe under the name wermgr.exe was not the finding: [$($r.Markers)] $($r.Out)" }
  # Another program that is no shell: listed by name, nothing raised.
  Copy-Item -LiteralPath (Join-Path $sys 'systeminfo.exe') -Destination "$dir\a\wermgr.exe" -Force
  $r = RunW $w
  if ($r.Markers -or $r.Out -notmatch '(?m)^\[INFO\] Built under another name .*wermgr\.exe \(built as sysinfo\.exe\)') { throw "an ordinary mismatch was not listed: [$($r.Markers)] $($r.Out)" }
  Copy-Item -LiteralPath (Join-Path $sys 'wermgr.exe') -Destination "$dir\a\wermgr.exe" -Force
  # A link: judged by where it points, never opened.
  foreach ($c in @(@((Join-Path $sys 'calc.exe'), ''), @((Join-Path $sys 'cmd.exe'), 'dz_sysswap_hit'), @("$dir\elsewhere\calc.exe", 'dz_sysswap_odd'), @('..\elsewhere\calc.exe', 'dz_sysswap_odd'), @(('..\..' + (Split-Path -Path $sys -NoQualifier).TrimEnd('\') + '\calc.exe'), ''))) {
    # cmd's own command: New-Item asks for a target that exists.
    & cmd.exe /c mklink "$dir\a\calc.exe" $c[0] | Out-Null
    if ((Get-Item -LiteralPath "$dir\a\calc.exe" -Force).LinkType -ne 'SymbolicLink') { throw 'the link was not made, so this case proves nothing' }
    $r = RunW $w
    Write-Host ("MEASURED: a link to $($c[0]) is read as " + (Get-Item -LiteralPath "$dir\a\calc.exe" -Force).Target)
    if ($r.Markers -ne $c[1] -or $r.Out -notmatch ('a\\calc\.exe (->|is a link to) .*' + [regex]::Escape($c[0].TrimStart('.', '\')))) { throw "a link to $($c[0]) read as [$($r.Markers)], expected [$($c[1])]: $($r.Out)" }
    [IO.File]::Delete("$dir\a\calc.exe")
  }
  # pcalua.exe carries no built-in name: a copy is known by its bytes.
  Copy-Item -LiteralPath (Join-Path $sys 'pcalua.exe') -Destination "$dir\a\edit.exe" -Force
  $r = RunW $w
  if ($r.Markers -ne 'dz_sysswap_hit' -or $r.Out -notmatch 'edit\.exe is a copy of .*pcalua\.exe' -or $r.Out -match 'a\\pcalua\.exe is a copy') { throw "a copy of pcalua.exe was not the finding: [$($r.Markers)] $($r.Out)" }
  Remove-Item -LiteralPath "$dir\a\edit.exe" -Force
  # A name ending in a space: Windows would open the file beside it.
  if (-not [DzCiRaw]::CopyFileW((Join-Path $sys "cmd.exe"), "\\?\$dir\a\wermgr.exe ", $true)) { throw "the file with a trailing space could not be made: error $([Runtime.InteropServices.Marshal]::GetLastWin32Error())" }
  try {
    $names = @(Get-ChildItem -LiteralPath "$dir\a" -Force | ForEach-Object { '[' + $_.Name + ']' }) -join ' '
    Write-Host "MEASURED: the folder lists $names"
    if ($names -notmatch 'wermgr\.exe \]') { throw "the file with a trailing space was not made, so this case proves nothing: $names" }
    $r = RunW $w
    if ($r.Markers -ne 'dz_sysswap_odd' -or $r.Out -notmatch 'has a name ending in a space or a dot') { throw "a trailing space was not the warning: [$($r.Markers)] $($r.Out)" }
  } finally { $null = [DzCiRaw]::DeleteFileW("\\?\$dir\a\wermgr.exe ") }
  # A DOS program is no gap: its header points past its own end.
  $dos = New-Object byte[] 4096; $dos[0] = 0x4D; $dos[1] = 0x5A; $dos[0x3E] = 0x7F
  [IO.File]::WriteAllBytes("$dir\a\old.exe", $dos)
  $r = RunW $w
  if ($r.Markers -or $r.Out -notmatch 'Carry no built-in name.*old\.exe') { throw "a DOS program was not merely listed: [$($r.Markers)] $($r.Out)" }
  Remove-Item -LiteralPath "$dir\a\old.exe" -Force
  # Held open by another program: a raised gap, never [OK].
  $hold = [IO.File]::Open("$dir\a\wermgr.exe", 'Open', 'Read', 'None')
  try { $r = RunW $w } finally { $hold.Dispose() }
  if ($r.Markers -ne 'dz_sysswap_gap' -or $r.Out -notmatch 'wermgr\.exe' -or $r.Out -match '(?m)^\[OK\]') { throw "a program that could not be read was not a gap: [$($r.Markers)] $($r.Out)" }
  # The budget: nothing looked at is never [OK].
  $r = RunW @{ Dirs = @("$dir\a"); BudgetSeconds = -1 }
  if ($r.Markers -ne 'dz_sysswap_gap' -or $r.Out -notmatch '6 program\(s\) not looked at') { throw "a spent time budget was not a gap: [$($r.Markers)] $($r.Out)" }
  $r = RunW @{ Dirs = @("$dir\nowhere", "$dir\a") }
  if ($r.Markers -ne 'dz_sysswap_gap') { throw "a missing first folder was not a gap: [$($r.Markers)] $($r.Out)" }
  Write-Host 'system swap: a shell under another name is CRITICAL through the real reader, its genuine twins are clean, and what could not be read is a gap'
} catch {
  Write-Host ("::error::" + $_.Exception.Message); throw
} finally {
  $ErrorActionPreference = 'Continue'
  if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force -EA SilentlyContinue }
  if (Test-Path -LiteralPath $dir) { throw "cleanup failed: the scratch folder $dir could not be removed" }
}
exit 0
