# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It reads the signatures in the runner's real System32 and SysWOW64, and
# builds a scratch folder C:\dz_ci_sig_<pid> of altered and re-signed copies
# (removed in finally and proven gone). For a moment it makes the runner trust
# a test certificate, and removes it. Nothing in a real system folder is
# touched. It lives in .github/ so it never reaches a USB stick.
# A terminating error ends this body with exit 1. A statement-terminating
# error inside `try { } finally { $ErrorActionPreference = 'Continue' }`
# otherwise resumes AFTER the finally, and the body runs its own exit 0:
# #327's 18k step read success that way. lint.yml enforces this line.
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
$ErrorActionPreference = 'Stop'
$st = (.\tools\system_sig_check.ps1 -SelfTest) -join "`n"
if ($LASTEXITCODE -ne 0) { Write-Host $st; throw 'system_sig_check -SelfTest failed' }
$n = @($st -split "`n" | Where-Object { $_ -match '^\[OK\]   ' }).Count
if ($n -lt 106) { throw "system_sig_check self-test ran only $n case(s)" }
function RunS([hashtable]$Extra) {
  $md = Join-Path $env:TEMP ("dz_ci_sig_{0}_{1}" -f $PID, [guid]::NewGuid().ToString('N').Substring(0, 6)); New-Item -ItemType Directory -Path $md -Force | Out-Null
  try {
    $o = (& .\tools\system_sig_check.ps1 -MarkerDir $md @Extra) -join "`n"; Write-Host $o
    if ($o -match 'is not recognized|CategoryInfo') { throw "PowerShell error text: $o" }
    if (-not (Test-Path (Join-Path $md 'dz_syssig_done.txt'))) { throw "no done marker: $o" }
    return @{ Out = $o; Markers = (@(Get-ChildItem $md -Filter 'dz_*.txt' | Where-Object { $_.Name -notlike '*_done.txt' } | ForEach-Object { $_.BaseName } | Sort-Object) -join ',') }
  } finally { Remove-Item $md -Recurse -Force -EA SilentlyContinue }
}
# LIVE: the runner's own folders. The runner image carries Docker's unsigned
# programs there; every raised line must be one of them, and nothing else.
$sw = [Diagnostics.Stopwatch]::StartNew()
$r = RunS @{}
Write-Host "MEASURED: every signature in the runner's System32 and SysWOW64: markers [$($r.Markers)] in $([int]$sw.Elapsed.TotalSeconds) s"
$raised = @($r.Out -split "`n" | Where-Object { $_ -match '^\[(CRITICAL|WARNING)\]' })
$else = @($raised | Where-Object { $_ -notmatch '^\[WARNING\] C:\\Windows\\(System32|SysWOW64)\\docker[a-z-]*\.exe is a program in a Windows system folder, and it has no signature; Windows keeps no program of this name' })
if ($else.Count) { throw ("the runner's own system folders raised more than Docker: " + ($else -join ' | ')) }
if ($r.Markers -ne $(if ($raised.Count) { 'dz_syssig_odd' } else { '' })) { throw "markers [$($r.Markers)] do not match the $($raised.Count) raised line(s)" }
if ($r.Out -notmatch '(\d+) programs read') { throw 'the count of programs read is missing' }
if ([int]$Matches[1] -lt 600) { throw "only $($Matches[1]) programs were read, and System32 alone holds over 600" }
$dir = "C:\dz_ci_sig_$PID"; $sys = Join-Path $env:SystemRoot 'System32'
$cert = $null; $root = $null
try {
  New-Item -ItemType Directory -Path "$dir\a" -Force | Out-Null
  $w = @{ Dirs = @("$dir\a") }
  foreach ($f in 'cmd.exe', 'wermgr.exe', 'systeminfo.exe') { Copy-Item -LiteralPath (Join-Path $sys $f) -Destination "$dir\a" }
  $r = RunS $w
  if ($r.Markers -or $r.Out -notmatch '(?m)^\[OK\] .*\(3 programs read') { throw "genuine copies did not read clean: [$($r.Markers)] $($r.Out)" }
  function Want([string]$Name, [string]$Marker, [string]$Like) {
    $q = RunS $w
    if ($q.Markers -ne $Marker -or $q.Out -notmatch $Like) { throw "${Name}: wanted $Marker and /$Like/, got [$($q.Markers)] $($q.Out)" }
    Write-Host "  ok: $Name -> $Marker"
  }
  $crit = '(?m)^\[CRITICAL\] ' + [regex]::Escape("$dir\a\wermgr.exe") + ' is not the file Windows put there: .*'
  # One byte changed, in a part of the file the signature covers.
  $bytes = [IO.File]::ReadAllBytes((Join-Path $sys 'wermgr.exe')); $bytes[0x50] = $bytes[0x50] -bxor 0xFF
  [IO.File]::WriteAllBytes("$dir\a\wermgr.exe", $bytes)
  Want 'wermgr.exe with one byte changed' 'dz_syssig_hit' ($crit + 'SHA256 [0-9A-F]{64}')
  # A cmd.exe altered the same way: signed through a catalog alone.
  $bytes = [IO.File]::ReadAllBytes((Join-Path $sys 'cmd.exe')); $bytes[0x50] = $bytes[0x50] -bxor 0xFF
  [IO.File]::WriteAllBytes("$dir\a\wermgr.exe", $bytes)
  Want 'an altered cmd.exe under the name wermgr.exe' 'dz_syssig_hit' $crit
  # The same bytes under a name Windows does not have.
  Move-Item -LiteralPath "$dir\a\wermgr.exe" -Destination "$dir\a\dz_ci_tool.exe"
  Want 'the same file under a name Windows does not have' 'dz_syssig_odd' ('(?m)^\[WARNING\] ' + [regex]::Escape("$dir\a\dz_ci_tool.exe") + ' .*Windows keeps no program of this name')
  Remove-Item -LiteralPath "$dir\a\dz_ci_tool.exe"
  # A made-up "Microsoft Windows", before and after this PC trusts it.
  [IO.File]::WriteAllBytes("$dir\a\wermgr.exe", $bytes)
  $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' -CertStoreLocation Cert:\CurrentUser\My
  $null = Set-AuthenticodeSignature -LiteralPath "$dir\a\wermgr.exe" -Certificate $cert
  Want 'signed by a made-up Microsoft Windows' 'dz_syssig_hit' ($crit + 'does not trust')
  $root = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine'); $root.Open('ReadWrite'); $root.Add($cert)
  if ((Get-AuthenticodeSignature -LiteralPath "$dir\a\wermgr.exe").Status -ne 'Valid') { throw 'the made-up signer is not Valid, so the next case proves nothing' }
  Want 'the same, trusted by this PC (the signature reads Valid)' 'dz_syssig_hit' ($crit + 'validly signed, but not as part of Windows')
  Move-Item -LiteralPath "$dir\a\wermgr.exe" -Destination "$dir\a\dz_ci_tool.exe"
  Want 'the same under a name Windows does not have' 'dz_syssig_odd' '(?m)^\[WARNING\] .*dz_ci_tool\.exe .*that name is made up'
  $root.Remove($cert); $root.Close(); $root = $null
  Remove-Item -LiteralPath ('Cert:\CurrentUser\My\' + $cert.Thumbprint) -Force
  # The same trick with the name on Microsoft's own tools.
  $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' -CertStoreLocation Cert:\CurrentUser\My
  $root = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine'); $root.Open('ReadWrite'); $root.Add($cert)
  [IO.File]::WriteAllBytes("$dir\a\dz_ci_tool.exe", $bytes)
  $null = Set-AuthenticodeSignature -LiteralPath "$dir\a\dz_ci_tool.exe" -Certificate $cert
  if ((Get-AuthenticodeSignature -LiteralPath "$dir\a\dz_ci_tool.exe").Status -ne 'Valid') { throw 'the made-up Microsoft Corporation is not Valid, so the next case proves nothing' }
  Want 'a made-up Microsoft Corporation this PC trusts, a name Windows does not have' 'dz_syssig_odd' '(?m)^\[WARNING\] .*dz_ci_tool\.exe .*that name is made up'
  Move-Item -LiteralPath "$dir\a\dz_ci_tool.exe" -Destination "$dir\a\wermgr.exe"
  Want 'the same over wermgr.exe' 'dz_syssig_hit' ($crit + 'that name is made up')
  $root.Remove($cert); $root.Close(); $root = $null
  Remove-Item -LiteralPath "$dir\a\wermgr.exe"
  # A real Microsoft tool that is not part of Windows, over a Windows name and
  # under its own.
  $msTool = @("$sys\vsjitdebugger.exe", "$sys\MpSigStub.exe", 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe') | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
  if (-not $msTool) { throw 'no Microsoft tool that is not part of Windows was found to copy' }
  Copy-Item -LiteralPath $msTool -Destination "$dir\a\dz_ci_mstool.exe"
  Want "a real Microsoft tool ($msTool) under a name of its own" '' '(?m)^\[INFO\] Validly signed, but not part of Windows .*dz_ci_mstool\.exe \(Microsoft Corporation\)'
  Move-Item -LiteralPath "$dir\a\dz_ci_mstool.exe" -Destination "$dir\a\wermgr.exe"
  Want 'the same over wermgr.exe' 'dz_syssig_odd' '(?m)^\[WARNING\] .*wermgr\.exe .*Windows has a program of this name'
  Remove-Item -LiteralPath "$dir\a\wermgr.exe"
  # setup.exe: Windows keeps its own in SysWOW64\InstallShield, not here.
  if (Test-Path -LiteralPath "$env:SystemRoot\SysWOW64\InstallShield\setup.exe") {
    [IO.File]::WriteAllBytes("$dir\a\setup.exe", $bytes)
    Want 'an unsigned setup.exe, which Windows keeps in another folder' 'dz_syssig_odd' '(?m)^\[WARNING\] .*setup\.exe .*Windows keeps a program of this name, in another folder'
    Remove-Item -LiteralPath "$dir\a\setup.exe"
  } else { throw 'SysWOW64\InstallShield\setup.exe is not on this image: choose another program Windows keeps elsewhere' }
  # explorer.exe: Windows keeps one in SysWOW64 and another beside System32.
  [IO.File]::WriteAllBytes("$dir\a\explorer.exe", $bytes)
  Want 'an unsigned explorer.exe' 'dz_syssig_hit' '(?m)^\[CRITICAL\] .*explorer\.exe is not the file Windows put there: '
  Remove-Item -LiteralPath "$dir\a\explorer.exe"
  # A link in place of a Windows program, to a file of the same name.
  New-Item -ItemType Directory -Path "$dir\b" -Force | Out-Null
  Copy-Item -LiteralPath "$sys\wermgr.exe" -Destination "$dir\b"
  $null = New-Item -ItemType SymbolicLink -Path "$dir\a\wermgr.exe" -Target "$dir\b\wermgr.exe"
  Want 'a link under the name wermgr.exe' 'dz_syssig_hit' ($crit + 'it is a link to another place')
  Remove-Item -LiteralPath "$dir\a\wermgr.exe" -Force
  # Another company's validly signed program: listed, or CRITICAL under a
  # Windows name.
  $other = @('C:\Program Files\Git\cmd\git.exe', 'C:\Program Files\nodejs\node.exe', 'C:\Program Files\7-Zip\7z.exe', 'C:\Program Files\PowerShell\7\pwsh.exe', 'C:\Program Files (x86)\Google\Chrome\Application\chrome.exe', 'C:\Program Files\Google\Chrome\Application\chrome.exe', 'C:\Program Files\Mozilla Firefox\firefox.exe') | Where-Object { Test-Path -LiteralPath $_ } | Where-Object { $s = Get-AuthenticodeSignature -LiteralPath $_; $s.Status -eq 'Valid' -and $s.SignerCertificate.Subject -notmatch 'O=Microsoft' } | Select-Object -First 1
  if (-not $other) { throw "no validly signed program of another company was found on this runner to copy" }
  Write-Host "  another company's program: $other"
  Copy-Item -LiteralPath $other -Destination "$dir\a\dz_ci_other.exe"
  Want 'another company''s signed program under its own name' '' '(?m)^\[INFO\] Validly signed, but not part of Windows .*dz_ci_other\.exe'
  Move-Item -LiteralPath "$dir\a\dz_ci_other.exe" -Destination "$dir\a\wermgr.exe"
  Want 'the same over wermgr.exe' 'dz_syssig_hit' ($crit + 'validly signed, but not as part of Windows')
  Remove-Item -LiteralPath "$dir\a\wermgr.exe"
  # The same under the name of a driver program Windows brings, taken from
  # this PC's own component store.
  $names = @{}; $drv = @{}
  foreach ($c in [IO.Directory]::GetDirectories("$env:SystemRoot\WinSxS")) { foreach ($p in [IO.Directory]::GetFiles($c, '*.exe')) { $k = [IO.Path]::GetFileName($p).ToLowerInvariant(); if ([IO.Path]::GetFileName($c) -match '\.inf_') { $drv[$k] = 1 } else { $names[$k] = 1 } } }
  $only = @($drv.Keys | Where-Object { -not $names.ContainsKey($_) } | Sort-Object)
  Write-Host ('MEASURED: program names the store holds only in a driver folder: ' + ($only -join ' '))
  if ($only.Count -eq 0) { throw 'no program name is held only by a driver folder, so the driver rule has nothing to match here' }
  Copy-Item -LiteralPath $other -Destination "$dir\a\$($only[0])"
  Want "another company's signed program under the driver program name $($only[0])" 'dz_syssig_odd' ('(?m)^\[WARNING\] .*' + [regex]::Escape($only[0]) + ' .*Windows brings a driver program of this name')
  [IO.File]::WriteAllBytes("$dir\a\$($only[0])", $bytes)
  Want 'an unsigned file under that name' 'dz_syssig_hit' ('(?m)^\[CRITICAL\] .*' + [regex]::Escape($only[0]) + ' is not the file Windows put there')
  Remove-Item -LiteralPath "$dir\a\$($only[0])"
  # What cannot be judged.
  [IO.File]::WriteAllText("$dir\a\wermgr.exe", 'not a program')
  Want 'a text file named wermgr.exe' 'dz_syssig_odd' '(?m)^\[WARNING\] .*wermgr\.exe is a program .*Windows cannot make sense of its signature'
  Copy-Item -LiteralPath (Join-Path $sys 'wermgr.exe') -Destination "$dir\a\wermgr.exe" -Force
  $hold = New-Object IO.FileStream("$dir\a\wermgr.exe", [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
  try { Want 'a program held open by another process' 'dz_syssig_gap' '(?m)^\[WARNING\] System program signature check NOT performed in full .*wermgr\.exe' } finally { $hold.Dispose() }
  $r = RunS @{ Dirs = @("$dir\a"); BudgetSeconds = -1 }
  if ($r.Markers -ne 'dz_syssig_gap' -or $r.Out -notmatch '3 program\(s\) not looked at') { throw "a spent time budget was not a gap: [$($r.Markers)] $($r.Out)" }
  $r = RunS @{ Dirs = @("$dir\nowhere", "$dir\a") }
  if ($r.Markers -ne 'dz_syssig_gap') { throw "a missing first folder was not a gap: [$($r.Markers)] $($r.Out)" }
  Write-Host 'system signatures: an altered, unsigned or falsely signed program under a Windows name is CRITICAL through the real reader, its genuine twins are clean, and what could not be judged is a gap'
} catch {
  Write-Host ("::error::" + $_.Exception.Message); throw
} finally {
  $ErrorActionPreference = 'Continue'
  if ($cert) {
    $rs = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine'); $rs.Open('ReadWrite'); $rs.Remove($cert)
    $left = @($rs.Certificates | Where-Object { $_.Thumbprint -eq $cert.Thumbprint }).Count; $rs.Close()
    Remove-Item -LiteralPath ('Cert:\CurrentUser\My\' + $cert.Thumbprint) -Force -EA SilentlyContinue
    if ($left) { throw 'cleanup failed: the test certificate is still trusted' }
  }
  if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force -EA SilentlyContinue }
  if (Test-Path -LiteralPath $dir) { throw "cleanup failed: the scratch folder $dir could not be removed" }
}
exit 0
