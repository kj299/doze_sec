# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It plants registry values under a scratch HKCU key, puts a deny ACL on one
# of them, and copies system binaries into a scratch folder; do not run it on
# a machine you use. It lives in .github/ so it never reaches a USB stick.
# A terminating error ends this body with exit 1. A statement-terminating
# error inside `try { } finally { $ErrorActionPreference = 'Continue' }`
# otherwise resumes AFTER the finally, and the body runs its own exit 0:
# #327's 18k step read success that way. lint.yml enforces this line.
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
$ErrorActionPreference = 'Stop'
$st = (.\tools\accessibility_backdoor_check.ps1 -SelfTest) -join "`n"
if ($LASTEXITCODE -ne 0) { Write-Host $st; throw 'accessibility_backdoor_check -SelfTest failed' }
$n = @($st -split "`n" | Where-Object { $_ -match '^\[OK\]   ' }).Count
if ($n -lt 65) { throw "accessibility_backdoor_check self-test ran only $n case(s)" }
function RunA([string]$Part, [hashtable]$Extra) {
  $md = Join-Path $env:TEMP ("dz_ci_accbd_{0}_{1}" -f $PID, [guid]::NewGuid().ToString('N').Substring(0, 6)); New-Item -ItemType Directory -Path $md -Force | Out-Null
  try {
    $o = (& .\tools\accessibility_backdoor_check.ps1 -Part $Part -MarkerDir $md @Extra) -join "`n"; Write-Host $o
    if ($o -match 'is not recognized|CategoryInfo') { throw "PowerShell error text: $o" }
    $sf = Join-Path $md $(if ($Part -eq 'Ifeo') { 'dz_accifeo_state.txt' } else { 'dz_accbin_state.txt' })
    return @{ Out = $o; State = $(if (Test-Path $sf) { (Get-Content $sf -Raw).Trim() } else { '' }); Markers = (@(Get-ChildItem $md -Filter 'dz_*.txt' | Where-Object { $_.Name -notlike '*_state.txt' } | ForEach-Object { $_.BaseName } | Sort-Object) -join ',') }
  } finally { Remove-Item $md -Recurse -Force -EA SilentlyContinue }
}
function Expect($r, [string]$State, [string]$Markers, [string]$What) { if ($r.State -ne $State -or $r.Markers -ne $Markers) { throw ("{0}: expected {1} [{2}], got {3} [{4}] -- {5}" -f $What, $State, $Markers, $r.State, $r.Markers, $r.Out) } }
# LIVE: this runner's real registry and System32. A clean image: no Debugger,
# every binary Windows' own.
$i = RunA 'Ifeo' @{}
Expect $i 'ifeo=clean' '' 'the runner''s own IFEO keys'
$b = RunA 'Binaries' @{ IfeoState = $i.State; DefenderMode = 'unknown' }
Write-Host "MEASURED: the runner's accessibility binaries and Defender history: $($b.State) [$($b.Markers)]"
if ($b.State -notmatch '^bins=ok,def=(none|na|gap)$') { throw "a clean runner's accessibility binaries did not read clean: $($b.State) [$($b.Markers)] $($b.Out)" }
if ($b.Out -notmatch '(?m)^sethc\.exe SHA256: [0-9A-F]{64}$') { throw "the sethc.exe hash line is gone: $($b.Out)" }
# Defender is ASKED whatever the mode (it keeps its history in passive mode);
# the mode only decides what a FAILED query means. So the answer here must be
# the same as the run above, never 'not consulted' because of the mode alone.
$r = RunA 'Binaries' @{ IfeoState = 'ifeo=clean'; DefenderMode = 'Passive Mode' }
if ($b.State -match 'def=none' -and $r.State -ne 'bins=ok,def=none') { throw "Defender answered under 'unknown' but was not asked under 'Passive Mode': $($r.State) $($r.Out)" }
if ($r.State -match 'def=gap') { throw "a failed Defender query was a raised gap although Defender is not the active antivirus: $($r.State)" }
# EVERY IFEO STATE through the real reader, on throwaway HKCU keys.
# Touches: registry:HKCU:\Software\dz_ci_accbd_<pid> (removed in finally).
$root = "HKCU:\Software\dz_ci_accbd_$PID"; $k = @{ KeyRoot = $root }
$ifeo = "$root\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
# On the Windows drive: RUNNER_TEMP is on D:, whose file system has no
# compression (measured), and one case compresses a copy as Windows does.
$tmpBase = Join-Path $env:SystemRoot 'Temp'
$scratch = Join-Path $tmpBase "dz_ci_accbd_$PID"
try {
  Expect (RunA 'Ifeo' $k) 'ifeo=gap' 'dz_accifeo_gap' 'no IFEO key at all (it exists on every Windows)'
  New-Item -Path $ifeo -Force | Out-Null
  Expect (RunA 'Ifeo' $k) 'ifeo=clean' '' 'the IFEO key with no accessibility subkeys'
  # The benign twin: a subkey with another value and no Debugger.
  New-Item -Path "$ifeo\osk.exe" -Force | Out-Null; Set-ItemProperty -Path "$ifeo\osk.exe" -Name MitigationOptions -Value 0 -Type DWord
  Expect (RunA 'Ifeo' $k) 'ifeo=clean' '' 'a subkey with no Debugger value (the benign twin)'
  # The malign twin.
  New-Item -Path "$ifeo\sethc.exe" -Force | Out-Null; Set-ItemProperty -Path "$ifeo\sethc.exe" -Name Debugger -Value 'C:\Windows\System32\cmd.exe'
  $r = RunA 'Ifeo' $k; Expect $r 'ifeo=hijack' 'dz_accifeo_hit' 'a Debugger on sethc.exe'
  if ($r.Out -notmatch '(?m)^\[CRITICAL\] IFEO Debugger hijack: sethc\.exe -> C:\\Windows\\System32\\cmd\.exe\r?$') { throw 'the IFEO finding wording changed' }
  # Section 17 states that verdict; it does not read the registry.
  $r = RunA 'Binaries' @{ IfeoState = 'ifeo=hijack'; DefenderMode = 'Passive Mode' }
  if ($r.Markers -notmatch 'dz_accbin_hit' -or $r.Out -notmatch '(?m)^\[CRITICAL\]\[T1546\.008\] IFEO Debugger hijack on an accessibility binary') { throw "Section 17 did not carry Section 13's hijack: [$($r.Markers)] $($r.Out)" }
  # THE READ THAT FAILS: one subkey denied to this account, beside the hijack.
  New-Item -Path "$ifeo\utilman.exe" -Force | Out-Null
  $denied = $false
  try {
    $acl = Get-Acl -Path "$ifeo\utilman.exe"
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl.AddAccessRule((New-Object Security.AccessControl.RegistryAccessRule($me, 'QueryValues, EnumerateSubKeys', 'Deny')))
    Set-Acl -Path "$ifeo\utilman.exe" -AclObject $acl
    try { $null = Get-Item -LiteralPath "$ifeo\utilman.exe" -ErrorAction Stop } catch { $denied = $true }
  } catch { Write-Host ("[ SKIP ] the deny ACL could not be set on this image ({0})" -f $_.Exception.Message) }
  if ($denied) {
    $r = RunA 'Ifeo' $k
    Expect $r 'ifeo=hijack+gap' 'dz_accifeo_gap,dz_accifeo_hit' 'a hijack beside a key that cannot be read'
    if ($r.Out -notmatch 'could not be read: utilman\.exe' -or $r.Out -match '(?m)^\[OK\]') { throw "the unreadable key was not named, or an [OK] was printed: $($r.Out)" }
    Write-Host 'accessibility: a key this account is denied is a raised gap beside the finding, never an all-clear'
  } else { Write-Host '[ SKIP ] denied-key case not run: this account can still read the key through the deny rule; the self-test pins the judgement' }
  # THE BINARIES through the real signature reader, on a scratch "System32".
  New-Item -ItemType Directory -Path $scratch -Force | Out-Null
  $sys = Join-Path $env:SystemRoot 'System32'
  foreach ($n in 'utilman.exe', 'osk.exe', 'Magnify.exe', 'Narrator.exe', 'DisplaySwitch.exe', 'AtBroker.exe', 'EaseOfAccessDialog.exe') { Copy-Item -LiteralPath (Join-Path $sys $n) -Destination $scratch }
  # sethc.exe is absent from the scratch folder: MISSING, never silence.
  $r = RunA 'Binaries' @{ IfeoState = 'ifeo=clean'; DefenderMode = 'Passive Mode'; SystemDir = $scratch }
  Write-Host "MEASURED: copies of the system binaries outside System32 read as: $($r.State) [$($r.Markers)]"
  if ($r.Markers -notmatch 'dz_accbin_missing' -or $r.Out -notmatch '(?m)^\[WARNING\] sethc\.exe is MISSING from the system directory') { throw "a missing sethc.exe was not the missing-binary warning: [$($r.Markers)] $($r.Out)" }
  # The swap an attacker makes: an unsigned file under the name sethc.exe.
  Set-Content -LiteralPath (Join-Path $scratch 'sethc.exe') -Value 'not a real binary'
  $r = RunA 'Binaries' @{ IfeoState = 'ifeo=clean'; DefenderMode = 'Passive Mode'; SystemDir = $scratch }
  if ($r.Markers -notmatch 'dz_accbin_hit' -or $r.Out -notmatch '(?m)^\[CRITICAL\] sethc\.exe may have been replaced with a non-Microsoft binary!') { throw "an unsigned sethc.exe was not the replaced-binary finding: [$($r.Markers)] $($r.Out)" }
  if ($r.State -notmatch '^bins=bad,') { throw "the state does not say the binary is bad: $($r.State)" }
  # THE SWAP THIS CHECK USED TO PASS: another Microsoft program under the
  # name, its signature valid. The real bytes, the real readers.
  $sw = @{ IfeoState = 'ifeo=clean'; DefenderMode = 'Passive Mode'; SystemDir = $scratch }
  $sp = Join-Path $scratch 'sethc.exe'
  Copy-Item -LiteralPath (Join-Path $sys 'sethc.exe') -Destination $sp -Force
  $r = RunA 'Binaries' $sw
  if ($r.State -notmatch '^bins=ok,' -or $r.Markers -match 'accbin_(hit|odd|missing)') { throw "genuine copies did not read clean, so the swaps below would prove nothing: $($r.State) [$($r.Markers)] $($r.Out)" }
  # A program Windows compressed (CompactOS keeps System32 this way) is
  # stored through a reparse point; it must not read as a link.
  $cz = (& compact.exe /c /exe:xpress4k $sp 2>&1 | Out-String); $global:LASTEXITCODE = 0
  if ($cz -notmatch '1 files within') { throw "compact.exe did not compress the copy, so this case proves nothing: $cz" }
  $r = RunA 'Binaries' $sw
  if ($r.State -notmatch '^bins=ok,') { throw "a compressed sethc.exe did not read clean: $($r.State) $($r.Out)" }
  foreach ($c in @(@('cmd.exe', 'Cmd\.Exe'), @('WindowsPowerShell\v1.0\powershell.exe', 'PowerShell\.EXE'), @('osk.exe', 'osk\.exe'))) {
    Copy-Item -LiteralPath (Join-Path $sys $c[0]) -Destination $sp -Force
    if ((Get-AuthenticodeSignature -LiteralPath $sp).Status -ne 'Valid') { throw "$($c[0]) copied to sethc.exe is not validly signed, so this case tests the old rule" }
    $r = RunA 'Binaries' $sw
    if ($r.State -notmatch '^bins=bad,' -or $r.Markers -notmatch 'dz_accbin_hit' -or $r.Out -notmatch ('(?m)^\[CRITICAL\] sethc\.exe has been replaced by another Windows program: it was built as ' + $c[1] + ', which Windows keeps at .*' + [regex]::Escape((Split-Path $c[0] -Leaf)))) { throw "$($c[0]) under the name sethc.exe was not the finding: $($r.State) [$($r.Markers)] $($r.Out)" }
  }
  # Microsoft's, but under no name known for it: systeminfo.exe was built as
  # sysinfo.exe and pcalua.exe carries no name (measured 2026-12-28).
  foreach ($c in 'systeminfo.exe', 'pcalua.exe') {
    Copy-Item -LiteralPath (Join-Path $sys $c) -Destination $sp -Force
    $r = RunA 'Binaries' $sw
    if ($r.State -notmatch '^bins=odd,' -or $r.Markers -notmatch 'dz_accbin_odd' -or $r.Markers -match 'dz_accbin_hit' -or $r.Out -notmatch '(?m)^\[WARNING\] sethc\.exe is signed by Microsoft but ') { throw "$c under the name sethc.exe was not the warning: $($r.State) [$($r.Markers)] $($r.Out)" }
  }
  # The genuine program, one byte changed, signed again by a made-up
  # "Microsoft Windows" that this PC was made to trust: Valid, and not Windows'.
  $cert = $null
  try {
    $bytes = [IO.File]::ReadAllBytes((Join-Path $sys 'sethc.exe')); $bytes[0x50] = $bytes[0x50] -bxor 0xFF
    [IO.File]::WriteAllBytes($sp, $bytes)
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' -CertStoreLocation Cert:\CurrentUser\My
    $rs = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine'); $rs.Open('ReadWrite'); $rs.Add($cert); $rs.Close()
    $null = Set-AuthenticodeSignature -LiteralPath $sp -Certificate $cert
    if ((Get-AuthenticodeSignature -LiteralPath $sp).Status -ne 'Valid') { throw 'the made-up signer is not Valid, so this case proves nothing' }
    $r = RunA 'Binaries' $sw
    if ($r.State -notmatch '^bins=bad,' -or $r.Markers -notmatch 'dz_accbin_hit' -or $r.Out -notmatch '(?m)^\[CRITICAL\] sethc\.exe is not the file Windows ships') { throw "a sethc.exe signed by a made-up Microsoft Windows was not the finding: $($r.State) $($r.Out)" }
  } finally {
    if ($cert) {
      $rs = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine'); $rs.Open('ReadWrite'); $rs.Remove($cert)
      $left = @($rs.Certificates | Where-Object { $_.Thumbprint -eq $cert.Thumbprint }).Count; $rs.Close()
      Remove-Item -LiteralPath ('Cert:\CurrentUser\My\' + $cert.Thumbprint) -Force -EA SilentlyContinue
      if ($left) { throw 'cleanup failed: the test certificate is still trusted' }
    }
  }
  # A link is named, not followed.
  Remove-Item -LiteralPath $sp -Force
  $null = New-Item -ItemType SymbolicLink -Path $sp -Target (Join-Path $sys 'sethc.exe')
  $r = RunA 'Binaries' $sw
  if ($r.State -notmatch '^bins=bad,' -or $r.Markers -notmatch 'dz_accbin_hit' -or $r.Out -notmatch '(?m)^\[CRITICAL\] sethc\.exe is a link to another file') { throw "a link in place of sethc.exe was not named: $($r.State) $($r.Out)" }
  Remove-Item -LiteralPath $sp -Force
  Write-Host 'accessibility: a missing binary is a warning and a replaced one is CRITICAL, through the real signature reader'
} finally {
  $ErrorActionPreference = 'Continue'
  try {
    $sk = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Software\dz_ci_accbd_$PID\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\utilman.exe", [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Security.AccessControl.RegistryRights]::ChangePermissions)
    if ($sk) { $fresh = New-Object Security.AccessControl.RegistrySecurity; $fresh.SetAccessRuleProtection($false, $false); $sk.SetAccessControl($fresh); $sk.Close() }
  } catch { Write-Host ("cleanup: could not reset the test key's ACL ({0})" -f $_.Exception.Message) }
  Remove-Item -Path $root -Recurse -Force -EA SilentlyContinue
  Remove-Item -LiteralPath $scratch -Recurse -Force -EA SilentlyContinue
  if (Test-Path $root) { throw "the CI test key $root could not be removed" }
}
exit 0
