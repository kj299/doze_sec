# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It creates throwaway HKCU keys (one with a deny ACL, one whose name holds a
# line break), a scratch folder under C:\ProgramData holding unsigned files,
# copies of signed programs, a junction, a folder whose name ends in a space
# and one with a deny rule; it puts the junction and that folder on PATH for
# single runs of the tool; and it lets
# Windows try (and fail) to reach an address that routes nowhere. Do not run
# it on a machine you use. It lives in .github/ so it never reaches a USB
# stick. Nothing here writes the real Session Manager or Active Setup keys: a
# BootExecute entry runs at the next boot.
#
# Group I4b through the real reader on Windows PowerShell 5.1 -- real disk,
# real Authenticode, real version resources, real links -- pointed at planted
# keys by the tool's CI-only hooks:
#   - MEASURED FIRST: the facts the rules lean on are printed before anything
#     is asserted (signer by both readings, built-in name, product name and
#     whether Windows calls it an OS binary, for each known program; the
#     Session Manager values; the folders on PATH);
#   - the runner's own BootExecute and Active Setup are graded, logged with
#     their raw commands, and raise no finding and no gap -- by a 64-bit and
#     by a 32-bit PowerShell, which must agree;
#   - [OK] is only a line Windows, Edge or Chrome keeps: ie4uinit, a known
#     rundll32 call, the same behind `cmd /D /C start`;
#   - [INFO], listed and not cleared: a signed line that is not on record,
#     another vendor's signed program with plain switches, msiexec by product
#     code, a stale entry (quoted, unquoted with a switch, under a short
#     name), Windows' two argument-only entries, an entry switched off;
#   - raised: a host behind `cmd /D /C start` with an unsigned DLL, text after
#     a rundll32 entry point, a Microsoft program with no Active Setup use, a
#     copied Microsoft program outside the Windows folder, cmd.exe under
#     another name, an unquoted path to an unsigned file with no .exe name, a
#     signed program in a folder users can write to or handed a word on its
#     own, a path through a junction (the program's, and a DLL's: not
#     followed), a folder whose name ends in a space (not opened), a network
#     path (named, not opened -- and measured), an address where a program
#     belongs, a StubPath that is not text, a switched-off entry that would
#     be raised, a staged StubPath under its short name and under its own
#     (CRITICAL);
#   - a key name holding a line break cannot write a report line of its own;
#   - a component key this account may not read, a Session Manager stand-in
#     that is not there and a PATH folder reached through a link are raised
#     gaps, never an all-clear; a PATH folder this account is refused is a
#     deferral when the tool is told it runs as a standard user and a gap
#     when told it runs elevated; a marker that cannot be written withholds
#     the done marker.
# Every expectation is checked and reported together (lib\expect.ps1): one round
# shows every failure. A check this runner cannot stage is a declared [SKIP].
# A terminating error ends this body with exit 1. A statement-terminating
# error inside `try { } finally { $ErrorActionPreference = 'Continue' }`
# otherwise resumes AFTER the finally, and the body runs its own exit 0:
# #327's 18k step read success that way. lint.yml enforces this line.
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
$ErrorActionPreference = 'Stop'
. .\.github\ci\lib\expect.ps1
function Skip([string]$What, [string]$Why) { Write-Host "[SKIP] $What -- $Why" }

$o = (& .\tools\boot_activesetup_check.ps1 -SelfTest) -join "`n"
Expect ($LASTEXITCODE -eq 0) 'boot_activesetup_check -SelfTest passes on Windows PowerShell 5.1' (($o -split "`r?`n" | Where-Object { $_ -match '^\[FAIL\]' }) -join "`n")
$nCases = @($o -split "`r?`n" | Where-Object { $_ -match '^\[OK\]   ' }).Count
Expect ($nCases -ge 480) "the self-test ran its cases on 5.1 (at least 480; $nCases ran)"
Expect ($o -notmatch '(?m)^\[SKIP\]' -and $o -match '(?m)^\[OK\]   the same \d+ cases hold under a Turkish regional format') 'the self-test ran its tables a second time under a Turkish regional format (Windows has one)' (($o -split "`r?`n" | Where-Object { $_ -match 'Turkish|SKIP' }) -join "`n")

$scr = Join-Path $env:TEMP ("dz_ci_i4b_{0}" -f $PID)
$md = Join-Path $scr 'm'
# Unsigned payloads live OUTSIDE every staging folder (%TEMP% is one), so the
# rules under test are the signature rules, not the staging rule.
$pd = Join-Path $env:ProgramData ("dz_ci_i4b_{0}" -f $PID)
$sub = "Software\dz_ci_i4b_$PID"; $hk = "HKCU:\$sub"
$sys32 = Join-Path $env:SystemRoot 'System32'
$deniedKeys = @()
$junction = Join-Path $pd 'link'
$spaceDir = $pd + '\sp '
$deniedDir = Join-Path $pd 'denied'
$script:deniedDirSet = $false
$savedPath = $env:PATH
New-Item -ItemType Directory -Path $md -Force | Out-Null
function Clear-M { Get-ChildItem -LiteralPath $md -Filter 'dz_*' -EA SilentlyContinue | Remove-Item -Force }
function Has([string]$n) { Test-Path (Join-Path $md "dz_$n.txt") }
function Sev([string]$n) { if (Has $n) { (Get-Content -LiteralPath (Join-Path $md "dz_$n.txt") -TotalCount 1).Trim() } else { '(no marker)' } }
function Plant([string]$Name, [string]$Stub, [string]$Root = 'AS') {
  New-Item -Path "$hk\$Root\$Name" -Force | Out-Null
  New-ItemProperty -Path "$hk\$Root\$Name" -Name StubPath -PropertyType String -Value $Stub -Force | Out-Null
}
function LineOf([string]$Text, [string]$Name) { (($Text -split "`r?`n") | Where-Object { $_ -match [regex]::Escape("'$Name") }) -join "`n" }
function Deny-Key([string]$Rel) {
  $a = Get-Acl -Path "HKCU:\$Rel"; $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
  $a.AddAccessRule((New-Object Security.AccessControl.RegistryAccessRule($me, 'ReadKey', 'Deny')))
  $script:deniedKeys += $Rel; Set-Acl -Path "HKCU:\$Rel" -AclObject $a
}
# The tool, with whatever it wrote to the error stream kept apart: an error
# the tool did not expect must not pass unseen.
$script:toolErrors = @()
function Run-Tool([hashtable]$With) {
  $all = @(& .\tools\boot_activesetup_check.ps1 @With 2>&1)
  $script:toolErrors = @($all | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
  return ((@($all | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] }) | ForEach-Object { [string]$_ }) -join "`n")
}
function Facts([string]$Path) {
  $r = @{ Status = ''; CN = ''; Simple = ''; Os = ''; Built = ''; Product = ''; Version = '' }
  try {
    $s = Get-AuthenticodeSignature -LiteralPath $Path
    $r.Status = [string]$s.Status
    if ($s.SignerCertificate) {
      $cn = [string]$s.SignerCertificate.Subject
      if ($cn -cmatch '(?:^|,\s*)CN=(.+?)(?:,\s*[A-Za-z0-9.]+=|$)') { $cn = $Matches[1].Trim(' ').Trim('"') }
      $r.CN = $cn
      $r.Simple = [string]$s.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    }
    try { $r.Os = [string]$s.IsOSBinary } catch { $r.Os = 'no such property' }
  } catch { $r.Status = 'error: ' + $_.Exception.Message }
  try {
    $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
    $r.Built = [string]$vi.OriginalFilename; $r.Product = [string]$vi.ProductName; $r.Version = [string]$vi.ProductVersion
  } catch { $r.Built = 'error: ' + $_.Exception.Message }
  return $r
}
function Count-Of([string]$Text, [string]$Pattern) { return @($Text -split "`r?`n" | Where-Object { $_ -match $Pattern }).Count }

try {
  # ---- MEASURED FIRST: what the rules lean on, before anything is asserted ----
  Write-Host '---- MEASURED: signer (two readings), built-in name, product and OS-binary flag of the known programs on this runner ----'
  $stock = @()
  foreach ($d in @($sys32, (Join-Path $env:SystemRoot 'SysWOW64'))) { foreach ($n in 'ie4uinit.exe', 'unregmp2.exe', 'rundll32.exe', 'regsvr32.exe', 'msiexec.exe', 'cmd.exe', 'autochk.exe', 'autoconv.exe', 'autofmt.exe', 'poqexec.exe', 'iesetup.dll', 'mscories.dll', 'iedkcs32.dll', 'themeui.dll', 'shell32.dll') { $stock += (Join-Path $d $n) } }
  $stock += @(Get-ChildItem -Path (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\*\Installer\setup.exe'), (Join-Path $env:ProgramFiles 'Google\Chrome\Application\*\Installer\chrmstp.exe'), (Join-Path $env:ProgramFiles 'Google\Chrome\Application\chrome.exe'), (Join-Path $env:ProgramFiles 'Windows Mail\WinMail.exe') -EA SilentlyContinue | ForEach-Object { $_.FullName })
  foreach ($f in $stock) {
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { Write-Host ("  {0}: not on this runner" -f $f); continue }
    $x = Facts $f
    Write-Host ("  {0}: {1}, signed by '{2}' (simple name '{3}'), OS binary: {4}, built as '{5}', product '{6}' {7}, attributes {8}" -f $f, $x.Status, $x.CN, $x.Simple, $x.Os, $x.Built, $x.Product, $x.Version, [string][IO.File]::GetAttributes($f))
  }
  Write-Host '---- MEASURED: the Session Manager values that hold programs (name, kind, value) ----'
  try {
    $smk = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop
    foreach ($vn in @($smk.GetValueNames() | Where-Object { $_ -match 'Execute|InitialCommand' })) { Write-Host ("  {0} ({1}): {2}" -f $vn, [string]$smk.GetValueKind($vn), ((@($smk.GetValue($vn)) | ForEach-Object { "'" + [string]$_ + "'" }) -join ', ')) }
  } catch { Write-Host ("  could not be read: " + $_.Exception.Message) }
  Write-Host '---- MEASURED: the folders on PATH (attributes; a link among them would be a folder the tool does not search) ----'
  foreach ($d in @($env:PATH -split ';' | Where-Object { $_ } | Select-Object -Unique)) {
    $at = 'not there'
    try { $at = [string][IO.File]::GetAttributes($d.Trim('"')) } catch { $at = 'not there or not readable (' + $_.Exception.GetType().Name + ')' }
    Write-Host ("  {0}: {1}" -f $d, $at)
  }
  Write-Host ("  32-bit PowerShell: {0}; this process is 64-bit: {1}" -f (Join-Path $env:SystemRoot 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'), [Environment]::Is64BitProcess)
  Write-Host '---- end of measured facts ----'

  # ---- the runner itself ----
  Clear-M
  $o = Run-Tool @{ MarkerDir = $md }
  Write-Host '---- MEASURED: the runner''s own BootExecute and Active Setup, as graded (raw command after "<-") ----'
  Write-Host $o
  Write-Host '---- end of the runner''s own entries ----'
  Expect ($script:toolErrors.Count -eq 0) 'the run on the runner''s own keys wrote nothing to the error stream' (($script:toolErrors | ForEach-Object { [string]$_ }) -join "`n")
  $raised = ($o -split "`r?`n" | Where-Object { $_ -match '^\[(WARNING|CRITICAL)\]' }) -join "`n"
  foreach ($n in 'bootexec', 'bootexec_gap', 'activesetup', 'activesetup_gap') {
    Expect (-not (Has $n)) "the runner's own run does not raise $n (a benign Windows entry graded as a finding, or a read that failed)" $raised
  }
  Expect (Has 'bootas_done') 'the runner run wrote its done marker'
  # Any stock autochk form (the runner's is 'autocheck autochk /q /v *'), and
  # the all-clear having graded at least one entry -- never an exact value.
  Expect ($o -match "(?m)^\[OK\] BootExecute: autocheck autochk\b[^\r\n]*\(Windows' boot-time disk check, the stock entry\)\r?$") "the runner's BootExecute is read as Windows' own autochk entry (its autochk.exe is Microsoft's, built as autochk.exe or with no built-in name)" (($o -split "`r?`n" | Where-Object { $_ -match 'BootExecute' }) -join "`n")
  Expect ($o -match "(?m)^\[OK\] BootExecute and its sibling values hold only Windows' own entries \([1-9]\d* graded\)\.") 'the BootExecute all-clear graded at least one entry'
  $sum = [regex]::Match($o, '(?m)^\[OK\] Active Setup: ([1-9]\d*) StubPath command\(s\) graded, none raised -- (\d+) known to Windows, Edge or Chrome, (\d+) listed and not cleared \(the \[INFO\] lines above\), (\d+) switched off\.')
  Expect ($sum.Success) "the runner's Active Setup StubPaths were graded and none was raised (the closing line counts them by tier)" (($o -split "`r?`n" | Where-Object { $_ -match '^\[\w+\] Active Setup:' }) -join "`n")
  $nKnown = 0; $nAll = 0
  if ($sum.Success) { $nAll = [int]$sum.Groups[1].Value; $nKnown = [int]$sum.Groups[2].Value }
  Expect ($nKnown -ge 3) "at least three of the runner's own lines are known ones ([OK]): Windows', Edge's and Chrome's are measured here ($nKnown of $nAll)"
  Expect ((Count-Of $o "^\[OK\] Active Setup '[^']+': .+ \(signed by [^)]+\) <- \S") -eq $nKnown) 'every [OK] Active Setup line carries the raw command, and there are as many as the closing line says' (($o -split "`r?`n" | Where-Object { $_ -match "^\[OK\] Active Setup '" }) -join "`n")
  foreach ($ao in @('/UserInstall', 'U')) {
    if ($o -match ("(?m)\(" + [regex]::Escape($ao) + "\) -- nothing by that name")) { Expect ($o -match ("(?m)^\[INFO\] Active Setup '[^']+' StubPath names no program, only arguments \(" + [regex]::Escape($ao) + "\) -- nothing by that name was found where this audit could look from this account")) "Windows' own argument-only entry '$ao' on this runner is [INFO], not raised" }
    else { Write-Host "MEASURED: this runner holds no '$ao' StubPath (or a file answers to it): the planted one below stands in" }
  }
  # Each line is a tagged line, a section header, an indented note or empty:
  # nothing else may reach the report.
  $stray = @($o -split "`r?`n" | Where-Object { $_ -and $_ -notmatch '^(\[(OK|INFO|WARNING|CRITICAL)\] |--- \[T1547\.|  )' })
  Expect ($stray.Count -eq 0) 'every line the tool printed is a tagged line, a section header or an indented note' ($stray -join "`n")

  # ---- the same keys through a 32-bit PowerShell ----
  # It is shown SysWOW64 under the name System32, the Wow6432Node key under
  # the native key's name and the x86 folder for %ProgramFiles%: the tool
  # says it reads the real ones. Measured here, not only said.
  $ps32 = Join-Path $env:SystemRoot 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'
  if ([Environment]::Is64BitProcess -and (Test-Path -LiteralPath $ps32 -PathType Leaf)) {
    $md32 = Join-Path $scr 'm32'; New-Item -ItemType Directory -Path $md32 -Force | Out-Null
    $out32 = Join-Path $scr 'out32.txt'; $err32 = Join-Path $scr 'err32.txt'
    $tool = (Resolve-Path -LiteralPath '.\tools\boot_activesetup_check.ps1').Path
    $p32 = Start-Process -FilePath $ps32 -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $tool + '"'), '-MarkerDir', ('"' + $md32 + '"')) -RedirectStandardOutput $out32 -RedirectStandardError $err32 -PassThru -NoNewWindow -Wait
    $o32 = ''; $e32 = ''
    try { $o32 = [IO.File]::ReadAllText($out32) } catch {}
    try { $e32 = [IO.File]::ReadAllText($err32) } catch {}
    Write-Host '---- MEASURED: the same run by a 32-bit PowerShell ----'
    Write-Host $o32
    Write-Host '---- end of the 32-bit run ----'
    Expect ($e32.Trim().Length -eq 0) 'the 32-bit run wrote nothing to the error stream' $e32
    $m32 = @(Get-ChildItem -LiteralPath $md32 -Filter 'dz_*' -EA SilentlyContinue | ForEach-Object { $_.Name })
    Expect ($m32.Count -eq 1 -and $m32[0] -eq 'dz_bootas_done.txt') 'the 32-bit run raises nothing and writes its done marker' ($m32 -join ', ')
    $l64 = @($o -split "`r?`n" | Where-Object { $_ -match "^\[(OK|INFO|WARNING|CRITICAL)\] " })
    $l32 = @($o32 -split "`r?`n" | Where-Object { $_ -match "^\[(OK|INFO|WARNING|CRITICAL)\] " })
    $diff = @(Compare-Object -ReferenceObject $l64 -DifferenceObject $l32 | ForEach-Object { $_.SideIndicator + ' ' + $_.InputObject })
    Expect ($diff.Count -eq 0 -and $l32.Count -gt 0) 'a 32-bit PowerShell grades the same keys and files to the same lines as a 64-bit one' ($diff -join "`n")
  } else { Skip 'a 32-bit PowerShell grades the same keys to the same lines' 'this step is not running in a 64-bit PowerShell, or there is no 32-bit one' }

  # ---- planted Session Manager stand-in, the three tiers, hostile lines ----
  New-Item -ItemType Directory -Path (Join-Path $pd 'Common Files') -Force | Out-Null
  New-Item -ItemType Directory -Path (Join-Path $pd 'real') -Force | Out-Null
  New-Item -ItemType Directory -Path (Join-Path $pd 'Downloads') -Force | Out-Null
  Set-Content -LiteralPath (Join-Path $pd 'evil.dll') -Value 'not a signed file' -Encoding ASCII
  Set-Content -LiteralPath (Join-Path $pd 'evil.exe') -Value 'not a signed file' -Encoding ASCII
  Set-Content -LiteralPath (Join-Path $pd 'Common Files\cache.dat') -Value 'not a signed file' -Encoding ASCII
  Set-Content -LiteralPath (Join-Path $pd 'Downloads\x.exe') -Value 'not a signed file' -Encoding ASCII
  Copy-Item -LiteralPath (Join-Path $sys32 'ie4uinit.exe') -Destination (Join-Path $pd 'ie4uinit.exe')
  Copy-Item -LiteralPath (Join-Path $sys32 'ie4uinit.exe') -Destination (Join-Path $pd 'real\ie4uinit.exe')
  Copy-Item -LiteralPath (Join-Path $sys32 'cmd.exe') -Destination (Join-Path $pd 'helper.exe')
  $hf = Facts (Join-Path $pd 'helper.exe')
  Write-Host ("MEASURED: a copy of cmd.exe named helper.exe outside the Windows folder: {0}, signed by '{1}', built as '{2}'" -f $hf.Status, $hf.CN, $hf.Built)
  $chrome = Join-Path $env:ProgramFiles 'Google\Chrome\Application\chrome.exe'
  $vendorOk = $false
  if (Test-Path -LiteralPath $chrome -PathType Leaf) { $cs = Facts $chrome; $vendorOk = ($cs.Status -eq 'Valid' -and $cs.CN -and $cs.CN -notmatch '^Microsoft\b') }
  if ($vendorOk) { Copy-Item -LiteralPath $chrome -Destination (Join-Path $pd 'dz_vendor_copy.exe') }
  else { Skip "another vendor's signed program: [INFO] under Program Files, a WARNING in a folder users can write to or handed a word, and named with its signer in BootExecute" 'no validly signed non-Microsoft program was found at the Chrome path on this runner' }

  New-Item -Path "$hk\SM" -Force | Out-Null
  $bootPlants = @('autocheck autochk *', 'autocheck dz_ci_native', 'autocheck autofmt \??\Q: /FS:NTFS /Q')
  # A validly signed program that is not Microsoft's, as an antivirus
  # boot-time scanner would be: named with its signer.
  if ($vendorOk) { $bootPlants += ('autocheck \??\' + $pd + '\dz_vendor_copy.exe /scan') }
  New-ItemProperty -Path "$hk\SM" -Name BootExecute -PropertyType MultiString -Value $bootPlants -Force | Out-Null
  New-ItemProperty -Path "$hk\SM" -Name SetupExecute -PropertyType MultiString -Value @($sys32 + '\poqexec.exe /display_progress \SystemRoot\WinSxS\pending.xml') -Force | Out-Null
  New-ItemProperty -Path "$hk\SM" -Name Execute -PropertyType MultiString -Value @('dz_ci_native2') -Force | Out-Null
  New-ItemProperty -Path "$hk\SM" -Name S0InitialCommand -PropertyType String -Value 'dz_ci_native3' -Force | Out-Null
  New-Item -Path "$hk\SMB" -Force | Out-Null
  New-ItemProperty -Path "$hk\SMB" -Name BootExecute -PropertyType Binary -Value ([byte[]](97, 0, 98, 0, 0, 0)) -Force | Out-Null

  $gone = "dz_ci_gone_$PID"
  $ok = @{
    '{dz-ie}'     = ($sys32 + '\ie4uinit.exe -UserConfig')
    '{dz-wrapok}' = ($sys32 + '\cmd.exe /D /C start ' + $sys32 + '\ie4uinit.exe -ClearIconCache')
  }
  if (Test-Path -LiteralPath (Join-Path $sys32 'iesetup.dll')) { $ok['{dz-ok}'] = ('"' + $sys32 + '\rundll32.exe" "' + $sys32 + '\iesetup.dll",IEHardenUser') }
  else { Skip 'a known rundll32 call reads [OK]' 'iesetup.dll is not on this runner' }
  $stale = 'which is not on disk -- a stale entry under a folder that by its name only an administrator can write'
  $notOnRecord = 'validly signed, but not a line this check has on record for Windows, Edge or Chrome: listed, not cleared'
  $info = @(
    @('{dz-unknown}', ('"' + $sys32 + '\rundll32.exe" "' + $sys32 + '\shell32.dll",Control_RunDLL'), ('handing it [^\r\n]*\\shell32\.dll \(signed by Microsoft Windows\) -- ' + $notOnRecord), 'a signed rundll32 call that is not on record'),
    @('{dz-switch}',  ($sys32 + '\ie4uinit.exe -dz_ci_unknown'), $notOnRecord, 'a known program with a switch that is not on record'),
    @('{dz-base}',    ($sys32 + '\ie4uinit.exe -BaseSettings'), $notOnRecord, 'ie4uinit -BaseSettings (reads an .inf beside the program: not a known line)'),
    @('{dz-mixed}', ($sys32 + '\unregmp2.exe /FirstLogon /dz_ci_extra'), $notOnRecord, 'a known program with one switch on record and one that is not'),
    @('{dz-msi}',     'msiexec.exe /fup {11111111-2222-3333-4444-555555555555} /qn', 'runs msiexec\.exe on a package named by its product code [^\r\n]* is not traced by this check', 'msiexec repairing by product code'),
    @('{dz-stale1}',  ('"' + $env:ProgramFiles + '\' + $gone + '\gone.exe" /x'), ('gone\.exe, ' + $stale), 'a quoted program that is gone from Program Files'),
    @('{dz-stale2}',  ($sys32 + '\' + $gone + '.exe /x'), ([regex]::Escape($gone) + '\.exe, ' + $stale), 'an unquoted program that is gone from System32, followed by a switch (every longer reading of the line is ruled out on the real disk)'),
    @('{dz-argU}',    'U', 'StubPath names no program, only arguments \(U\) -- nothing by that name was found where this audit could look', "Windows' argument-only entry 'U', by its exact text"),
    @('{dz-argUI}',   '/UserInstall', 'StubPath names no program, only arguments \(/UserInstall\) -- nothing by that name was found where this audit could look', "Windows' argument-only entry '/UserInstall', by its exact text"))
  # Program Files under its short name: the folder that IS there is named the
  # way the disk names it, so the entry reads stale, not "a folder users can
  # write to".
  $pfShort = ''
  try { $pfShort = [string](New-Object -ComObject Scripting.FileSystemObject).GetFolder($env:ProgramFiles).ShortPath } catch { $pfShort = '' }
  if ($pfShort -and $pfShort -ne $env:ProgramFiles) { $info += ,@('{dz-stale3}', ('"' + $pfShort + '\' + $gone + '\gone.exe" /x'), ('names ' + [regex]::Escape($env:ProgramFiles) + '\\' + [regex]::Escape($gone) + '\\gone\.exe, ' + $stale), "a program that is gone from Program Files, written under the folder's short name ($pfShort)") }
  else { Skip 'a stale entry written under the short name of Program Files reads stale' ("this volume gave no short name for it (got '$pfShort')") }
  if ($vendorOk) { $info += ,@('{dz-vendor}', ('"' + $chrome + '" --no-first-run --dz-mode=quiet'), "\(signed by [^)]+\), another vendor's program handed nothing but plain switches", "another vendor's signed program under Program Files, with plain switches") }

  foreach ($k in $ok.Keys) { Plant $k $ok[$k] }
  foreach ($i in $info) { Plant $i[0] $i[1] }
  New-Item -Path "$hk\AS\{dz-off}" -Force | Out-Null
  New-ItemProperty -Path "$hk\AS\{dz-off}" -Name StubPath -PropertyType String -Value ($sys32 + '\unregmp2.exe /ShowWMP') -Force | Out-Null
  New-ItemProperty -Path "$hk\AS\{dz-off}" -Name IsInstalled -PropertyType DWord -Value 0 -Force | Out-Null
  Clear-M
  $o = Run-Tool @{ MarkerDir = $md; CiSessionKey = "$hk\SM"; CiActiveSetupRoots = @("$hk\AS") }
  Write-Host '---- the planted benign entries and the Session Manager stand-in, as graded ----'
  Write-Host $o
  Expect ($script:toolErrors.Count -eq 0) 'the planted benign run wrote nothing to the error stream' (($script:toolErrors | ForEach-Object { [string]$_ }) -join "`n")
  $bl = ($o -split "`r?`n" | Where-Object { $_ -match '^\[\w+\] \S*(Execute|InitialCommand)' }) -join "`n"
  Expect ((Sev 'bootexec') -eq 'WARNING') 'the planted boot entries raise a WARNING (none is unsigned or staged)' ((Sev 'bootexec') + "`n" + $bl)
  Expect ($o -match "(?m)^\[OK\] BootExecute: autocheck autochk \* \(Windows' boot-time disk check, the stock entry\)") 'the stock entry beside the planted ones is still [OK]' $bl
  Expect ($o -match "(?m)^\[WARNING\] BootExecute entry 'autocheck dz_ci_native' names [^\r\n]*dz_ci_native\.exe, which is not on disk") 'a BootExecute entry beside autochk is raised' $bl
  Expect ($o -match "(?m)^\[WARNING\] Execute entry 'dz_ci_native2' names [^\r\n]*dz_ci_native2\.exe, which is not on disk" -and $o -match "(?m)^\[WARNING\] S0InitialCommand entry 'dz_ci_native3' names [^\r\n]*dz_ci_native3\.exe, which is not on disk") 'a program in Execute and one in S0InitialCommand are graded: Session Manager reads those values too' $bl
  if (Test-Path -LiteralPath (Join-Path $sys32 'autofmt.exe')) { Expect ($o -match "(?m)^\[WARNING\] BootExecute entry 'autocheck autofmt [^\r\n]*autofmt\.exe before Windows starts, as SYSTEM -- signed by Microsoft[^\r\n]*but it is not the disk check\. It runs at the NEXT START of Windows: do not restart before you have read the whole entry") "Microsoft's own autofmt in BootExecute is a WARNING that says not to restart first, never INFO" $bl }
  else { Expect ($o -match "(?m)^\[WARNING\] BootExecute entry 'autocheck autofmt [^\r\n]*autofmt\.exe, which is not on disk") 'autofmt is not on this runner: its entry is raised as naming a file that is not on disk' $bl }
  if (Test-Path -LiteralPath (Join-Path $sys32 'poqexec.exe')) {
    Expect ($o -match "(?m)^\[WARNING\] SetupExecute entry [^\r\n]*poqexec\.exe before Windows starts, as SYSTEM -- signed by Microsoft[^\r\n]*This is the entry Windows servicing leaves while an update waits for a restart") "Windows servicing's poqexec in SetupExecute, by its exact form, is a WARNING that explains the pending update" $bl
    Expect ($o -notmatch 'restart, then run the audit again') 'no boot line tells the reader to restart and audit again: a restart is when the entry runs' $bl
  } else { Skip "poqexec in SetupExecute is a WARNING that explains the pending update" 'poqexec.exe is not on this runner' }
  if ($vendorOk) { Expect ($o -match "(?m)^\[WARNING\] BootExecute entry 'autocheck [^\r\n]*dz_vendor_copy\.exe /scan' runs [^\r\n]*dz_vendor_copy\.exe before Windows starts, as SYSTEM -- signed by [^\r\n]+\. Antivirus boot-time scanners register here; anything else is persistence") "another vendor's validly signed boot program is a WARNING naming its signer (the antivirus boot-scanner line)" $bl }
  Expect ($o -notmatch "(?m)^\[OK\] BootExecute and its sibling") 'no BootExecute all-clear beside a raised entry' $bl
  Expect (-not (Has 'activesetup') -and -not (Has 'activesetup_gap')) 'the [OK] and [INFO] entries alone raise no Active Setup finding and no gap (real Authenticode)' (($o -split "`r?`n" | Where-Object { $_ -match '^\[(WARNING|CRITICAL)\] Active Setup' }) -join "`n")
  if ($ok.ContainsKey('{dz-ok}')) { Expect ($o -match "(?m)^\[OK\] Active Setup '\{dz-ok\}': [^\r\n]*\\iesetup\.dll \(signed by Microsoft") 'a known rundll32 call (iesetup.dll,IEHardenUser) is [OK] on the DLL' (LineOf $o '{dz-ok}') }
  Expect ($o -match "(?m)^\[OK\] Active Setup '\{dz-ie\}': [^\r\n]*\\ie4uinit\.exe \(signed by Microsoft") 'ie4uinit -UserConfig is [OK]' (LineOf $o '{dz-ie}')
  Expect ($o -match "(?m)^\[OK\] Active Setup '\{dz-wrapok\}': [^\r\n]*\\ie4uinit\.exe \(signed by Microsoft") 'cmd /D /C start <full path>\ie4uinit.exe is graded as ie4uinit: [OK]' (LineOf $o '{dz-wrapok}')
  foreach ($i in $info) {
    Expect ($o -match ("(?m)^\[INFO\] Active Setup '" + [regex]::Escape($i[0]) + "' [^\r\n]*" + $i[2])) ("listed, not cleared and not raised: " + $i[3]) (LineOf $o $i[0])
  }
  Expect ($o -match "(?m)^\[INFO\] Active Setup '\{dz-off\}' is switched off \(IsInstalled=0\)") 'an entry with a DWORD IsInstalled of 0 whose command would not be raised is [INFO]' (LineOf $o '{dz-off}')
  $sum = [regex]::Match($o, '(?m)^\[OK\] Active Setup: (\d+) StubPath command\(s\) graded, none raised -- (\d+) known to Windows, Edge or Chrome, (\d+) listed and not cleared \(the \[INFO\] lines above\), (\d+) switched off\.')
  Expect ($sum.Success -and [int]$sum.Groups[2].Value -eq $ok.Count -and [int]$sum.Groups[3].Value -eq $info.Count -and [int]$sum.Groups[4].Value -eq 1) ("the closing line counts the tiers apart: {0} known, {1} listed and not cleared, 1 switched off" -f $ok.Count, $info.Count) (($o -split "`r?`n" | Where-Object { $_ -match '^\[\w+\] Active Setup:' }) -join "`n")

  Clear-M
  $o2 = Run-Tool @{ MarkerDir = $md; CiSessionKey = "$hk\SMB"; CiActiveSetupRoots = @("$hk\AS") }
  $bl2 = @($o2 -split "`r?`n" | Where-Object { $_ -match 'BootExecute' -and $_ -notmatch '^--- ' })
  Expect ((Sev 'bootexec') -eq 'WARNING' -and $bl2.Count -eq 1 -and $bl2[0] -match '^\[WARNING\] BootExecute entry is not text: the value is stored as Binary') 'a BootExecute stored as bytes is ONE WARNING that it is not text' ($bl2 -join "`n")

  # ---- hostile lines ----
  # (The assertion below already holds "Active Setup '<name>' (StubPath|runs|
  # names) ": a fragment begins AFTER that word.)
  $noAcct = 'something this check cannot account for'
  $msTool = 'a Microsoft program this check knows no Active Setup use for'
  $hostile = @(
    @('{dz-wrap}',    ($sys32 + '\cmd.exe /D /C start ' + $sys32 + '\rundll32.exe ' + $pd + '\evil.dll,Run'), 'WARNING', 'hands rundll32\.exe a file that is not validly signed', 'a host behind cmd /D /C start with an unsigned DLL'),
    @('{dz-nod}',     ($sys32 + '\cmd.exe /C start ' + $sys32 + '\ie4uinit.exe -ClearIconCache'), 'WARNING', 'runs a script host', 'cmd /C start without /D is a script host, not the program it starts'),
    @('{dz-tail}',    ('"' + $sys32 + '\rundll32.exe" "' + $sys32 + '\shell32.dll",Control_RunDLL ' + $pd + '\evil.dll'), 'WARNING', ('hands rundll32\.exe ' + $noAcct), 'text after a rundll32 entry point'),
    @('{dz-hand}',    ($sys32 + '\conhost.exe --headless ' + $pd + '\evil.exe'), 'WARNING', ('conhost\.exe, ' + $msTool), 'a Microsoft program with no Active Setup use, whatever it is handed'),
    @('{dz-tool}',    ($sys32 + '\reg.exe add HKCU\Software\dz_ci_never /v x /d 1 /f'), 'WARNING', ('reg\.exe, ' + $msTool), 'reg.exe (what a managed PC might use: named, for a person to adjudicate)'),
    @('{dz-dat}',     ($pd + '\Common Files\cache.dat -k'), 'WARNING', 'cache\.dat at every user.s next sign-in, and it is not validly signed', 'an unquoted path with a space to an unsigned file with no .exe name'),
    @('{dz-reloc}',   ($pd + '\ie4uinit.exe -UserConfig'), 'WARNING', ($msTool + '[^\r\n]*It sits in a folder a standard user may be able to write to'), 'a copied Windows program outside the Windows folder (catalog-signed, so still validly signed)'),
    @('{dz-renamed}', ('"' + $pd + '\helper.exe" /c echo hi'), 'WARNING', "which is Microsoft's cmd\.exe under another name", 'cmd.exe copied under another name (read from its version resource)'),
    @('{dz-link}',    ($pd + '\link\ie4uinit.exe -UserConfig'), 'WARNING', 'names a program whose path runs through a link or a placeholder \([^)]*\\link\) -- not followed', 'a program reached through a junction is named, never followed'),
    @('{dz-linkdll}', ('"' + $sys32 + '\rundll32.exe" "' + $pd + '\link\x.dll",Run'), 'WARNING', 'hands rundll32\.exe a path that is not a plain file on a local fixed drive, or that runs through a link \([^)]*\\link\\x\.dll\) -- not opened', 'a DLL reached through a junction is named, never followed'),
    @('{dz-net}',     '\\127.0.0.1\dz_ci_none\x.exe /s', 'WARNING', 'not a plain file on a local fixed drive \(\\\\127\.0\.0\.1\\dz_ci_none\\x\.exe\) -- not opened', 'a network path is named, not opened'),
    @('{dz-url}',     'https://example.invalid/dz_ci_landing', 'WARNING', 'names an address, not a program', 'an address where a program belongs'),
    @('{dz-evil}',    'C:\Users\Public\dz_ci_evil.exe /s', 'CRITICAL', 'runs C:\\Users\\Public\\dz_ci_evil\.exe from a staging path', 'a StubPath in C:\Users\Public'),
    @('{dz-dots}',    'C:\Users\.\Public\dz_ci_evil.exe /s', 'CRITICAL', 'runs C:\\Users\\Public\\dz_ci_evil\.exe from a staging path', 'the same folder spelled C:\Users\.\Public'))
  if ($vendorOk) {
    $hostile += ,@('{dz-side}', ('"' + $pd + '\dz_vendor_copy.exe" --no-first-run'), 'WARNING', 'dz_vendor_copy\.exe \(signed by [^)]+\) from a folder a standard user may be able to write to', "another vendor's signed program in a folder users can write to")
    $hostile += ,@('{dz-word}', ('"' + $chrome + '" tunnel run office'), 'WARNING', ('hands chrome\.exe \(signed by [^)]+\) ' + $noAcct + ' \(tunnel\)'), "another vendor's signed program handed a word on its own (where a tool takes what to do, or where to connect)")
    $hostile += ,@('{dz-vpath}', ('"' + $chrome + '" --load-extension=' + $pd), 'WARNING', ('hands chrome\.exe \(signed by [^)]+\) ' + $noAcct), "another vendor's signed program handed a path")
  }
  # A junction to a folder of this script's own making (never to a system
  # folder: an old PowerShell deletes THROUGH a junction). The redirection is
  # cmd's: under 'Stop', PowerShell 5.1 turns a native program's error text
  # into an exception. ($pd holds no space.)
  $jOut = (& cmd.exe /c "mklink /J $junction $pd\real 2>&1" | Out-String).Trim()
  $linkOk = ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath (Join-Path $junction 'ie4uinit.exe')))
  if (-not $linkOk) { Skip 'a program or a DLL reached through a junction is named, never followed; a PATH folder reached through one is a raised gap' ("the junction could not be made: " + $jOut); $hostile = @($hostile | Where-Object { $_[0] -ne '{dz-link}' -and $_[0] -ne '{dz-linkdll}' }) }
  # The short (8.3) name of a staging folder: nothing in the text says
  # Downloads; the real path does.
  $short = ''
  try { $short = [string](New-Object -ComObject Scripting.FileSystemObject).GetFolder((Join-Path $pd 'Downloads')).ShortPath } catch { $short = '' }
  if ($short -and $short -notmatch '(?i)\\Downloads$') { $hostile += ,@('{dz-short}', ($short + '\x.exe'), 'CRITICAL', 'runs [^\r\n]*\\Downloads\\x\.exe from a staging path', ("a staging folder under its short name ($short)")) }
  else { Skip 'a staging folder under its short (8.3) name is CRITICAL' ("this volume gave no short name for the folder (got '$short')") }
  # A folder whose name ends in a space. Windows keeps such a name; the
  # ordinary calls cannot make one, the \\?\ form can. The line "<folder>
  # /x" then has a reading under it, which the tool must name and not open.
  $spOut = (& cmd.exe /c ('mkdir "\\?\' + $spaceDir + '" 2>&1') | Out-String).Trim()
  $spOk = $false
  try { $spOk = (@([IO.Directory]::GetFileSystemEntries($pd) | Where-Object { $_.EndsWith('\sp ') }).Count -eq 1) } catch { $spOk = $false }
  Write-Host ("MEASURED: a folder named 'sp ' (ending in a space) under {0}: made = {1} {2}" -f $pd, $spOk, $spOut)
  if ($spOk) { $hostile += ,@('{dz-space}', ($pd + '\sp /x'), 'WARNING', '\\sp \\x\.exe, whose file could not be read \(it lies under a folder whose name ends in a space or a period, which this audit does not open\)', 'a reading of the line that lies under a folder whose name ends in a space: named, not opened, never "nothing runs"') }
  else { Skip 'a folder whose name ends in a space is named and not opened' 'this runner could not make one' }
  # A NUL: Windows reads the StubPath only up to it; a tool that prints the
  # value whole shows Windows' own ie4uinit line after it.
  $hostile += ,@('{dz-nul}', ('C:\Users\Public\dz_ci_nul.exe' + [string][char]0 + $sys32 + '\ie4uinit.exe -UserConfig'), 'CRITICAL', 'holds a NUL character, where Windows stops reading it: [^\r\n]*ie4uinit[^\r\n]*What Windows reads: [^\r\n]*dz_ci_nul\.exe', 'a staging program before a NUL, with Windows'' own line hidden after it,')
  foreach ($h in $hostile) { Plant $h[0] $h[1] }
  New-Item -Path "$hk\AS\{dz-kind}" -Force | Out-Null
  New-ItemProperty -Path "$hk\AS\{dz-kind}" -Name StubPath -PropertyType Binary -Value ([Text.Encoding]::Unicode.GetBytes($pd + '\evil.exe')) -Force | Out-Null
  New-Item -Path "$hk\AS\{dz-offsz}" -Force | Out-Null
  New-ItemProperty -Path "$hk\AS\{dz-offsz}" -Name StubPath -PropertyType String -Value 'C:\Users\Public\dz_ci_offsz.exe' -Force | Out-Null
  New-ItemProperty -Path "$hk\AS\{dz-offsz}" -Name IsInstalled -PropertyType String -Value '0' -Force | Out-Null
  New-Item -Path "$hk\AS\{dz-offbad}" -Force | Out-Null
  New-ItemProperty -Path "$hk\AS\{dz-offbad}" -Name StubPath -PropertyType String -Value 'C:\Users\Public\dz_ci_off.exe' -Force | Out-Null
  New-ItemProperty -Path "$hk\AS\{dz-offbad}" -Name IsInstalled -PropertyType DWord -Value 0 -Force | Out-Null
  Clear-M
  $o = Run-Tool @{ MarkerDir = $md; CiSessionKey = "$hk\SM"; CiActiveSetupRoots = @("$hk\AS") }
  Write-Host '---- the planted entries, as graded ----'
  Write-Host (($o -split "`r?`n" | Where-Object { $_ -match "Active Setup" }) -join "`n")
  Expect ($script:toolErrors.Count -eq 0) 'the hostile run wrote nothing to the error stream' (($script:toolErrors | ForEach-Object { [string]$_ }) -join "`n")
  foreach ($h in $hostile) {
    $rx = '(?m)^\[' + $h[2] + "\] Active Setup '" + [regex]::Escape($h[0]) + "' (StubPath|runs|names) [^\r\n]*" + $h[3]
    Expect ($o -match $rx) ("hostile: " + $h[4] + " is raised " + $h[2]) (LineOf $o $h[0])
  }
  Expect ($o -match "(?m)^\[WARNING\] Active Setup '\{dz-kind\}' StubPath is not text: the value is stored as Binary") 'a StubPath stored as bytes is a WARNING that it is not text' (LineOf $o '{dz-kind}')
  Expect ($o -match "(?m)^\[CRITICAL\] Active Setup '\{dz-offsz\}' StubPath runs C:\\Users\\Public\\dz_ci_offsz\.exe from a staging path") 'an IsInstalled of "0" stored as text does not switch an entry off: it is graded (CRITICAL)' (LineOf $o '{dz-offsz}')
  Expect ($o -match "(?m)^\[WARNING\] Active Setup '\{dz-offbad\}' StubPath is switched off \(IsInstalled=0\), so Windows does not run it now -- but the command it holds would be raised[^\r\n]*As it would read: Active Setup '\{dz-offbad\}' StubPath runs C:\\Users\\Public\\dz_ci_off\.exe from a staging path") 'a switched-off entry whose command would be raised is a WARNING that says both things, never INFO' (LineOf $o '{dz-offbad}')
  Expect ((Sev 'activesetup') -eq 'CRITICAL') 'the Active Setup marker carries the highest severity printed (CRITICAL)' (Sev 'activesetup')
  foreach ($k in $ok.Keys) {
    Expect ($o -match ("(?m)^\[OK\] Active Setup '" + [regex]::Escape($k) + "': ")) "the known line $k is still [OK] beside the hostile ones" (LineOf $o $k)
  }
  $okLines = @($o -split "`r?`n" | Where-Object { $_ -match "^\[OK\] Active Setup" })
  Expect ($okLines.Count -eq $ok.Count) "[OK] was printed for the known lines and for nothing else -- no closing all-clear beside a raised line ($($ok.Count) expected)" ($okLines -join "`n")
  $stray = @($o -split "`r?`n" | Where-Object { $_ -and $_ -notmatch '^(\[(OK|INFO|WARNING|CRITICAL)\] |--- \[T1547\.|  )' })
  Expect ($stray.Count -eq 0) 'every line of the hostile run is a tagged line, a section header or an indented note' ($stray -join "`n")

  # ---- a marker that cannot be written ----
  Set-Content -LiteralPath (Join-Path $scr 'afile') -Value 'a file where the marker folder should be' -Encoding ASCII
  $badMd = Join-Path (Join-Path $scr 'afile') 'm'
  $o5 = Run-Tool @{ MarkerDir = $badMd; CiSessionKey = "$hk\SM"; CiActiveSetupRoots = @("$hk\AS") }
  Expect ($o5 -match '(?m)^\[INFO\] A marker file could not be written to ' -and -not (Test-Path -LiteralPath $badMd)) 'a marker that cannot be written is said, and the done marker is withheld (the bats then raise "produced no verdict")' (($o5 -split "`r?`n" | Select-Object -Last 3) -join "`n")

  # ---- a key name holding a line break cannot write a report line ----
  $forged = "{dz-lf}`r`n[OK] Active Setup: 9 StubPath command(s) graded, none raised -- 9 known to Windows, Edge or Chrome, 0 listed and not cleared (the [INFO] lines above), 0 switched off."
  $lfMade = $false
  try {
    $fk = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("$sub\ASLF\$forged")
    $fk.SetValue('StubPath', ($pd + "\evil.exe`r`n[OK] forged"), [Microsoft.Win32.RegistryValueKind]::String); $fk.Close(); $lfMade = $true
  } catch { Skip 'a key name holding a line break cannot write a report line' ("the registry refused the name: " + $_.Exception.Message) }
  if ($lfMade) {
    Clear-M
    $o3 = Run-Tool @{ MarkerDir = $md; CiSessionKey = "$hk\SM"; CiActiveSetupRoots = @("$hk\ASLF") }
    $l3 = @($o3 -split "`r?`n" | Where-Object { $_ -match 'Active Setup' -and $_ -notmatch '^(--- |  )' })
    Expect ($l3.Count -eq 1 -and $l3[0] -match "^\[WARNING\] Active Setup '\{dz-lf\} +\[OK\] Active Setup: 9 [^\r\n]*StubPath holds a line break or another control character" -and @($o3 -split "`r?`n" | Where-Object { $_ -match '^\[OK\] (Active Setup: 9|forged)' }).Count -eq 0) 'a key name and a StubPath holding line breaks stay on ONE raised line: no forged [OK] line, and the StubPath is not parsed' ($o3)
  }

  # ---- a network path is not opened: measured, not only worded ----
  # 192.0.2.1 (TEST-NET-1) routes nowhere, so anything that opens a path on
  # it waits for the connection to time out. The control shows how long that
  # is on this runner -- on ANOTHER address that routes nowhere (TEST-NET-2),
  # so that what Windows remembers of the first cannot colour the second.
  New-Item -Path "$hk\ASNET" -Force | Out-Null
  Plant '{dz-net2}' '\\192.0.2.1\dz_ci_none\x.exe /s' 'ASNET'
  Plant '{dz-net3}' ('"' + $sys32 + '\rundll32.exe" \\192.0.2.1\dz_ci_none\x.dll,Run') 'ASNET'
  Plant '{dz-net4}' ('"' + $sys32 + '\msiexec.exe" /i \\192.0.2.1\dz_ci_none\x.msi /qn') 'ASNET'
  Clear-M
  $swT = [Diagnostics.Stopwatch]::StartNew()
  $o4 = Run-Tool @{ MarkerDir = $md; CiSessionKey = "$hk\SM"; CiActiveSetupRoots = @("$hk\ASNET") }
  $swT.Stop()
  $swC = [Diagnostics.Stopwatch]::StartNew()
  try { [void](Test-Path -LiteralPath '\\198.51.100.1\dz_ci_none\x.exe') } catch {}
  $swC.Stop()
  Write-Host ("MEASURED: opening a path on an address that routes nowhere took {0:n1} s on this runner; the tool's run over three entries naming such a path took {1:n1} s" -f $swC.Elapsed.TotalSeconds, $swT.Elapsed.TotalSeconds)
  Expect ((Count-Of $o4 "^\[WARNING\] Active Setup '\{dz-net[234]\}' StubPath [^\r\n]*not a plain file on a local fixed drive") -eq 3) 'the three entries naming the unreachable network path (a program, a DLL, a package) are raised as not opened' (($o4 -split "`r?`n" | Where-Object { $_ -match 'dz-net' }) -join "`n")
  if ($swC.Elapsed.TotalSeconds -ge 8) { Expect ($swT.Elapsed.TotalSeconds -lt ($swC.Elapsed.TotalSeconds - 4)) ("the tool did not wait on the network path (one open costs {0:n1} s here; the whole run took {1:n1} s)" -f $swC.Elapsed.TotalSeconds, $swT.Elapsed.TotalSeconds) }
  else { Skip 'the tool is measured not to wait on a network path' ("opening it fails within {0:n1} s on this runner, too fast to tell an attempt from none" -f $swC.Elapsed.TotalSeconds) }

  # ---- gaps ----
  New-Item -Path "$hk\AS\{dz-deny}" -Force | Out-Null
  New-ItemProperty -Path "$hk\AS\{dz-deny}" -Name StubPath -PropertyType String -Value 'C:\Users\Public\hidden.exe' -Force | Out-Null
  Deny-Key "$sub\AS\{dz-deny}"
  Clear-M
  $o = Run-Tool @{ MarkerDir = $md; CiSessionKey = "$hk\NoSuchSM"; CiActiveSetupRoots = @("$hk\AS") }
  Expect ((Has 'activesetup_gap') -and $o -match 'Active Setup check NOT performed for 1 component\(s\) under [^\r\n]* that could not be read: \{dz-deny\}') 'a component key this account may not read is a raised gap naming it' (($o -split "`r?`n" | Where-Object { $_ -match 'NOT performed' }) -join "`n")
  Expect ((Has 'bootexec_gap') -and $o -notmatch "(?m)^\[OK\] BootExecute and its sibling") 'a Session Manager key that is not there is a raised gap, never the all-clear' (($o -split "`r?`n" | Where-Object { $_ -match 'BootExecute' }) -join "`n")
  Expect (Has 'bootas_done') 'the gap run wrote its done marker'

  # A folder on the search path that is reached through a link is not
  # searched; "nothing by that name was found" is then not the whole answer.
  if ($linkOk) {
    New-Item -Path "$hk\ASPATH" -Force | Out-Null
    Plant '{dz-pathU}' 'U' 'ASPATH'
    Clear-M
    $o6 = ''
    try { $env:PATH = $junction + ';' + $savedPath; $o6 = Run-Tool @{ MarkerDir = $md; CiSessionKey = "$hk\SM"; CiActiveSetupRoots = @("$hk\ASPATH") } } finally { $env:PATH = $savedPath }
    Write-Host '---- one argument-only entry, with a junction on PATH ----'
    Write-Host (($o6 -split "`r?`n" | Where-Object { $_ -match "Active Setup" }) -join "`n")
    Expect ((Has 'activesetup_gap') -and $o6 -match ("(?m)^\[WARNING\] Active Setup check NOT performed for 1 folder\(s\) on this account's search path: " + [regex]::Escape($junction) + " -- [^\r\n]*\(U\.exe\)")) 'a PATH folder reached through a link is a raised gap naming the folder and the name looked for' (($o6 -split "`r?`n" | Where-Object { $_ -match 'NOT performed|dz-pathU' }) -join "`n")
    Expect (-not (Has 'activesetup') -and $o6 -notmatch '(?m)^\[OK\] Active Setup: ') 'that gap is not a finding, and no closing all-clear is said over it' (($o6 -split "`r?`n" | Where-Object { $_ -match '^\[OK\] Active Setup' }) -join "`n")
  }

  # A folder on the search path that THIS account is refused (a deny rule on
  # listing it). A standard-user token explains such a refusal, so there it
  # is a deferral: counted, no row. On an administrator's token it is a gap.
  # The tool is told which token to assume, so both are measured here.
  New-Item -ItemType Directory -Path $deniedDir -Force | Out-Null
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
  $dacl = Get-Acl -LiteralPath $deniedDir
  $dacl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($me, 'ListDirectory', 'Deny')))
  Set-Acl -LiteralPath $deniedDir -AclObject $dacl
  $script:deniedDirSet = $true
  $refused = $false
  try { [void][IO.Directory]::GetFileSystemEntries($deniedDir) } catch [System.UnauthorizedAccessException] { $refused = $true } catch { Write-Host ("MEASURED: listing the folder failed another way: " + $_.Exception.GetType().Name) }
  Write-Host ("MEASURED: listing a folder that holds a deny rule for this account is refused: {0}" -f $refused)
  if ($refused) {
    New-Item -Path "$hk\ASDENY" -Force | Out-Null
    Plant '{dz-denyU}' 'U' 'ASDENY'
    # The bats never pass -Elevated: the tool must ask the token itself. It
    # did not (a variable named after the parameter overwrote -1 with 0), and
    # this loop always passed -Elevated, so CI never saw it.
    $tokenAdmin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    Write-Host ("MEASURED: this runner's token is an administrator's: {0}" -f $tokenAdmin)
    foreach ($el in 0, 1, -1) {
      Clear-M
      $o7 = ''
      $with = @{ MarkerDir = $md; CiSessionKey = "$hk\SM"; CiActiveSetupRoots = @("$hk\ASDENY") }
      if ($el -ge 0) { $with.Elevated = $el }
      try { $env:PATH = $deniedDir + ';' + $savedPath; $o7 = Run-Tool $with } finally { $env:PATH = $savedPath }
      Write-Host ("---- one argument-only entry, a refused folder on PATH, the tool told Elevated = $(if ($el -ge 0) { $el } else { 'nothing (as the bats call it)' }) ----")
      Write-Host (($o7 -split "`r?`n" | Where-Object { $_ -match "Active Setup" }) -join "`n")
      $how = if ($el -ge 0) { "Elevated = $el" } else { 'no -Elevated: the token asked' }
      if ($el -lt 0) { $el = if ($tokenAdmin) { 1 } else { 0 } }
      if ($el -eq 0) {
        Expect ((Has 'activesetup_deferred') -and -not (Has 'activesetup_gap') -and -not (Has 'activesetup') -and $o7 -match ("(?m)^\[DEFERRED - ADMIN REQUIRED\] Active Setup: 1 folder\(s\) on this account's search path could not be read from this standard-user token: " + [regex]::Escape($deniedDir))) "a search-path folder a standard-user token is refused is a counted deferral naming it, never a row ($how)" (($o7 -split "`r?`n" | Where-Object { $_ -match 'DEFERRED|NOT performed' }) -join "`n")
      } else {
        Expect ((Has 'activesetup_gap') -and -not (Has 'activesetup_deferred') -and $o7 -match ("(?m)^\[WARNING\] Active Setup check NOT performed for 1 folder\(s\) on this account's search path: " + [regex]::Escape($deniedDir))) "the same refusal on an administrator token is a raised gap ($how)" (($o7 -split "`r?`n" | Where-Object { $_ -match 'DEFERRED|NOT performed' }) -join "`n")
      }
      Expect ($o7 -notmatch '(?m)^\[OK\] Active Setup: ') "no closing all-clear is said over a folder that was not searched ($how)" (($o7 -split "`r?`n" | Where-Object { $_ -match '^\[OK\] Active Setup' }) -join "`n")
    }
  } else { Skip 'a refused search-path folder is a deferral on a standard-user token and a gap on an administrator token' 'this runner did not refuse the listing' }
} finally {
  $env:PATH = $savedPath
  foreach ($rel in $deniedKeys) {
    try {
      $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($rel, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]'ReadPermissions, ChangePermissions')
      $a = $k.GetAccessControl()
      foreach ($r in @($a.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.AccessControlType -eq 'Deny' })) { [void]$a.RemoveAccessRuleSpecific($r) }
      $k.SetAccessControl($a); $k.Close()
    } catch { Write-Host "registry undeny failed for ${rel}: $($_.Exception.Message)" }
  }
  # Through .NET: a key whose name holds a line break is not something the
  # registry provider can be trusted to walk.
  try { [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($sub, $false) } catch { Write-Host "registry cleanup failed: $($_.Exception.Message)" }
  Remove-Item -LiteralPath $scr -Recurse -Force -EA SilentlyContinue
  # The deny rule first, or the folder that holds it cannot be removed.
  if ($script:deniedDirSet) {
    try {
      $dacl = Get-Acl -LiteralPath $deniedDir
      foreach ($r in @($dacl.Access | Where-Object { $_.AccessControlType -eq 'Deny' })) { [void]$dacl.RemoveAccessRule($r) }
      Set-Acl -LiteralPath $deniedDir -AclObject $dacl
    } catch { Write-Host "removing the deny rule from $deniedDir failed: $($_.Exception.Message)" }
  }
  # The junction and the folder whose name ends in a space first, each by
  # itself; nothing below $pd is deleted while the junction is still there.
  if (Test-Path -LiteralPath $junction) { & cmd.exe /c "rmdir $junction 2>&1" | Out-Null }
  & cmd.exe /c ('rmdir "\\?\' + $spaceDir + '" 2>&1') | Out-Null
  if (-not (Test-Path -LiteralPath $junction)) { Remove-Item -LiteralPath $pd -Recurse -Force -EA SilentlyContinue }
  Expect (-not (Test-Path -LiteralPath $hk)) "cleanup removed $hk"
  Expect (-not (Test-Path -LiteralPath $scr)) "cleanup removed $scr"
  Expect (-not (Test-Path -LiteralPath $junction)) "cleanup removed the junction $junction"
  Expect (-not (Test-Path -LiteralPath $pd)) "cleanup removed $pd"
}
Complete-Expectations 'the I4b BootExecute and Active Setup step'
# The step ends on this script's own verdict, never on the exit code of the
# last cmd.exe it happened to run.
exit 0
