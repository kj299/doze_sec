# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It creates scratch folders under C:\ProgramData standing in for the Startup
# folders (one with a deny rule on it, one under a parent with a deny rule),
# shortcuts and Internet shortcuts in them, unsigned files, and a copy of a
# signed program under this account's AppData. It never writes the real
# Startup folders: everything is read through the tool's -CiStartupUser /
# -CiStartupCommon hooks. Do not run it on a machine you use. It lives in
# .github/ so it never reaches a USB stick.
#
# The Startup folders through tools\boot_activesetup_check.ps1 -Part Startup on
# Windows PowerShell 5.1 -- real disk, real shortcuts, real Authenticode -- the
# judgement Active Setup and the Run keys use (2026-12-12):
#   - MEASURED FIRST: the runner's own Startup folders, each item's kind, a
#     shortcut's stored target and arguments, and the signer and built-in
#     name of every program the cases lean on, printed before anything is
#     asserted;
#   - the runner's own folders are graded and raise no finding and no gap, by
#     a 64-bit and by a 32-bit PowerShell, which must agree;
#   - [INFO], never raised: a shortcut to Edge or Chrome with a plain switch;
#   - raised: a shortcut to powershell -File in C:\Users\Public (CRITICAL),
#     rundll32 handed an unsigned DLL, a signed program placed directly in the
#     folder (the owner's rule), an Internet shortcut to a web page, to a file
#     in C:\Users\Public (CRITICAL) and to a network path (named, not
#     opened), and a shortcut in the all-users folder to one user's AppData;
#   - a folder this account may not open (a deny on the folder, and one on
#     its parent) is a raised gap on an administrator's token, with its done
#     marker.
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

$scr = Join-Path $env:TEMP ("dz_ci_st_{0}" -f $PID)
$md = Join-Path $scr 'm'
# Stand-in folders and payloads live OUTSIDE every staging folder (%TEMP% is
# one), so the rules under test are the judgement's, not the staging rule.
$pd = Join-Path $env:ProgramData ("dz_ci_st_{0}" -f $PID)
$ad = Join-Path $env:LOCALAPPDATA ("dz_ci_st_{0}" -f $PID)
$uDir = Join-Path $pd 'User'; $cDir = Join-Path $pd 'Common'; $bDir = Join-Path $pd 'Benign'
$deniedDirs = @()
New-Item -ItemType Directory -Path $md -Force | Out-Null
function Clear-M { Get-ChildItem -LiteralPath $md -Filter 'dz_*' -EA SilentlyContinue | Remove-Item -Force }
function Has([string]$n) { Test-Path (Join-Path $md "dz_$n.txt") }
function Sev([string]$n) { if (Has $n) { (Get-Content -LiteralPath (Join-Path $md "dz_$n.txt") -TotalCount 1).Trim() } else { '(no marker)' } }
function LineOf([string]$Text, [string]$Name) { (($Text -split "`r?`n") | Where-Object { $_ -match [regex]::Escape("Startup item '$Name' ") }) -join "`n" }
function New-Lnk([string]$Path, [string]$Target, [string]$Arguments = '') {
  $sh = New-Object -ComObject WScript.Shell
  try { $l = $sh.CreateShortcut($Path); $l.TargetPath = $Target; if ($Arguments) { $l.Arguments = $Arguments }; $l.Save() }
  finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($sh) }
}
function New-Url([string]$Path, [string]$Url) { Set-Content -LiteralPath $Path -Value @('[InternetShortcut]', "URL=$Url") -Encoding ASCII }
function Deny-Dir([string]$Dir) {
  $di = New-Object IO.DirectoryInfo $Dir; $a = $di.GetAccessControl('Access'); $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
  $a.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($me, 'ListDirectory, ReadData, ReadAttributes, ReadExtendedAttributes', 'ContainerInherit, ObjectInherit', 'None', 'Deny')))
  $script:deniedDirs += $Dir; $di.SetAccessControl($a)
}
$script:toolErrors = @()
function Run-Tool([hashtable]$With) {
  $all = @(& .\tools\boot_activesetup_check.ps1 -Part Startup @With 2>&1)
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
  Write-Host '---- MEASURED: the runner''s own Startup folders (each item: kind, stored target and arguments) ----'
  $own = @()
  foreach ($sf in 'Startup', 'CommonStartup') {
    $p = ''
    try { $p = [Environment]::GetFolderPath($sf) } catch {}
    Write-Host ("  {0}: {1}" -f $sf, $p)
    if (-not $p -or -not (Test-Path -LiteralPath $p)) { Write-Host '    (not there)'; continue }
    foreach ($f in @(Get-ChildItem -LiteralPath $p -File -Force -EA SilentlyContinue)) {
      $line = "    '{0}'" -f $f.Name
      if ($f.Extension -ieq '.lnk') {
        $sh = New-Object -ComObject WScript.Shell
        try { $l = $sh.CreateShortcut($f.FullName); $line += (" -> '{0}' args '{1}' workdir '{2}' icon '{3}'" -f $l.TargetPath, $l.Arguments, $l.WorkingDirectory, $l.IconLocation); if ($l.TargetPath) { $own += [string]$l.TargetPath } }
        finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($sh) }
      }
      Write-Host $line
    }
  }
  Write-Host '---- MEASURED: signer and built-in name of the programs the cases lean on ----'
  foreach ($f in @($own) + @($chrome, $edge, (Join-Path $sys32 'rundll32.exe'), (Join-Path $sys32 'WindowsPowerShell\v1.0\powershell.exe'))) {
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { Write-Host ("  {0}: not on this runner" -f $f); continue }
    $x = Facts $f
    Write-Host ("  {0}: {1}, signed by '{2}', built as '{3}'" -f $f, $x.Status, $x.CN, $x.Built)
  }
  Write-Host '---- end of measured facts ----'

  # ---- the runner itself ----
  Clear-M
  $o = Run-Tool @{ MarkerDir = $md }
  Write-Host '---- MEASURED: the runner''s own Startup folders, as graded ----'
  Write-Host $o
  Write-Host '---- end of the runner''s own folders ----'
  Expect ($script:toolErrors.Count -eq 0) 'the run on the runner''s own folders wrote nothing to the error stream' (($script:toolErrors | ForEach-Object { [string]$_ }) -join "`n")
  $raised = ($o -split "`r?`n" | Where-Object { $_ -match '^\[(WARNING|CRITICAL)\]' }) -join "`n"
  Expect (-not (Has 'cmdline_startup')) 'the runner''s own Startup items raise no finding' $raised
  Expect (-not (Has 'cmdline_startup_gap')) 'the runner''s own Startup folders raise no gap' $raised
  Expect (Has 'cmdline_startup_done') 'the runner run wrote its done marker'
  Expect ($o -match '(?m)^\[(OK\] Startup folders: \d+ item\(s\) graded, none raised|INFO\] Startup folders: no item was found)') 'the runner run ends with its closing line' (($o -split "`r?`n" | Where-Object { $_ -match 'Startup folders:' }) -join "`n")
  $stray = @($o -split "`r?`n" | Where-Object { $_ -and $_ -notmatch '^(\[(OK|INFO|WARNING|CRITICAL|DEFERRED - ADMIN REQUIRED)\] |--- \[T1547\.|  )' })
  Expect ($stray.Count -eq 0) 'every line the tool printed is a tagged line, a section header or an indented note' ($stray -join "`n")

  # ---- the same folders through a 32-bit PowerShell ----
  $ps32 = Join-Path $env:SystemRoot 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'
  if ([Environment]::Is64BitProcess -and (Test-Path -LiteralPath $ps32 -PathType Leaf)) {
    $md32 = Join-Path $scr 'm32'; New-Item -ItemType Directory -Path $md32 -Force | Out-Null
    $out32 = Join-Path $scr 'out32.txt'; $err32 = Join-Path $scr 'err32.txt'
    $tool = (Resolve-Path -LiteralPath '.\tools\boot_activesetup_check.ps1').Path
    $null = Start-Process -FilePath $ps32 -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $tool + '"'), '-Part', 'Startup', '-MarkerDir', ('"' + $md32 + '"')) -RedirectStandardOutput $out32 -RedirectStandardError $err32 -PassThru -NoNewWindow -Wait
    # A 32-bit PowerShell is shown shortcuts through the 32-bit shell, so the
    # tool hands the part to the 64-bit one and says so in one [INFO] line.
    $o32 = ''; $e32 = ''
    try { $o32 = [IO.File]::ReadAllText($out32) } catch {}
    try { $e32 = [IO.File]::ReadAllText($err32) } catch {}
    Write-Host '---- MEASURED: the same run by a 32-bit PowerShell ----'
    Write-Host $o32
    Write-Host '---- end of the 32-bit run ----'
    Expect ($e32.Trim().Length -eq 0) 'the 32-bit run wrote nothing to the error stream' $e32
    $m32 = @(Get-ChildItem -LiteralPath $md32 -Filter 'dz_*' -EA SilentlyContinue | ForEach-Object { $_.Name })
    Expect ($m32.Count -eq 1 -and $m32[0] -eq 'dz_cmdline_startup_done.txt') 'the 32-bit run raises nothing and writes its done marker' ($m32 -join ', ')
    $l64 = @($o -split "`r?`n" | Where-Object { $_ -match '^\[(OK|INFO|WARNING|CRITICAL)\] ' })
    $l32 = @($o32 -split "`r?`n" | Where-Object { $_ -match '^\[(OK|INFO|WARNING|CRITICAL)\] ' -and $_ -notmatch 'this is a 32-bit PowerShell' })
    $diff = @(Compare-Object -ReferenceObject $l64 -DifferenceObject $l32 | ForEach-Object { $_.SideIndicator + ' ' + $_.InputObject })
    Expect ($o32 -match 'this is a 32-bit PowerShell, which is shown shortcuts through the 32-bit shell; the 64-bit PowerShell grades them instead') 'a 32-bit PowerShell hands the Startup part to the 64-bit one, and says so' $o32
    Expect ($diff.Count -eq 0 -and $l32.Count -gt 0) 'a 32-bit PowerShell grades the same Startup folders to the same lines as a 64-bit one' ($diff -join "`n")
  } else { Skip 'a 32-bit PowerShell grades the same folders to the same lines' 'this step is not running in a 64-bit PowerShell, or there is no 32-bit one' }

  # ---- planted files ----
  foreach ($d in $uDir, $cDir, $bDir) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
  Set-Content -LiteralPath (Join-Path $pd 'x.dll') -Value 'not a signed file' -Encoding ASCII
  $haveChrome = Test-Path -LiteralPath $chrome -PathType Leaf
  $haveEdge = Test-Path -LiteralPath $edge -PathType Leaf
  $adChrome = Join-Path $ad 'chrome.exe'
  if ($haveChrome) { New-Item -ItemType Directory -Path $ad -Force | Out-Null; Copy-Item -LiteralPath $chrome -Destination $adChrome -Force }

  # ---- what must NOT be raised ----
  if ($haveEdge) { New-Lnk (Join-Path $bDir 'b_edge.lnk') $edge '--no-startup-window' } else { Skip 'a shortcut to Edge with a plain switch is [INFO]' 'Edge is not on this runner' }
  if ($haveChrome) { New-Lnk (Join-Path $bDir 'b_chrome.lnk') $chrome '--no-startup-window' } else { Skip 'a shortcut to Chrome with a plain switch is [INFO]' 'Chrome is not on this runner' }
  Set-Content -LiteralPath (Join-Path $bDir 'desktop.ini') -Value '[.ShellClassInfo]' -Encoding ASCII
  # Hidden and system, as Windows writes it: only then is it the folder's own
  # metadata (a plain desktop.ini is graded like any placed file).
  [IO.File]::SetAttributes((Join-Path $bDir 'desktop.ini'), [IO.FileAttributes]'Hidden, System')
  Clear-M
  $o = Run-Tool @{ MarkerDir = $md; CiStartupUser = $bDir }
  Write-Host '---- the benign plants, as graded ----'; Write-Host $o
  Expect ($script:toolErrors.Count -eq 0) 'the benign run wrote nothing to the error stream' (($script:toolErrors | ForEach-Object { [string]$_ }) -join "`n")
  Expect (-not (Has 'cmdline_startup') -and -not (Has 'cmdline_startup_gap') -and (Has 'cmdline_startup_done')) 'the benign plants raise nothing and the run writes its done marker' $o
  if ($haveEdge) { Expect ((LineOf $o 'b_edge.lnk') -match "^\[INFO\] .*one of Microsoft's applications outside the Windows folder") 'a shortcut to Edge with a plain switch is [INFO]' (LineOf $o 'b_edge.lnk') }
  if ($haveChrome) { Expect ((LineOf $o 'b_chrome.lnk') -match "^\[INFO\] .*another vendor's program handed nothing but plain switches") 'a shortcut to Chrome with a plain switch is [INFO]' (LineOf $o 'b_chrome.lnk') }
  Expect ($o -notmatch "Startup item 'desktop\.ini'") 'desktop.ini is folder metadata, never graded' $o

  # ---- what must be raised ----
  New-Lnk (Join-Path $uDir 'm_ps.lnk') (Join-Path $sys32 'WindowsPowerShell\v1.0\powershell.exe') '-File C:\Users\Public\dz_ci_st_absent.ps1'
  New-Lnk (Join-Path $uDir 'm_rundll.lnk') (Join-Path $sys32 'rundll32.exe') ((Join-Path $pd 'x.dll') + ',Start')
  if ($haveChrome) { Copy-Item -LiteralPath $chrome -Destination (Join-Path $uDir 'm_placed.exe') -Force }
  Set-Content -LiteralPath (Join-Path $pd 'notes.txt') -Value 'notes' -Encoding ASCII
  New-Lnk (Join-Path $uDir 'm_doc.lnk') (Join-Path $pd 'notes.txt')
  New-Url (Join-Path $uDir 'm_web.url') 'https://example.invalid/dz'
  New-Url (Join-Path $uDir 'm_file.url') 'file:///C:/Users/Public/dz_ci_st_absent.exe'
  New-Url (Join-Path $uDir 'm_unc.url') '\\192.0.2.1\share\x.exe'
  if ($haveChrome) { New-Lnk (Join-Path $cDir 'm_common_appdata.lnk') $adChrome '--no-startup-window' }
  # An Internet shortcut whose first URL= is a decoy outside its own section.
  Set-Content -LiteralPath (Join-Path $uDir 'm_decoy.url') -Value @('[Decoy]', 'URL=https://example.invalid/benign', '[InternetShortcut]', 'URL=file:///C:/Users/Public/dz_ci_st_absent.exe') -Encoding ASCII
  # A signed program started in a staging folder (its working folder).
  if ($haveChrome) {
    $sh = New-Object -ComObject WScript.Shell
    try { $l = $sh.CreateShortcut((Join-Path $uDir 'm_workdir.lnk')); $l.TargetPath = $chrome; $l.Arguments = '--no-startup-window'; $l.WorkingDirectory = 'C:\Users\Public'; $l.Save() }
    finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($sh) }
  }
  # An item that is itself a symbolic link to a server: named from the
  # folder's listing, never opened (opening it would offer this account's
  # credentials to that host).
  # (mklink, not New-Item: Windows PowerShell 5.1 refuses a link whose
  # target it cannot find, and looking would contact the host.
  # CreateSymbolicLinkW does not touch the target.)
  $haveLink = $false
  # (Neither path holds a space, so no quotes are handed to cmd.)
  # (stdout only: under 'Stop', a native program's stderr redirected into the
  # pipeline is a terminating error on 5.1, and a failure must reach the SKIP.)
  $mk = & cmd.exe /c mklink (Join-Path $uDir 'm_link.lnk') '\\192.0.2.1\share\x.lnk'
  if ($LASTEXITCODE -eq 0) { $haveLink = $true } else { Skip 'a Startup item that is a symbolic link to a server is named, never opened' ('mklink failed: ' + (($mk | ForEach-Object { [string]$_ }) -join ' ')) }
  Clear-M
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $o = Run-Tool @{ MarkerDir = $md; CiStartupUser = $uDir; CiStartupCommon = $cDir }
  $sw.Stop()
  Write-Host ("---- the malign plants, as graded ({0:N1} s) ----" -f $sw.Elapsed.TotalSeconds); Write-Host $o
  Expect ($script:toolErrors.Count -eq 0) 'the malign run wrote nothing to the error stream' (($script:toolErrors | ForEach-Object { [string]$_ }) -join "`n")
  Expect ((Sev 'cmdline_startup') -eq 'CRITICAL') "the malign plants raise a CRITICAL marker (got $(Sev 'cmdline_startup'))"
  Expect (Has 'cmdline_startup_done') 'the malign run wrote its done marker'
  Expect ($o -notmatch '(?m)^\[OK\] Startup folders:') 'no all-clear is said over raised items' $o
  foreach ($c in @(
      @('m_ps.lnk', 'CRITICAL', 'a shortcut to powershell -File in C:\Users\Public'),
      @('m_rundll.lnk', 'WARNING|CRITICAL', 'a shortcut to rundll32 handed an unsigned DLL'),
      @('m_web.url', 'WARNING', 'an Internet shortcut to a web page'),
      @('m_file.url', 'CRITICAL', 'an Internet shortcut to a file in C:\Users\Public'),
      @('m_unc.url', 'WARNING', 'an Internet shortcut to a network path (named, not opened)'),
      @('m_doc.lnk', 'WARNING', 'a shortcut to a document (opened through its file association)'),
      @('m_decoy.url', 'CRITICAL', 'an Internet shortcut whose own section points at a file in C:\Users\Public (the decoy URL= outside it is not what Windows opens)'))) {
    $l = LineOf $o $c[0]
    Expect ($l -match ('^\[(' + $c[1] + ')\] Startup item ')) ("{0} is raised ({1})" -f $c[2], $c[1]) $l
  }
  Expect ((LineOf $o 'm_web.url') -match 'is an Internet shortcut: Windows opens its address .* -- https://example\.invalid/dz --') 'the web-page Internet shortcut prints its address' (LineOf $o 'm_web.url')
  Expect ((LineOf $o 'm_doc.lnk') -match 'which is not a program: Windows opens it through its file association') 'a shortcut to a document says it opens through its file association (the benign corpus'' [startup-not-a-program] signature)' (LineOf $o 'm_doc.lnk')
  Expect ($sw.Elapsed.TotalSeconds -lt 60) ("the run that names a network path finished in {0:N1} s (opening \\192.0.2.1 would wait on SMB)" -f $sw.Elapsed.TotalSeconds)
  if ($haveChrome) {
    Expect ((LineOf $o 'm_placed.exe') -match '^\[WARNING\] .*placed directly in a Startup folder') 'a signed program placed directly in a Startup folder is a WARNING (the owner''s rule)' (LineOf $o 'm_placed.exe')
    Expect ((LineOf $o 'm_common_appdata.lnk') -match '^\[WARNING\] ') 'a shortcut in the all-users folder to one user''s AppData is a WARNING' (LineOf $o 'm_common_appdata.lnk')
  }
  Expect ($o -match 'timestomping') 'the raised items carry the when-line caveat' $o
  if ($haveChrome) { Expect ((LineOf $o 'm_workdir.lnk') -match '^\[CRITICAL\] .*in a staging folder \(C:\\Users\\Public\)') 'a signed program started in C:\Users\Public (its working folder) is CRITICAL' (LineOf $o 'm_workdir.lnk') }
  if ($haveLink) { Expect ((LineOf $o 'm_link.lnk') -match '^\[WARNING\] .*a link or a cloud placeholder, which this audit does not open') 'a Startup item that is a symbolic link to a server is named, never opened' (LineOf $o 'm_link.lnk') }

  # ---- folders this account may not open ----
  # A deny on the folder itself (caught when it is listed), and one on its
  # parent (caught when the folder is looked up).
  $dSelf = Join-Path $pd 'DeniedSelf'; New-Item -ItemType Directory -Path $dSelf -Force | Out-Null
  $dPar = Join-Path $pd 'DeniedParent'; $dParKid = Join-Path $dPar 'Startup'; New-Item -ItemType Directory -Path $dParKid -Force | Out-Null
  Deny-Dir $dSelf; Deny-Dir $dPar
  foreach ($dc in @(@($dSelf, 'a deny on the folder itself'), @($dParKid, 'a deny on its parent'))) {
    Clear-M
    $o = Run-Tool @{ MarkerDir = $md; CiStartupUser = $dc[0] }
    Write-Host ("---- a Startup folder with {0}, as graded ----" -f $dc[1]); Write-Host $o
    Expect ((Sev 'cmdline_startup_gap') -eq 'WARNING' -and $o -match '(?m)^\[WARNING\] Startup folder check NOT performed -- ') ("a Startup folder with {0} is a raised gap on an administrator's token" -f $dc[1]) $o
    Expect (-not (Has 'cmdline_startup_deferred')) ("an administrator's refusal ({0}) is not deferred" -f $dc[1]) $o
    Expect ($o -notmatch '(?m)^\[(OK|INFO)\] Startup folders:') ("no closing line is said over the gap ({0})" -f $dc[1]) $o
    Expect (Has 'cmdline_startup_done') ("the gap run still writes its done marker ({0})" -f $dc[1])
  }
} finally {
  foreach ($d in $deniedDirs) {
    try {
      $di = New-Object IO.DirectoryInfo $d; $a = $di.GetAccessControl('Access')
      foreach ($r in @($a.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.AccessControlType -eq 'Deny' })) { [void]$a.RemoveAccessRuleSpecific($r) }
      $di.SetAccessControl($a)
    } catch { Write-Host "undeny failed for ${d}: $($_.Exception.Message) -- resetting with icacls"; & icacls.exe $d /reset /T /C /Q | Out-Null }
  }
  Remove-Item -LiteralPath $pd -Recurse -Force -EA SilentlyContinue
  Remove-Item -LiteralPath $ad -Recurse -Force -EA SilentlyContinue
  Remove-Item -LiteralPath $scr -Recurse -Force -EA SilentlyContinue
}
Complete-Expectations 'the Startup folders step'
