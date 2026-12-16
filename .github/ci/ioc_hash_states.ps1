# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It plants a scratch folder with a deny-ListDirectory subfolder and a file
# held open with no sharing; do not run it on a machine you use. It lives in
# .github/ so it never reaches a USB stick.
#
# tools\ioc_hash_check.ps1 (18k) through its real walk, with -ScanDir pointed
# at the scratch folders:
#   a file whose SHA256 is on the list           -> the CRITICAL match
#   a file open for writing, letting others read -> hashed, no gap (and
#                                                   Get-FileHash must refuse it)
#   a file held open with FileShare.None         -> named with its reason, gap
#   a symbolic link                              -> named, never opened, gap
#   a priority folder this account may not list -> named, raised gap
# It used to skip both silently and print "[OK] ... no matches".
$ErrorActionPreference = 'Stop'
$st = (.\tools\ioc_hash_check.ps1 -SelfTest) -join "`n"
if ($LASTEXITCODE -ne 0) { Write-Host $st; throw 'ioc_hash_check -SelfTest failed' }
$base = Join-Path $env:TEMP ("dz_ci_18k_{0}" -f $PID)
$open = Join-Path $base 'open'; $shut = Join-Path $base 'shut'
$gm = Join-Path $env:TEMP 'dz_iochit_18k_gap.txt'; $hm = Join-Path $env:TEMP 'dz_iochit_18k.txt'
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User
$rule = New-Object Security.AccessControl.FileSystemAccessRule($me, 'ListDirectory', 'Deny')
$fs = $null
try {
  New-Item -ItemType Directory -Path $open, $shut -Force | Out-Null
  $bad = Join-Path $open 'dzci_known_bad.exe'
  Set-Content -LiteralPath $bad -Value ('dz ci known bad ' + $PID) -Encoding ASCII
  $h = (Get-FileHash -LiteralPath $bad -Algorithm SHA256).Hash.ToLower()
  $list = Join-Path $base 'hashes.txt'
  Set-Content -LiteralPath $list -Value @('# CI list', ($h + '|DzCiFamily|CI')) -Encoding ASCII
  # A file another process is WRITING, letting others read (the shape of an
  # installer extracting, or PowerShell's own policy-test script in TEMP):
  # Get-FileHash's FileShare.Read conflicts with that writer, and #327's first
  # full run raised a false gap on a healthy runner. It must be hashed.
  $busy = Join-Path $open 'dzci_being_written.ps1'
  Set-Content -LiteralPath $busy -Value '# dz ci file being written' -Encoding ASCII
  $wr = [IO.File]::Open($busy, 'Open', 'ReadWrite', 'Read')
  try {
    $gfh = 'hashed'
    try { $null = Get-FileHash -LiteralPath $busy -Algorithm SHA256 -ErrorAction Stop } catch { $gfh = 'refused: ' + $_.Exception.Message }
    Write-Host ("MEASURED: Get-FileHash on a file open for writing that lets others read: {0}" -f $gfh)
    # The case must reproduce the defect it guards against, or the "must be
    # hashed" check below passes for the wrong reason.
    if ($gfh -notlike 'refused*') { throw 'Get-FileHash hashed a file open for writing: this case no longer reproduces the defect, so it proves nothing -- find what does' }
    Remove-Item $gm, $hm -Force -EA SilentlyContinue
    $o = (.\tools\ioc_hash_check.ps1 -IocFile $list -ScanDir $open) -join "`n"
  } finally { $wr.Dispose() }
  Write-Host $o
  if ($o -notmatch 'dzci_known_bad\.exe -- IOC HASH MATCH' -or -not (Test-Path $hm)) { throw 'a file on the list was not the CRITICAL match' }
  if (Test-Path $gm) { throw "a clean walk raised a gap (a file being written that lets others read must be hashed): $o" }
  Remove-Item -LiteralPath $busy -Force
  # A file held open with no sharing cannot be hashed.
  $locked = Join-Path $open 'dzci_locked.dll'
  Set-Content -LiteralPath $locked -Value 'x' -Encoding ASCII
  $fs = [IO.File]::Open($locked, 'Open', 'Read', 'None')
  $denied = $false
  try { $a = Get-Acl -LiteralPath $shut; $a.AddAccessRule($rule); Set-Acl -LiteralPath $shut -AclObject $a; try { $null = [IO.Directory]::GetFileSystemEntries($shut) } catch { $denied = $true } } catch { Write-Host "[ SKIP ] deny ACL could not be set: $($_.Exception.Message)" }
  # A link is named and never opened: one in TEMP can lead to a server. It
  # points at a local file here; what matters is that the tool does not
  # follow it.
  $lnk = Join-Path $open 'dzci_link.dll'
  $linked = $false
  try { New-Item -ItemType SymbolicLink -Path $lnk -Target $bad -ErrorAction Stop | Out-Null; $linked = $true } catch { Write-Host "[ SKIP ] no symbolic link could be made here ($($_.Exception.Message)) -- the link case is not exercised" }
  Remove-Item $gm, $hm -Force -EA SilentlyContinue
  $o = (.\tools\ioc_hash_check.ps1 -IocFile $list -ScanDir $open, $shut) -join "`n"
  Write-Host $o
  if (-not (Test-Path $gm)) { throw "a file that could not be hashed (or a folder that refused to list) wrote no gap marker: $o" }
  if ($linked -and $o -notmatch 'dzci_link\.dll \(a link or a cloud placeholder, not opened\)') { throw "the link was not named as not opened: $o" }
  if ($o -notmatch ('(?m)^\[WARNING\] File hash IOC match NOT performed in full -- .*could not be hashed: .*dzci_locked\.dll \(in use by another process\)')) { throw "the locked file was not named with its reason: $o" }
  # Paths compare by their last part: TEMP is the 8.3 form (RUNNER~1) and the
  # tool prints files by their long name.
  if ($denied -and $o -notmatch ('could not be listed: [^;]*\\shut \(')) { throw "the folder that refused to list was not named: $o" }
  if (-not (Test-Path $hm)) { throw 'the match beside the gap was lost: a hit and a gap are both raised' }
  Write-Host '18k: a locked file and a folder that refuses to list are named and raised beside the match'
} finally {
  $ErrorActionPreference = 'Continue'
  if ($fs) { $fs.Dispose() }
  try { $a = Get-Acl -LiteralPath $shut; [void]$a.RemoveAccessRule($rule); Set-Acl -LiteralPath $shut -AclObject $a } catch {}
  Remove-Item -LiteralPath $base -Recurse -Force -EA SilentlyContinue
  Remove-Item $gm, $hm -Force -EA SilentlyContinue
  if (Test-Path -LiteralPath $base) { throw "cleanup failed: $base remains" }
}
exit 0
