# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It plants a scratch folder with a deny-ListDirectory subfolder and a file
# held open with no sharing; do not run it on a machine you use. It lives in
# .github/ so it never reaches a USB stick.
#
# tools\ioc_hash_check.ps1 (18k) through its real walk, with -ScanDir pointed
# at the scratch folders:
#   a HIDDEN file whose SHA256 is on the list    -> the CRITICAL match
#   a file open for writing, letting others read -> hashed, no gap (and
#                                                   Get-FileHash must refuse it)
#   a CompactOS-compressed file                  -> hashed, no gap
#   a folder named with a trailing dot, or a
#   trailing no-break space                      -> named, raised gap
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
  # Hidden, as malware sets itself: the walk listed without -Force, so the
  # hidden attribute alone kept a known-bad file out of 18k.
  [IO.File]::SetAttributes($bad, [IO.FileAttributes]::Hidden)
  $list = Join-Path $base 'hashes.txt'
  Set-Content -LiteralPath $list -Value @('# CI list', ($h + '|DzCiFamily|CI')) -Encoding ASCII
  # A CompactOS-compressed file (WOF, a reparse point that is only a way of
  # storing a local file) must be hashed: refusing "any reparse point" would
  # raise a false gap on every compressed driver.
  $wof = Join-Path $open 'dzci_compact.exe'
  $wb = New-Object byte[] 65536; $wb[0] = 0x4D; $wb[1] = 0x5A
  [IO.File]::WriteAllBytes($wof, $wb)
  $co = (& compact.exe /c /exe:xpress $wof 2>&1) -join ' '
  $cx = $LASTEXITCODE
  $wa = [int](Get-Item -LiteralPath $wof -Force).Attributes
  Write-Host ("MEASURED: compact /exe exited {0}; the file lists with attributes 0x{1:X} (reparse point: {2}) -- {3}" -f $cx, $wa, (($wa -band 0x400) -ne 0), $co)
  # The case proves something only if the file really became a WOF reparse
  # point; otherwise it is declared, never counted as a pass.
  if (($wa -band 0x400) -eq 0) { Write-Host '[ SKIP ] compact.exe did not make a CompactOS file here -- the compressed-file case is NOT exercised' }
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
  if ($o -notmatch 'dzci_known_bad\.exe -- IOC HASH MATCH' -or -not (Test-Path $hm)) { throw 'a HIDDEN file on the list was not the CRITICAL match' }
  if (Test-Path $gm) { throw "a clean walk raised a gap (a file being written that lets others read, and a compressed file, must be hashed): $o" }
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
  $hidden = Join-Path $open 'dzci_hidden.'
  $hiddenMade = $false
  & cmd.exe /d /c ('mkdir "\\?\' + $hidden + '" && echo x> "\\?\' + $hidden + '\h.ps1"') 2>&1 | Out-Null
  $hiddenMade = (@([IO.Directory]::GetFileSystemEntries($open) | Where-Object { [IO.Path]::GetFileName($_) -ceq 'dzci_hidden.' }).Count -gt 0)
  Write-Host ("MEASURED: a folder named with a trailing dot was {0}" -f $(if ($hiddenMade) { 'made' } else { 'NOT made -- the case is not exercised' }))
  # The same with a trailing no-break space (U+00A0), which .NET Framework
  # also drops from the end of a path and which needs no \\?\ to make.
  $nbName = 'dzci_nbsp' + [char]0xA0
  & cmd.exe /d /c ('mkdir "\\?\' + (Join-Path $open $nbName) + '" && echo x> "\\?\' + (Join-Path $open $nbName) + '\n.ps1"') 2>&1 | Out-Null
  $nbMade = (@([IO.Directory]::GetFileSystemEntries($open) | Where-Object { [IO.Path]::GetFileName($_) -ceq $nbName }).Count -gt 0)
  Write-Host ("MEASURED: a folder named with a trailing no-break space was {0}" -f $(if ($nbMade) { 'made' } else { 'NOT made -- the case is not exercised' }))
  $lnk = Join-Path $open 'dzci_link.dll'
  $linked = $false
  try { New-Item -ItemType SymbolicLink -Path $lnk -Target $bad -ErrorAction Stop | Out-Null; $linked = $true } catch { Write-Host "[ SKIP ] no symbolic link could be made here ($($_.Exception.Message)) -- the link case is not exercised" }
  Remove-Item $gm, $hm -Force -EA SilentlyContinue
  $o = (.\tools\ioc_hash_check.ps1 -IocFile $list -ScanDir $open, $shut) -join "`n"
  Write-Host $o
  if (-not (Test-Path $gm)) { throw "a file that could not be hashed (or a folder that refused to list) wrote no gap marker: $o" }
  if ($linked -and $o -notmatch 'dzci_link\.dll \(a link, not followed\)') { throw "the link was not named as not followed: $o" }
  # A folder Windows lists but will not open by name: a trailing dot, made
  # through \\?\ as an attacker would. Its file must not vanish into "churn".
  if ($hiddenMade -and $o -notmatch '(?m)^\[WARNING\] File hash IOC match NOT performed in full -- .*dzci_hidden') { throw "the folder with a trailing dot (and the file in it) was not named in the gap line: $o" }
  if ($nbMade -and $o -notmatch '(?m)^\[WARNING\] File hash IOC match NOT performed in full -- .*dzci_nbsp') { throw "the folder with a trailing no-break space was not named in the gap line: $o" }
  if ($o -notmatch ('(?m)^\[WARNING\] File hash IOC match NOT performed in full -- .*could not be hashed: .*dzci_locked\.dll \(in use by another process\)')) { throw "the locked file was not named with its reason: $o" }
  # Paths compare by their last part: TEMP is the 8.3 form (RUNNER~1) and the
  # tool prints files by their long name.
  if ($denied -and $o -notmatch ('could not be listed: [^;]*\\shut \(')) { throw "the folder that refused to list was not named: $o" }
  if (-not (Test-Path $hm)) { throw 'the match beside the gap was lost: a hit and a gap are both raised' }
  Write-Host '18k: a locked file and a folder that refuses to list are named and raised beside the match'
} finally {
  $ErrorActionPreference = 'Continue'
  if ($fs) { $fs.Dispose() }
  & cmd.exe /d /c ('rmdir /s /q "\\?\' + (Join-Path $open 'dzci_hidden.') + '"') 2>&1 | Out-Null
  & cmd.exe /d /c ('rmdir /s /q "\\?\' + (Join-Path $open ('dzci_nbsp' + [char]0xA0)) + '"') 2>&1 | Out-Null
  try { $a = Get-Acl -LiteralPath $shut; [void]$a.RemoveAccessRule($rule); Set-Acl -LiteralPath $shut -AclObject $a } catch {}
  Remove-Item -LiteralPath $base -Recurse -Force -EA SilentlyContinue
  Remove-Item $gm, $hm -Force -EA SilentlyContinue
  if (Test-Path -LiteralPath $base) { throw "cleanup failed: $base remains" }
}
exit 0
