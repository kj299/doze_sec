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
#   a known-bad file inside a folder named with a
#   trailing dot, a trailing no-break space, or
#   NUL                                          -> the CRITICAL match: the walk
#                                                   opens by file ID, so a name
#                                                   .NET cannot open hides nothing
#   a CompactOS-compressed file on the list      -> the CRITICAL match (its data
#                                                   is read, not its stub)
#   a symbolic link to \\192.0.2.4\...           -> named, never followed: no
#                                                   connection (timed)
#   a file held open with FileShare.None         -> named with its reason, gap
#   a symbolic link                              -> named, never opened, gap
#   a directory junction                         -> named as not followed;
#                                                   the file behind it is never hashed
#   the odd folders beside the hidden known-bad  -> the known-bad file is still
#   file                                            the CRITICAL match in the same run
#   a priority folder this account may not list -> named, raised gap
# It used to skip both silently and print "[OK] ... no matches".
# The by-ID facts the walk leans on are printed (MEASURED) before anything
# is asserted, so a failed run's log already holds them.
# A terminating error ends this body with exit 1. A statement-terminating
# error inside `try { } finally { $ErrorActionPreference = 'Continue' }`
# otherwise resumes AFTER the finally, and the body runs its own exit 0:
# #327's 18k step read success that way. lint.yml enforces this line.
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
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
  # A CompactOS-compressed file (WOF, a reparse point that is only a way of
  # storing a local file) must be hashed, and hashed as its DATA: its hash is
  # on the list, so a reader that read the stub behind the reparse point
  # (opened without following it) would miss it, and this run says so.
  $wof = Join-Path $open 'dzci_compact.exe'
  $wb = New-Object byte[] 65536; $wb[0] = 0x4D; $wb[1] = 0x5A; $wb[2] = [byte]($PID % 251)
  [IO.File]::WriteAllBytes($wof, $wb)
  $wofHash = (Get-FileHash -LiteralPath $wof -Algorithm SHA256).Hash.ToLower()
  Set-Content -LiteralPath $list -Value @('# CI list', ($h + '|DzCiFamily|CI'), ($wofHash + '|DzCiCompact|CI')) -Encoding ASCII
  $co = (& compact.exe /c /exe:xpress4k $wof 2>&1) -join ' '
  $cx = $LASTEXITCODE
  $wa = [int](Get-Item -LiteralPath $wof -Force).Attributes
  Write-Host ("MEASURED: compact /exe exited {0}; the file lists with attributes 0x{1:X} (reparse point: {2}) -- {3}" -f $cx, $wa, (($wa -band 0x400) -ne 0), $co)
  # MEASURED on the 5.1 runner (#328): compact succeeds (8:1) and the file
  # still lists as 0x20 -- Windows does not show a CompactOS file as a
  # reparse point in a listing, so the walk hashes it like any file. Either
  # way the clean walk below must raise no gap; only a failed compact leaves
  # the case unexercised, and that is declared.
  if ($cx -ne 0) { Write-Host '[ SKIP ] compact.exe failed here -- the compressed-file case is NOT exercised' }
  elseif (($wa -band 0x400) -eq 0) { Write-Host 'MEASURED: compressed, and not listed as a reparse point: hashed like any file (the clean walk below must raise no gap)' }
  else { Write-Host 'MEASURED: compressed, and listed as a reparse point: the reparse-tag decision must open it (the clean walk below must raise no gap)' }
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
  if ($cx -eq 0 -and $o -notmatch 'dzci_compact\.exe -- IOC HASH MATCH: DzCiCompact') { throw "the CompactOS-compressed file on the list was not matched: its data was not what was hashed: $o" }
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
  & cmd.exe /d /c ('mkdir "\\?\' + $hidden + '"') 2>&1 | Out-Null
  $hiddenMade = (@([IO.Directory]::GetFileSystemEntries($open) | Where-Object { [IO.Path]::GetFileName($_) -ceq 'dzci_hidden.' }).Count -gt 0)
  if ($hiddenMade) { [IO.File]::Copy($bad, ('\\?\' + $hidden + '\dzci_dot_bad.exe')) }
  Write-Host ("MEASURED: a folder named with a trailing dot was {0}" -f $(if ($hiddenMade) { 'made' } else { 'NOT made -- the case is not exercised' }))
  # The same with a trailing no-break space (U+00A0), which .NET Framework
  # also drops from the end of a path and which needs no \\?\ to make.
  $nbName = 'dzci_nbsp' + [char]0xA0
  & cmd.exe /d /c ('mkdir "\\?\' + (Join-Path $open $nbName) + '"') 2>&1 | Out-Null
  $nbMade = (@([IO.Directory]::GetFileSystemEntries($open) | Where-Object { [IO.Path]::GetFileName($_) -ceq $nbName }).Count -gt 0)
  if ($nbMade) { [IO.File]::Copy($bad, ('\\?\' + (Join-Path $open $nbName) + '\dzci_nb_bad.exe')) }
  Write-Host ("MEASURED: a folder named with a trailing no-break space was {0}" -f $(if ($nbMade) { 'made' } else { 'NOT made -- the case is not exercised' }))
  # A folder named NUL: asked for by name it is the device.
  $nulDir = Join-Path $open 'NUL'
  & cmd.exe /d /c ('mkdir "\\?\' + $nulDir + '"') 2>&1 | Out-Null
  $nulMade = (@([IO.Directory]::GetFileSystemEntries($open) | Where-Object { [IO.Path]::GetFileName($_) -ceq 'NUL' }).Count -gt 0)
  if ($nulMade) { [IO.File]::Copy($bad, ('\\?\' + $nulDir + '\dzci_nul_bad.exe')) }
  Write-Host ("MEASURED: a folder named NUL was {0}" -f $(if ($nulMade) { 'made' } else { 'NOT made -- the case is not exercised' }))
  # MEASURED, before asserting: how Windows PowerShell 5.1 lists a folder
  # that holds such names. #327's run saw `Get-ChildItem -Recurse` stop with
  # a Win32Exception here; whether the PARENT listing fails too decides how
  # much one such folder could hide, and the walk must survive either.
  foreach ($probe in @(@('one folder', @{ LiteralPath = $open; Force = $true; ErrorAction = 'Stop' }), @('recursive', @{ LiteralPath = $open; Recurse = $true; Force = $true; ErrorAction = 'Stop' }))) {
    $got = 'listed'
    $sp = $probe[1]
    try { $n = @(Get-ChildItem @sp).Count; $got = "listed $n item(s)" } catch { $got = ('threw ' + $_.Exception.GetType().Name + ' (target: ' + [string]$_.TargetObject + '): ' + $_.Exception.Message) }
    Write-Host ("MEASURED: Get-ChildItem {0} over the folder holding the odd names: {1}" -f $probe[0], $got)
  }
  # A directory junction is never followed: one in TEMP can lead to another
  # drive. The known-bad file placed behind it must not be hashed through it.
  $far = Join-Path $base 'far'
  New-Item -ItemType Directory -Path $far -Force | Out-Null
  Copy-Item -LiteralPath $bad -Destination (Join-Path $far 'dzci_far.exe') -Force
  [IO.File]::SetAttributes((Join-Path $far 'dzci_far.exe'), [IO.FileAttributes]::Normal)
  $jn = Join-Path $open 'dzci_junction'
  & cmd.exe /d /c ('mklink /J "' + $jn + '" "' + $far + '"') 2>&1 | Out-Null
  $junctioned = Test-Path -LiteralPath (Join-Path $jn 'dzci_far.exe')
  Write-Host ("MEASURED: a directory junction to a folder holding a known-bad file was {0}" -f $(if ($junctioned) { 'made' } else { 'NOT made -- the junction case is not exercised' }))
  # A known-bad file in a subfolder that sorts AFTER the odd folders: a walk
  # that stopped descending once a listing failed would still find the one
  # beside them in the root, and pass for the wrong reason.
  $after = Join-Path $open 'zz_after'
  New-Item -ItemType Directory -Path $after -Force | Out-Null
  Copy-Item -LiteralPath $bad -Destination (Join-Path $after 'dzci_deep_bad.exe') -Force
  [IO.File]::SetAttributes((Join-Path $after 'dzci_deep_bad.exe'), [IO.FileAttributes]::Normal)
  $lnk = Join-Path $open 'dzci_link.dll'
  $linked = $false
  try { New-Item -ItemType SymbolicLink -Path $lnk -Target $bad -ErrorAction Stop | Out-Null; $linked = $true } catch { Write-Host "[ SKIP ] no symbolic link could be made here ($($_.Exception.Message)) -- the link case is not exercised" }
  # A symbolic link to a share where nothing answers (TEST-NET-1): followed,
  # the audit would try to connect and offer the share its credentials.
  $uncLnk = Join-Path $open 'dzci_unc.dll'
  $uncMade = $false
  $mk = (& cmd.exe /d /c ('mklink "' + $uncLnk + '" "\\192.0.2.4\dz_ci_share\x.dll"') 2>&1) -join ' '
  # Asked of the folder's listing: Test-Path on the link would follow it.
  $uncMade = (@([IO.Directory]::GetFileSystemEntries($open) | Where-Object { [IO.Path]::GetFileName($_) -ceq 'dzci_unc.dll' }).Count -gt 0)
  Write-Host ("MEASURED: a symbolic link to \\192.0.2.4 was {0} ({1})" -f $(if ($uncMade) { 'made' } else { 'NOT made -- its no-connection case is not exercised' }), $mk)
  . .\.github\ci\lib\ioc_hash_byid_facts.ps1
  Remove-Item $gm, $hm -Force -EA SilentlyContinue
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $o = (.\tools\ioc_hash_check.ps1 -IocFile $list -ScanDir $open, $shut) -join "`n"
  $sw.Stop()
  Write-Host $o
  Write-Host ("MEASURED: the walk with the odd folders, the links and the denied folder took {0} s" -f [Math]::Round($sw.Elapsed.TotalSeconds, 1))
  if (-not (Test-Path $gm)) { throw "a file that could not be hashed (or a folder that refused to list) wrote no gap marker: $o" }
  if ($linked -and $o -notmatch 'dzci_link\.dll \(a link, not followed\)') { throw "the link was not named as not followed: $o" }
  # Folders .NET cannot open by name (a trailing dot, made through \\?\ as
  # an attacker would; a trailing no-break space; NUL): opened by file ID,
  # each one's known-bad file is the match. Before the walk by ID they were
  # a gap at best. The no-break space is printed by its NUMBER, or the line
  # would name the decoy (#328's run at fffae64).
  if ($hiddenMade -and $o -notmatch 'dzci_hidden\.\\dzci_dot_bad\.exe -- IOC HASH MATCH') { throw "the known-bad file inside the folder named with a trailing dot was not matched: $o" }
  if ($nbMade -and $o -notmatch 'dzci_nbsp<U\+00A0>\\dzci_nb_bad\.exe -- IOC HASH MATCH') { throw "the known-bad file inside the folder named with a trailing no-break space was not matched (or not printed by its number): $o" }
  if ($nulMade -and $o -notmatch '\\NUL\\dzci_nul_bad\.exe -- IOC HASH MATCH') { throw "the known-bad file inside the folder named NUL was not matched: $o" }
  if ($uncMade) {
    if ($o -notmatch 'dzci_unc\.dll \(a link, not followed\)') { throw "the link to a share was not named as not followed: $o" }
    if ($script:byIdControl -ge 5 -and $sw.Elapsed.TotalSeconds -ge ($script:byIdControl / 2)) { throw ("the walk took {0} s against {1} s for one failed connection attempt: something tried to reach the planted share" -f [Math]::Round($sw.Elapsed.TotalSeconds, 1), [Math]::Round($script:byIdControl, 1)) }
    if ($script:byIdControl -lt 5) { Write-Host ('[ SKIP ] the no-connection timing proof: this runner gave up on an address where nothing answers in ' + [Math]::Round($script:byIdControl, 1) + ' s, so a fast walk would not show that nothing tried to connect. The link is still asserted as named.') }
  }
  if ($o -notmatch ('(?m)^\[WARNING\] File hash IOC match NOT performed in full -- .*could not be hashed: .*dzci_locked\.dll \(in use by another process\)')) { throw "the locked file was not named with its reason: $o" }
  # Paths compare by their last part: TEMP is the 8.3 form (RUNNER~1) and the
  # tool prints files by their long name.
  if ($denied -and $o -notmatch ('could not be listed: [^;]*\\shut \(')) { throw "the folder that refused to list was not named: $o" }
  if (-not (Test-Path $hm)) { throw 'the match beside the gap was lost: a hit and a gap are both raised' }
  # The odd folders must not cost the files beside them: the hidden
  # known-bad file is still the match in this same run.
  if ($o -notmatch 'dzci_known_bad\.exe -- IOC HASH MATCH') { throw "with the odd folders present the known-bad file beside them was not matched -- one such folder hides its neighbours: $o" }
  if ($o -notmatch 'zz_after\\dzci_deep_bad\.exe -- IOC HASH MATCH') { throw "the known-bad file in a subfolder after the odd folders was not matched -- the walk stopped descending: $o" }
  if ($junctioned) {
    if ($o -match 'dzci_far\.exe') { throw "the junction was followed: the file behind it was hashed through it: $o" }
    if ($o -notmatch '(?m)^\[INFO\] \d+ folder link\(s\) inside the priority folders were NOT followed[^\r\n]*dzci_junction') { throw "the junction was not named as not followed: $o" }
  }
  # Without its reader the check is NOT performed, says so, and raises the
  # gap -- never an [OK], never a fallback to opening by path.
  Remove-Item $gm, $hm -Force -EA SilentlyContinue
  $o3 = (.\tools\ioc_hash_check.ps1 -IocFile $list -ScanDir $open -NoReaderTest) -join "`n"
  Write-Host $o3
  if ($o3 -notmatch '(?m)^\[WARNING\] File hash IOC match NOT performed -- the file reader could not be compiled' -or -not (Test-Path $gm) -or (Test-Path $hm) -or $o3 -match '\[OK\]') { throw "without its reader the check did not say NOT performed, raise its gap, and stop: $o3" }
  Write-Host '18k: a locked file and a folder that refuses to list are named and raised beside the match'
  # The step requires this file, written here as the last act INSIDE the
  # try: a statement-terminating error resumes after the finally below, so a
  # file written there would be written by the very failure it guards.
  Set-Content -LiteralPath (Join-Path $env:RUNNER_TEMP 'dz_18k_states_done.txt') -Value 'every expectation met' -Encoding ASCII
} finally {
  $ErrorActionPreference = 'Continue'
  if ($fs) { $fs.Dispose() }
  & cmd.exe /d /c ('rmdir /s /q "\\?\' + (Join-Path $open 'dzci_hidden.') + '"') 2>&1 | Out-Null
  & cmd.exe /d /c ('rmdir /s /q "\\?\' + (Join-Path $open ('dzci_nbsp' + [char]0xA0)) + '"') 2>&1 | Out-Null
  & cmd.exe /d /c ('rmdir /s /q "\\?\' + (Join-Path $open 'NUL') + '"') 2>&1 | Out-Null
  & cmd.exe /d /c ('del /f /q "' + (Join-Path $open 'dzci_unc.dll') + '"') 2>&1 | Out-Null
  # The junction first, by rmdir, which removes the link and never what it
  # points at.
  & cmd.exe /d /c ('rmdir "' + (Join-Path $open 'dzci_junction') + '"') 2>&1 | Out-Null
  try { $a = Get-Acl -LiteralPath $shut; [void]$a.RemoveAccessRule($rule); Set-Acl -LiteralPath $shut -AclObject $a } catch {}
  Remove-Item -LiteralPath $base -Recurse -Force -EA SilentlyContinue
  Remove-Item $gm, $hm -Force -EA SilentlyContinue
  if (Test-Path -LiteralPath $base) { throw "cleanup failed: $base remains" }
}
exit 0
