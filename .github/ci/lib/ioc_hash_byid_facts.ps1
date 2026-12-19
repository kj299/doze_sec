# CI ONLY -- dot-sourced by .github/ci/ioc_hash_states.ps1 on a throwaway
# runner, after 18k's self-test has compiled DozeSec.IdWalk in this process.
# It prints, as MEASURED lines and BEFORE anything is asserted, the facts the
# walk by file ID leans on, so a failed run's log already holds them:
#   * a folder listed through its handle, and one file's listed ID against
#     the ID its own handle reports;
#   * what a CompactOS file looks like in the listing and on a handle that
#     did not follow its reparse point;
#   * what OpenFileById answers for a deleted file's ID, and for a file
#     pending deletion (Microsoft documents ACCESS_DENIED);
#   * whether OpenFileById FOLLOWING reparse points follows a symbolic link
#     to \\192.0.2.5 (timed: it decides whether the compressed-file reopen
#     can reach a share), and what the same open without following gives;
#   * a control: how long this runner takes to give up on an address where
#     nothing answers, which every no-connection timing is judged against.
# It sets $script:byIdControl (seconds). It asserts only what makes the
# measurements meaningless when false (the type is loaded, the probes were
# made); the judgements are asserted by the step body.
$dio = 'DozeSec.IdWalk' -as [type]
if ($null -eq $dio) { throw 'DozeSec.IdWalk is not loaded: 18k''s self-test did not compile its reader on this runner' }
function Show-Fail { param($x) while ($null -ne $x.InnerException) { $x = $x.InnerException }; return ($x.GetType().Name + ': ' + $x.Message) }
$probe = Join-Path $base 'probe'
New-Item -ItemType Directory -Path $probe -Force | Out-Null
$rh = $null
try {
  $rh = $dio::OpenRoot('\\?\' + $open)
  $ents = @($dio::List($rh.Handle))
  $be = @($ents | Where-Object { [string]$_.Name -ceq 'dzci_known_bad.exe' })
  $idSame = 'not compared'
  if ($be.Count -eq 1) {
    $fo = $dio::OpenFile($rh.Handle, $be[0].Id, $false, $false)
    $idSame = ([BitConverter]::ToString($fo.Id) -ceq [BitConverter]::ToString($be[0].Id))
    $fo.Dispose()
  }
  Write-Host ("MEASURED: listed through its handle, the planted folder holds {0} entries; the known-bad file's listed ID equals the one its own handle reports: {1}" -f $ents.Count, $idSame)
  $we = @($ents | Where-Object { [string]$_.Name -ceq 'dzci_compact.exe' })
  if ($we.Count -eq 1) {
    $wo = $dio::OpenFile($rh.Handle, $we[0].Id, $false, $false)
    Write-Host ("MEASURED: the CompactOS file lists with attributes 0x{0:X} tag 0x{1:X}; opened by ID without following, its handle says attributes 0x{2:X} tag 0x{3:X}" -f [long]$we[0].Attr, [long]$we[0].Tag, [long]$wo.Attr, [long]$wo.Tag)
    # The second open, which follows a storage reparse point, runs only when
    # the handle shows one; when it does not, say that path went unexercised.
    if (([long]$wo.Attr -band 0x400) -eq 0) { Write-Host '[ SKIP ] the compressed-file reopen (following its reparse point, by ID) is not exercised here: the handle shows no reparse point, so the file is hashed through its first handle' }
    $wo.Dispose()
  }
} finally { if ($null -ne $rh) { $rh.Dispose() } }
# A deleted file's ID, and a file pending deletion.
$ph = $null
$held = $null
try {
  $gone = Join-Path $probe 'gone.tmp'; Set-Content -LiteralPath $gone -Value 'x' -Encoding ASCII
  $pend = Join-Path $probe 'pend.tmp'; Set-Content -LiteralPath $pend -Value 'x' -Encoding ASCII
  $ph = $dio::OpenRoot('\\?\' + $probe)
  $pe = @($dio::List($ph.Handle))
  $gid = @($pe | Where-Object { [string]$_.Name -ceq 'gone.tmp' })[0].Id
  $pid2 = @($pe | Where-Object { [string]$_.Name -ceq 'pend.tmp' })[0].Id
  Remove-Item -LiteralPath $gone -Force
  $ans = 'opened'; try { $x = $dio::OpenFile($ph.Handle, $gid, $false, $false); $x.Dispose() } catch { $ans = Show-Fail $_.Exception }
  Write-Host ("MEASURED: OpenFileById on the ID of a file deleted a moment before: {0}" -f $ans)
  $held = [IO.File]::Open($pend, 'Open', 'Read', ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
  [IO.File]::Delete($pend)
  $ans2 = 'opened'; try { $x = $dio::OpenFile($ph.Handle, $pid2, $false, $false); $x.Dispose() } catch { $ans2 = Show-Fail $_.Exception }
  $still = @(@($dio::List($ph.Handle)) | Where-Object { [string]$_.Name -ceq 'pend.tmp' }).Count
  Write-Host ("MEASURED: OpenFileById on a file pending deletion: {0}; its folder still lists it: {1}" -f $ans2, ($still -gt 0))
} finally {
  if ($null -ne $held) { $held.Dispose() }
  if ($null -ne $ph) { $ph.Dispose() }
}
# What 18k's hold blocks: a file held by ID sharing READ only (as 18k holds
# a file with a storage reparse point before opening it again, following
# it). The guarantee the hold rests on is that the CONTENT cannot change:
# a write open must be refused, and that is asserted. Rename and delete are
# measured, each on its own held file (the first run measured the delete
# after the rename had moved the file, which proved nothing): #332's run
# measured a rename ALLOWED on build 26100, which moves neither the file's
# ID nor its data.
$hh = @(); $hr = $null
try {
  foreach ($nm in @('held_w.tmp', 'held_r.tmp', 'held_d.tmp')) { Set-Content -LiteralPath (Join-Path $probe $nm) -Value 'x' -Encoding ASCII }
  $hr = $dio::OpenRoot('\\?\' + $probe)
  $hl = @($dio::List($hr.Handle))
  foreach ($nm in @('held_w.tmp', 'held_r.tmp', 'held_d.tmp')) { $hh += $dio::OpenFile($hr.Handle, @($hl | Where-Object { [string]$_.Name -ceq $nm })[0].Id, $false, $true) }
  $wr = 'allowed'; try { $x = [IO.File]::Open((Join-Path $probe 'held_w.tmp'), 'Open', 'Write', 'ReadWrite, Delete'); $x.Dispose() } catch { $wr = 'refused: ' + (Show-Fail $_.Exception) }
  $rn = 'allowed'; try { [IO.File]::Move((Join-Path $probe 'held_r.tmp'), (Join-Path $probe 'held_r.moved')) } catch { $rn = 'refused: ' + (Show-Fail $_.Exception) }
  $dl = 'allowed'; try { [IO.File]::Delete((Join-Path $probe 'held_d.tmp')) } catch { $dl = 'refused: ' + (Show-Fail $_.Exception) }
  $dlListed = @(@($dio::List($hr.Handle)) | Where-Object { [string]$_.Name -ceq 'held_d.tmp' }).Count -gt 0
  Write-Host ("MEASURED: while held by ID sharing read only -- a write open was {0}; a rename (its own file) was {1}; a delete (its own file) was {2}, and the folder still lists that file: {3}" -f $wr, $rn, $dl, $dlListed)
  if ($wr -notlike 'refused*') { throw 'a write open succeeded on a file 18k held sharing read only: the hold does not lock the content, and the reopen window is open' }
} finally {
  foreach ($heldOpen in $hh) { if ($null -ne $heldOpen) { $heldOpen.Dispose() } }
  if ($null -ne $hr) { $hr.Dispose() }
}
# A control, then a symbolic link to a share opened by ID, following and not.
$cw = [Diagnostics.Stopwatch]::StartNew()
$ca = $false; try { $ca = [IO.Directory]::Exists('\\198.51.100.9\dz_ci_ctl') } catch { }
$cw.Stop()
$script:byIdControl = $cw.Elapsed.TotalSeconds
Write-Host ("MEASURED: control -- asking for \\198.51.100.9\dz_ci_ctl took {0} s (answer: {1})" -f [Math]::Round($script:byIdControl, 1), $ca)
$ul = Join-Path $probe 'unc_probe.dll'
$mk = (& cmd.exe /d /c ('mklink "' + $ul + '" "\\192.0.2.5\dz_ci_share\x.dll"') 2>&1) -join ' '
$ulMade = (@([IO.Directory]::GetFileSystemEntries($probe) | Where-Object { [IO.Path]::GetFileName($_) -ceq 'unc_probe.dll' }).Count -gt 0)
if (-not $ulMade) { Write-Host ("[ SKIP ] the by-ID follow probe: no symbolic link could be made here ({0})" -f $mk) }
else {
  $qh = $null
  try {
    $qh = $dio::OpenRoot('\\?\' + $probe)
    $ue = @(@($dio::List($qh.Handle)) | Where-Object { [string]$_.Name -ceq 'unc_probe.dll' })[0]
    $nf = 'opened'
    try { $x = $dio::OpenFile($qh.Handle, $ue.Id, $false, $false); $nf = ('opened, attributes 0x{0:X} tag 0x{1:X}' -f [long]$x.Attr, [long]$x.Tag); $x.Dispose() } catch { $nf = Show-Fail $_.Exception }
    Write-Host ("MEASURED: OpenFileById WITHOUT following, on a symbolic link to \\192.0.2.5: {0}" -f $nf)
    $fw = [Diagnostics.Stopwatch]::StartNew()
    $ff = 'opened'
    try { $x = $dio::OpenFile($qh.Handle, $ue.Id, $true, $false); $ff = ('opened, attributes 0x{0:X}' -f [long]$x.Attr); $x.Dispose() } catch { $ff = Show-Fail $_.Exception }
    $fw.Stop()
    Write-Host ("MEASURED: OpenFileById FOLLOWING reparse points, on the same link, took {0} s: {1} (against the control's {2} s: a time near the control means it tried to reach the share)" -f [Math]::Round($fw.Elapsed.TotalSeconds, 1), $ff, [Math]::Round($script:byIdControl, 1))
  } finally {
    if ($null -ne $qh) { $qh.Dispose() }
    & cmd.exe /d /c ('del /f /q "' + $ul + '"') 2>&1 | Out-Null
  }
}
