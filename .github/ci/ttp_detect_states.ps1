# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It plants a scratch folder (one subfolder with a deny-ListDirectory ACE) and
# a scratch HKCU key; do not run it on a machine you use. It lives in .github/
# so it never reaches a USB stick.
#
# The -updateTTP pipeline end to end: tools\ttp_merge.ps1 writes blocks from a
# small feed, cmd runs the generated file the way Section 18 does, and every
# block's verdict is checked in the report and in the ledger rows it leaves:
#   planted file              -> CRITICAL row, "[CRITICAL] ... IOC found"
#   missing file              -> "[OK] ... check clear.", no row
#   file in a folder we may not list -> a WARNING gap row, never "clear"
#   planted HKCU key          -> WARNING row
#   invalid WMI query         -> a WARNING gap row (it used to read "clear")
#   a pipe that does not exist -> "[OK] ... check clear."
# A terminating error ends this body with exit 1. A statement-terminating
# error inside `try { } finally { $ErrorActionPreference = 'Continue' }`
# otherwise resumes AFTER the finally, and the body runs its own exit 0:
# #327's 18k step read success that way. lint.yml enforces this line.
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
$ErrorActionPreference = 'Stop'
foreach ($t in 'ttp_detect', 'ttp_merge') {
  $st = (& ".\tools\$t.ps1" -SelfTest) -join "`n"
  if ($LASTEXITCODE -ne 0) { Write-Host $st; throw "$t -SelfTest failed" }
}
$base = Join-Path $env:TEMP ("dz_ci_ttp_{0}" -f $PID)
$shut = Join-Path $base 'shut'
$keySub = "Software\dz_ci_ttp_$PID"
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User
$rule = New-Object Security.AccessControl.FileSystemAccessRule($me, 'ListDirectory', 'Deny')
try {
  New-Item -ItemType Directory -Path $base, $shut, (Join-Path $base 'lists') -Force | Out-Null
  $hitFile = Join-Path $base 'dzci_ttp_hit.dll'
  Set-Content -LiteralPath $hitFile -Value 'x' -Encoding ASCII
  New-Item -Path "HKCU:\$keySub" -Force | Out-Null
  Set-ItemProperty -Path "HKCU:\$keySub" -Name 'DzCi' -Value 'x'
  $denied = $false
  try { $a = Get-Acl -LiteralPath $shut; $a.AddAccessRule($rule); Set-Acl -LiteralPath $shut -AclObject $a; try { $null = [IO.Directory]::GetFileSystemEntries($shut) } catch { $denied = $true } } catch { Write-Host "[ SKIP ] deny ACL could not be set: $($_.Exception.Message)" }
  $feed = Join-Path $base 'feed.txt'
  Set-Content -LiteralPath $feed -Encoding ASCII -Value @(
    "T1055|DzHit|file path|$hitFile|CRITICAL|CI",
    "T1055|DzMissing|file path|$(Join-Path $base 'dzci_absent.dll')|CRITICAL|CI",
    "T1074|DzDenied|file path|$(Join-Path $shut 'dzci_absent.dll')|WARNING|CI",
    "T1112|DzKey|registry key|HKCU\$keySub|WARNING|CI",
    "T1047|DzWmi|wmi query|SELECT * FROM Dz_No_Such_Class_$PID|WARNING|CI",
    "T1071|DzPipe|named pipe|dzci_no_such_pipe_$PID|WARNING|CI",
    # A network path is never opened (the audit would connect to that computer
    # and offer it this account's credentials), so the merge refuses the row:
    # in the list it would be a gap on every run. So is a value that
    # powershell -File would read as a parameter of the check.
    "T1021|DzNet|file path|\\127.0.0.1\dzci_none_$PID\x.dll|CRITICAL|CI",
    'T1059|DzDash|process name|-SelfTest|WARNING|CI',
    # A variable the FEED names. The one below holds a quote and a command,
    # which is what %CMDCMDLINE:~n,1% can be made to yield on a real run. cmd
    # must not expand it: the line would end its quoted value and run the
    # command, elevated. With an exclamation mark the row is refused whole.
    'T1059|DzInj|file path|C:\dzci%DZ_CI_INJ%|WARNING|CI',
    'T1059|DzBang|file path|C:\dzci!DZ_CI_INJ!x|WARNING|CI')
  $inj = Join-Path $base 'dzci_injected.txt'
  $env:DZ_CI_INJ = '" & echo x> "' + $inj + '" & rem "'
  $blocks = Join-Path $base 'ttp_generated_checks.bat'
  # The header as the bat writes it, with this machine's own date and time
  # in the update line (their shape follows the regional format).
  $stamp = ((& cmd.exe /d /c 'echo :: --- Update: %date% %time% ---') -join '').TrimEnd()
  Write-Host ('MEASURED update line: ' + $stamp)
  Set-Content -LiteralPath $blocks -Encoding ASCII -Value @('@echo off', (':: ' + ('=' * 68)), ':: AUTO-GENERATED TTP DETECTION BLOCKS', ':: Source: SENTINEL-X CTI Skill via Claude Code', ':: Re-generate: doze_sec.bat -updateTTP', (':: ' + ('=' * 68)), 'echo.>> "%REPORT%"', 'echo --- [CTI-AUTO] Auto-Generated TTP Checks from SENTINEL-X --->> "%REPORT%"', $stamp)
  $mo = (& .\tools\ttp_merge.ps1 -TtpOutput $feed -BlocksFile $blocks -ThreatListsDir (Join-Path $base 'lists')) -join "`n"
  Write-Host $mo
  if ($mo -notmatch '7 detection block\(s\) written') { throw "ttp_merge did not write the seven blocks: $mo" }
  if ($mo -notmatch '3 row\(s\) not used') { throw "ttp_merge did not refuse the three rows (an exclamation mark, a network path, a leading hyphen): $mo" }
  $gen = Get-Content -LiteralPath $blocks -Raw
  if ($gen -notmatch [regex]::Escape('-Value "C:\dzci%%DZ_CI_INJ%%" ') -or $gen -match 'DzBang|!DZ_CI_INJ!|DzNet|DzDash') { throw "the generated file holds a variable cmd would expand, or a refused row: $gen" }
  $lists = (Get-ChildItem -LiteralPath (Join-Path $base 'lists') -File -EA SilentlyContinue | ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw }) -join "`n"
  if ($lists -match '127\.0\.0\.1|-SelfTest|DZ_CI_INJ!') { throw "a refused row still reached an indicator list: $lists" }
  # Section 18 runs the file only when every line is one this version
  # writes. The file the merge just wrote, under the bat's own header, is.
  $vm = Join-Path $base 'verify.txt'
  $vo = (& .\tools\ttp_merge.ps1 -VerifyBlocks $blocks -MarkerFile $vm) -join "`n"
  if ($LASTEXITCODE -ne 0 -or (Get-Content -LiteralPath $vm -Raw).Trim() -cne 'ok') { throw "the file this version wrote was not accepted to run: $vo" }
  # A line an earlier version wrote (one percent sign, which cmd expands) or
  # one of the old one-liners: the whole file is not run, and that is said.
  foreach ($old in @(($gen -split "`r?`n" | Where-Object { $_ -match 'DZ_CI_INJ' -and $_ -match 'ttp_detect' } | Select-Object -First 1).Replace('%%DZ_CI_INJ%%', '%DZ_CI_INJ%'), 'if exist "C:\x" (echo [CRITICAL] x>> "%REPORT%") else (echo [OK] x check clear.>> "%REPORT%")', 'calc.exe')) {
    $ob = Join-Path $base 'old_checks.bat'
    Set-Content -LiteralPath $ob -Encoding ASCII -Value (@($gen -split "`r?`n") + @($old))
    Remove-Item -LiteralPath $vm -Force -EA SilentlyContinue
    $vo = (& .\tools\ttp_merge.ps1 -VerifyBlocks $ob -MarkerFile $vm) -join "`n"
    if ($LASTEXITCODE -eq 0 -or (Get-Content -LiteralPath $vm -Raw).Trim() -cne 'stale' -or $vo -notmatch '(?m)^\[WARNING\] Auto-generated CTI checks NOT performed -- .* was not run: line \d+ ') { throw "a generated file holding [$old] was accepted to run: $vo" }
  }
  # The file is judged as the bytes cmd reads. A UTF-16 file shows a reader
  # that honours the byte-order mark one comment, and cmd a command.
  $ub = Join-Path $base 'utf16_checks.bat'
  [IO.File]::WriteAllBytes($ub, [byte[]](@(0xFF, 0xFE) + @([Text.Encoding]::Unicode.GetBytes(':: ')) + @([Text.Encoding]::ASCII.GetBytes("`r`necho dz_ci_utf16_ran`r`n"))))
  Remove-Item -LiteralPath $vm -Force -EA SilentlyContinue
  $vo = (& .\tools\ttp_merge.ps1 -VerifyBlocks $ub -MarkerFile $vm) -join "`n"
  if ($LASTEXITCODE -eq 0 -or (Get-Content -LiteralPath $vm -Raw).Trim() -cne 'stale' -or $vo -notmatch 'UTF-16 byte-order mark') { throw "a UTF-16 generated file was accepted to run: $vo" }
  $global:LASTEXITCODE = 0
  Write-Host 'CTI-AUTO blocks: the file this version wrote is accepted; one holding an earlier version''s line, or any other line, is not run'
  if ($gen -match 'check clear|SilentlyContinue') { throw 'a generated block still carries the old all-clear shape' }
  # Run it as Section 18 does: the bat's own variables, and `call`.
  $report = Join-Path $base 'report.txt'; $rows = Join-Path $env:TEMP 'dz_ttpauto_rows.txt'
  Remove-Item -LiteralPath $rows -Force -EA SilentlyContinue
  $cmdf = Join-Path $base 'run.cmd'
  $pwsh = (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe')
  Set-Content -LiteralPath $cmdf -Encoding ASCII -Value @(
    '@echo off', 'setlocal enabledelayedexpansion',
    ('set "REPORT={0}"' -f $report), ('set "PWSH={0}"' -f $pwsh), ('set "SCRIPT_DIR={0}\"' -f (Resolve-Path .).Path),
    ('call "{0}"' -f $blocks))
  $ErrorActionPreference = 'Continue'
  & cmd.exe /c $cmdf | Out-Null
  $ErrorActionPreference = 'Stop'
  $rep = Get-Content -LiteralPath $report -Raw
  $rw = @(Get-Content -LiteralPath $rows -EA SilentlyContinue)
  Write-Host $rep; Write-Host ('ROWS:' + "`n" + ($rw -join "`n"))
  if ($rep -notmatch '(?m)^\[CRITICAL\] DzHit IOC found: ' -or -not @($rw | Where-Object { $_ -like 'CRITICAL|T1055|DzHit*' }).Count) { throw 'the planted file was not a raised CRITICAL' }
  if ($rep -notmatch '(?m)^\[OK\] DzMissing check clear\.\r?$' -or @($rw | Where-Object { $_ -match 'DzMissing' }).Count) { throw 'a missing file was not a clean [OK] with no row' }
  if ($rep -notmatch '(?m)^\[WARNING\] DzKey IOC found: ' -or -not @($rw | Where-Object { $_ -like 'WARNING|T1112|DzKey*' }).Count) { throw 'the planted key was not a raised WARNING' }
  if ($rep -notmatch '(?m)^\[WARNING\] DzWmi check NOT performed -- ' -or $rep -match 'DzWmi check clear' -or -not @($rw | Where-Object { $_ -like 'WARNING|T1047|DzWmi check NOT performed*' }).Count) { throw 'an invalid WMI query was not a raised gap (the old block read "check clear")' }
  if ($rep -notmatch '(?m)^\[OK\] DzPipe check clear\.\r?$') { throw 'a pipe that does not exist was not [OK]' }
  if (Test-Path -LiteralPath $inj) { throw 'cmd expanded a variable the feed named and RAN the command inside it' }
  if ($rep -notmatch '(?m)^\[WARNING\] DzInj check NOT performed -- ' -or $rep -match 'DzInj check clear') { throw 'the row naming a variable did not reach tools\ttp_detect.ps1 as one argument, or read clear' }
  # The merge refuses a network path, and the check refuses it again for a
  # line that reached it some other way: asked directly, it is a named,
  # raised gap, never opened.
  $nrows = Join-Path $base 'net_rows.txt'
  $no = (& .\tools\ttp_detect.ps1 -Method 'file path' -Value "\\127.0.0.1\dzci_none_$PID\x.dll" -Severity CRITICAL -Id 'T1021' -Name 'DzNet' -RowsFile $nrows) -join "`n"
  $nr = @(Get-Content -LiteralPath $nrows -EA SilentlyContinue)
  Write-Host $no
  if ($no -notmatch '(?m)^\[WARNING\] DzNet check NOT performed -- not a path on a local drive, so it was not opened' -or $no -match 'DzNet (check clear|IOC found)' -or -not @($nr | Where-Object { $_ -like '*|T1021|DzNet check NOT performed*' }).Count) { throw 'a network path was not a named, raised gap (it must never be opened)' }
  Write-Host 'CTI-AUTO blocks: a network path is refused unopened; cmd expands no variable a feed names; a value with an exclamation mark writes no block'
  if ($denied) {
    if ($rep -notmatch '(?m)^\[WARNING\] DzDenied check NOT performed -- .* could not be listed' -or $rep -match 'DzDenied check clear' -or -not @($rw | Where-Object { $_ -like 'WARNING|T1074|DzDenied check NOT performed*' }).Count) { throw 'a folder that refused to list was not a raised gap' }
  } else { Write-Host '[ SKIP ] denied-folder case: this account can still list the folder through the deny rule' }
  Write-Host 'CTI-AUTO blocks: hits and gaps reach the ledger rows; nothing there is [OK]; a query that failed is never "check clear"'
} finally {
  $ErrorActionPreference = 'Continue'
  try { $a = Get-Acl -LiteralPath $shut; [void]$a.RemoveAccessRule($rule); Set-Acl -LiteralPath $shut -AclObject $a } catch {}
  Remove-Item -LiteralPath $base -Recurse -Force -EA SilentlyContinue
  Remove-Item -Path "HKCU:\$keySub" -Recurse -Force -EA SilentlyContinue
  Remove-Item -LiteralPath (Join-Path $env:TEMP 'dz_ttpauto_rows.txt') -Force -EA SilentlyContinue
  Remove-Item Env:\DZ_CI_INJ -EA SilentlyContinue
  if ((Test-Path -LiteralPath $base) -or (Test-Path "HKCU:\$keySub")) { throw 'cleanup failed: a CI test folder or key remains' }
}
exit 0
