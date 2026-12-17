# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It plants a scratch folder (one of its folders is named with a trailing dot
# through \\?\) and removes it. It lives in .github/ so it never reaches a USB
# stick.
#
# WHAT THIS MEASURES. #327's 18k step ran
#     & .\.github\ci\ioc_hash_states.ps1
#     exit $LASTEXITCODE
# and read SUCCESS although its body died before any assertion. The cause
# (measured on pwsh, reproduced here on 5.1): a statement-terminating error
# inside `try { } finally { $ErrorActionPreference = 'Continue' }` resumes
# AFTER the finally, and the body ran its own `exit 0`. 25 bodies switch the
# preference in a finally. This reproduces it in a child Windows PowerShell,
# shaped as GitHub runs a step, for a body with and without the trap line:
#   direct  the body's own statement fails ([int]::Parse) inside that try;
#   walk    the body calls a tool whose Get-ChildItem -Recurse meets a folder
#           named with a trailing dot (the real trigger);
#   step    powershell -Command ". '<step>'", the step holding GitHub's
#           prepended $ErrorActionPreference = 'stop', & body, exit $LASTEXITCODE.
# It prints MEASURED exit codes. It requires a trapped body never to read
# success without reaching its end, and, wherever its plain twin reached its
# end, to reach it too. (With the work inside the try, no error is tolerated
# by either form; whether the trap turns an error a tool called OUTSIDE a try
# would tolerate into a red is shown by the whole 5.1 run, not here.) The
# plain 'direct' case must reproduce the false success, or the canary says
# it measured nothing ([ SKIP ]).
# A terminating error ends this body with exit 1. A statement-terminating
# error inside `try { } finally { $ErrorActionPreference = 'Continue' }`
# otherwise resumes AFTER the finally, and the body runs its own exit 0:
# #327's 18k step read success that way. lint.yml enforces this line.
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
$ErrorActionPreference = 'Stop'
$pw = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$root = Join-Path $env:RUNNER_TEMP ("dz_ci_plumb_{0}" -f $PID)
$scan = Join-Path $root 'scan'
$trapLine = "trap { Write-Host ('FAILED: ' + `$_ + ' ' + `$_.InvocationInfo.PositionMessage); exit 1 }"
$bad = New-Object System.Collections.Generic.List[string]
try {
  New-Item -ItemType Directory -Path $scan -Force | Out-Null
  Set-Content -LiteralPath (Join-Path $scan 'plain.ps1') -Value '# plain' -Encoding ASCII
  $odd = Join-Path $scan 'odd.'
  & cmd.exe /d /c ('mkdir "\\?\' + $odd + '" && echo x> "\\?\' + $odd + '\x.ps1"') 2>&1 | Out-Null
  $oddMade = (@([IO.Directory]::GetFileSystemEntries($scan) | Where-Object { [IO.Path]::GetFileName($_) -ceq 'odd.' }).Count -gt 0)
  Write-Host ("MEASURED: the trailing-dot folder was {0}" -f $(if ($oddMade) { 'made' } else { 'NOT made -- the walk trigger is not exercised' }))
  $walkTool = Join-Path $root 'tool_walk.ps1'
  Set-Content -LiteralPath $walkTool -Value @('$ErrorActionPreference = ''Continue''', ("Get-ChildItem -LiteralPath '" + $scan + "' -Recurse -Force -EA SilentlyContinue -ErrorVariable we | ForEach-Object { [string]`$_.Name }"), "Write-Output 'tool end'") -Encoding ASCII
  $cases = [ordered]@{
    direct = '$n = [int]::Parse(''not a number'')'
    walk   = ("`$o = (& '" + $walkTool + "') -join ' '")
  }
  $seen = @{}
  foreach ($ck in $cases.Keys) {
    # 'dotted' is the trapped body DOT-SOURCED, as 22 of the steps run theirs.
    $forms = @('plain', 'trapped')
    if ($ck -eq 'direct') { $forms += 'dotted' }
    foreach ($form in $forms) {
      $body = Join-Path $root ("body_{0}_{1}.ps1" -f $ck, $form)
      $lines = @()
      if ($form -ne 'plain') { $lines += $trapLine }
      # The shape of the real bodies: Stop, the work and its assertions in a
      # try, a finally that switches the preference to Continue, exit 0.
      $lines += @('$ErrorActionPreference = ''Stop''', 'try {', ('  ' + $cases[$ck]), '  Write-Output ''DZ_REACHED''', '} finally {', '  $ErrorActionPreference = ''Continue''', '}', 'exit 0')
      Set-Content -LiteralPath $body -Value $lines -Encoding ASCII
      $step = Join-Path $root ("step_{0}_{1}.ps1" -f $ck, $form)
      $call = '& '
      if ($form -eq 'dotted') { $call = '. ' }
      Set-Content -LiteralPath $step -Value @('$ErrorActionPreference = ''stop''', ($call + "'" + $body + "'"), 'exit $LASTEXITCODE', 'if ((Test-Path -LiteralPath variable:\LASTEXITCODE)) { exit $LASTEXITCODE }') -Encoding ASCII
      # Under Stop, a line the child writes to stderr would become a
      # terminating error HERE (measured in this repo): read it under Continue.
      $ErrorActionPreference = 'Continue'
      $out = @(& $pw -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command (". '" + $step + "'") 2>&1 | ForEach-Object { [string]$_ })
      $code = $LASTEXITCODE
      $ErrorActionPreference = 'Stop'
      $reached = @($out | Where-Object { $_ -eq 'DZ_REACHED' }).Count -gt 0
      $seen[$ck + '|' + $form] = @{ Code = $code; Reached = $reached }
      Write-Host ("MEASURED: case={0} body={1}: the step exited {2}; the body reached its end: {3}" -f $ck, $form, $code, $reached)
      if (-not $reached) { Write-Host ('  its output: ' + (($out | Select-Object -First 6) -join ' | ')) }
    }
    $pl = $seen[$ck + '|plain']; $tr = $seen[$ck + '|trapped']
    if ($tr.Code -eq 0 -and -not $tr.Reached) { $bad.Add("case=$ck : the TRAPPED body read success without reaching its end -- the trap does not close the hole") }
    if ($pl.Reached -and $pl.Code -eq 0 -and -not ($tr.Reached -and $tr.Code -eq 0)) { $bad.Add("case=$ck : the trapped body failed where its plain twin reached its end -- the trap turned a tolerated error into a red") }
    if ($seen.ContainsKey($ck + '|dotted')) {
      $dt = $seen[$ck + '|dotted']
      if ($dt.Code -eq 0 -and -not $dt.Reached) { $bad.Add("case=$ck : the trapped body DOT-SOURCED read success without reaching its end") }
    }
  }
  $d = $seen['direct|plain']
  if ($d.Code -eq 0 -and -not $d.Reached) { Write-Host 'REPRODUCED: the plain body read success without reaching its end (the finally that switches to Continue)' }
  else { Write-Host ("[ SKIP ] the plain direct case did not reproduce the false success here (exit {0}, reached {1}) -- the canary measured the trap, not the hole" -f $d.Code, $d.Reached) }
} finally {
  $ErrorActionPreference = 'Continue'
  & cmd.exe /d /c ('rmdir /s /q "\\?\' + (Join-Path $scan 'odd.') + '"') 2>&1 | Out-Null
  Remove-Item -LiteralPath $root -Recurse -Force -EA SilentlyContinue
}
foreach ($b in $bad) { Write-Host "[FAIL] $b" }
if ($bad.Count) { exit 1 }
Write-Output 'plumbing canary: a trapped body never reads success without reaching its end, and fails nowhere its plain twin finished'
exit 0
