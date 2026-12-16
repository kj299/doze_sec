# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It plants a scratch folder (one of its folders is named with a trailing dot
# through \\?\) and removes it. It lives in .github/ so it never reaches a USB
# stick.
#
# WHAT THIS MEASURES. #327's 18k step ran
#     & .\.github\ci\ioc_hash_states.ps1
#     exit $LASTEXITCODE
# and read SUCCESS although its script died before any assertion: the tool it
# called hit a Get-ChildItem error on a folder named with a trailing dot, the
# script ended there, and LASTEXITCODE still held a native command's 0. The
# same shape runs 36 bodies. This reproduces the chain in a child Windows
# PowerShell, shaped as GitHub runs a step, with the body plain and trapped:
#   tool  EAP Continue; either the real trigger (Get-ChildItem -Recurse over
#         a folder holding a trailing-dot folder) or a plain throw;
#   body  EAP Stop; $o = (& tool) -join; prints DZ_REACHED; exit 0;
#   step  powershell -Command ". '<step>'", the step holding GitHub's
#         prepended $ErrorActionPreference = 'stop', & body, exit $LASTEXITCODE.
# It prints MEASURED exit codes and whether each body reached its end, and
# requires the trapped body never to read success without reaching its end.
# A terminating error ends this script with exit 1, which the step's
# `exit $LASTEXITCODE` passes on. Without it a step read success while its
# script died before its assertions (#327's 18k step). lint.yml enforces it.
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
  $tools = [ordered]@{
    walk  = @('$ErrorActionPreference = ''Continue''', ("Get-ChildItem -LiteralPath '" + $scan + "' -Recurse -Force -EA SilentlyContinue -ErrorVariable we | ForEach-Object { [string]`$_.Name }"), "Write-Output 'tool end'")
    raise = @('$ErrorActionPreference = ''Continue''', "Write-Output 'tool start'", "throw 'dz plumbing canary'")
  }
  foreach ($tk in $tools.Keys) {
    $tool = Join-Path $root ("tool_{0}.ps1" -f $tk)
    Set-Content -LiteralPath $tool -Value $tools[$tk] -Encoding ASCII
    foreach ($form in @('plain', 'trapped')) {
      $body = Join-Path $root ("body_{0}_{1}.ps1" -f $tk, $form)
      $lines = @()
      if ($form -eq 'trapped') { $lines += $trapLine }
      $lines += @('$ErrorActionPreference = ''Stop''', ("`$o = (& '" + $tool + "') -join ' '"), "Write-Output ('DZ_REACHED ' + `$o)", 'exit 0')
      Set-Content -LiteralPath $body -Value $lines -Encoding ASCII
      $step = Join-Path $root ("step_{0}_{1}.ps1" -f $tk, $form)
      Set-Content -LiteralPath $step -Value @('$ErrorActionPreference = ''stop''', ("& '" + $body + "'"), 'exit $LASTEXITCODE', 'if ((Test-Path -LiteralPath variable:\LASTEXITCODE)) { exit $LASTEXITCODE }') -Encoding ASCII
      $out = @(& $pw -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command (". '" + $step + "'") 2>&1 | ForEach-Object { [string]$_ })
      $code = $LASTEXITCODE
      $reached = @($out | Where-Object { $_ -like 'DZ_REACHED*' }).Count -gt 0
      Write-Host ("MEASURED: tool={0} body={1}: the step exited {2}; the body reached its end: {3}" -f $tk, $form, $code, $reached)
      if (-not $reached) { Write-Host ('  its output: ' + (($out | Select-Object -First 8) -join ' | ')) }
      # The invariant every step needs: success only from a body that ran to
      # its end. The plain form is what is being measured; the trapped form
      # is what every & body now carries, and must hold it.
      if ($form -eq 'trapped' -and $code -eq 0 -and -not $reached) { $bad.Add("tool=$tk : the TRAPPED body read success without reaching its end -- the trap does not close the hole") }
      if ($form -eq 'trapped' -and $code -ne 0 -and $reached) { $bad.Add("tool=$tk : the trapped body reached its end and still failed") }
    }
  }
} finally {
  $ErrorActionPreference = 'Continue'
  & cmd.exe /d /c ('rmdir /s /q "\\?\' + (Join-Path $scan 'odd.') + '"') 2>&1 | Out-Null
  Remove-Item -LiteralPath $root -Recurse -Force -EA SilentlyContinue
}
foreach ($b in $bad) { Write-Host "[FAIL] $b" }
if ($bad.Count) { exit 1 }
Write-Output 'plumbing canary: a trapped body never reads success without reaching its end'
exit 0
