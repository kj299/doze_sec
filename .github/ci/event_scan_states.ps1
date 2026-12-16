# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It installs and removes one service whose image path carries a staging
# folder, so the System log holds a real Event 7045 to find; do not run it on
# a machine you use. It lives in .github/ so it never reaches a USB stick.
# A terminating error ends this body with exit 1. A statement-terminating
# error inside `try { } finally { $ErrorActionPreference = 'Continue' }`
# otherwise resumes AFTER the finally, and the body runs its own exit 0:
# #327's 18k step read success that way. lint.yml enforces this line.
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
$ErrorActionPreference = 'Stop'
$st = (.\tools\event_scan_check.ps1 -SelfTest) -join "`n"
if ($LASTEXITCODE -ne 0) { Write-Host $st; throw 'event_scan_check -SelfTest failed' }
$n = @($st -split "`n" | Where-Object { $_ -match '^\[OK\]   ' }).Count
if ($n -lt 30) { throw "event_scan_check self-test ran only $n case(s)" }
function RunE([string]$Check, [hashtable]$Extra) {
  $md = Join-Path $env:TEMP ("dz_ci_evscan_{0}_{1}" -f $PID, [guid]::NewGuid().ToString('N').Substring(0, 6)); New-Item -ItemType Directory -Path $md -Force | Out-Null
  try {
    $o = (& .\tools\event_scan_check.ps1 -Check $Check -MarkerDir $md @Extra) -join "`n"; Write-Host $o
    if ($o -match 'is not recognized|CategoryInfo') { throw "PowerShell error text: $o" }
    if (-not @(Get-ChildItem $md -Filter 'dz_*_done.txt').Count) { throw "$Check wrote no done marker: $o" }
    return @{ Out = $o; Markers = (@(Get-ChildItem $md -Filter 'dz_*.txt' | Where-Object { $_.Name -notlike '*_done.txt' } | ForEach-Object { $_.BaseName } | Sort-Object) -join ',') }
  } finally { Remove-Item $md -Recurse -Force -EA SilentlyContinue }
}
# LIVE: the runner's real logs. Each check must ANSWER (an administrator can
# read both logs): a verdict line, and never a gap.
foreach ($c in 'AmsiBypass', 'ServiceInstalls', 'ScriptBlockList', 'ServiceInstallList', 'Spray') {
  $r = RunE $c @{}
  Write-Host ("MEASURED: {0} on the runner's own log: markers [{1}]" -f $c, $r.Markers)
  if ($r.Markers -match '_gap|_deferred' -or $r.Out -match 'NOT performed') { throw "$c could not read a log an administrator can read: $($r.Out)" }
  if ($r.Out -notmatch '(?m)^\[INFO\] \d+ event\(s\) read from the ') { throw "$c did not say how many events it read: $($r.Out)" }
}
# THE AUDIT MUST NOT REPORT ITSELF. This tool's file holds every pattern it
# searches for, and PowerShell logs a script as it starts. Count the Script
# Block events that name this file; the tool must have set aside at least
# that many as its own.
$toolPath = (Resolve-Path .\tools\event_scan_check.ps1).Path
$r = RunE 'AmsiBypass' @{}
$mine = 0
try { $mine = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104 } -MaxEvents 500 -ErrorAction Stop | Where-Object { $_.Properties.Count -ge 5 -and [string]$_.Properties[4].Value -ieq $toolPath }).Count } catch { if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { throw } }
$ownSaid = if ($r.Out -match '(?m); (\d+) were the audit''s own') { [int]$Matches[1] } else { -1 }
Write-Host "MEASURED: Script Block events naming this tool's own file: $mine ; set aside by the tool as its own: $ownSaid"
if ($ownSaid -lt 0) { throw "the AMSI check did not say how many events were its own: $($r.Out)" }
if ($mine -gt 0 -and $ownSaid -lt 1) { throw "PowerShell logged this tool's own script block and the tool did not set it aside: it would report itself as an AMSI bypass" }
# THE READ THAT FAILS, through the real reader: a log that does not exist.
foreach ($c in @(@('AmsiBypass', 'dz_amsiev_gap'), @('ServiceInstalls', 'dz_svc7045_gap'), @('ScriptBlockList', 'dz_sblist_gap'), @('ServiceInstallList', 'dz_svclist_gap'), @('Spray', 'dz_spray_gap'))) {
  $r = RunE $c[0] @{ LogName = 'dz-ci-no-such-log/Operational' }
  if ($r.Markers -ne $c[1] -or $r.Out -match '(?m)^\[OK\]' -or $r.Out -notmatch '(?m)^\[WARNING\] .* NOT performed -- ') { throw "$($c[0]): a log that cannot be read was not a raised gap: [$($r.Markers)] $($r.Out)" }
}
Write-Host 'event scan: a log that cannot be read is a raised gap for all five checks, never an all-clear'
# A REAL SPRAY, read from real 4625 records: eleven failed sign-ins to this
# runner's own IPC$ share under names that do not exist (no account is locked
# out, nothing is created). It proves TargetUserName is read from the record
# itself, the part the reader needs. A runner that does not audit failed
# sign-ins records nothing, and that is declared, never passed.
$names = @(1..11 | ForEach-Object { 'dzci_spray_{0}_{1}' -f $PID, $_ })
# A child scope (&, not .): the Continue below must not outlive the plant.
& {
  $ErrorActionPreference = 'Continue'
  foreach ($nm in $names) { & net.exe use '\\127.0.0.1\IPC$' /user:$nm 'dz-not-a-password' 2>&1 | Out-Null }
  & net.exe use '\\127.0.0.1\IPC$' /delete /y 2>&1 | Out-Null
}
$seen = 0
for ($i = 0; $i -lt 10 -and $seen -lt 11; $i++) {
  if ($i) { Start-Sleep -Seconds 1 }
  try { $seen = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625 } -MaxEvents 200 -ErrorAction Stop | Where-Object { $_.ToXml() -match ('dzci_spray_' + $PID + '_') }).Count } catch { if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { throw } }
}
Write-Host "MEASURED: failed sign-ins recorded for the planted names: $seen of $($names.Count)"
# A skip is allowed only when failed-logon auditing is provably off: the
# Logon subcategory read by its GUID (its name is localized), CSV column 5.
$auditFail = $null
& {
  $ErrorActionPreference = 'Continue'
  $csv = @(& auditpol.exe /get '/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}' /r 2>$null)
  if ($LASTEXITCODE -eq 0 -and $csv.Count -ge 2) { $script:auditSetting = [string](($csv[1] -split ',')[4]) }
}
if ($script:auditSetting) { $auditFail = ($script:auditSetting -match 'Failure') }
Write-Host "MEASURED: Logon auditing setting on the runner: '$($script:auditSetting)'"
if ($seen -lt 11 -and $auditFail -ne $false) { throw "only $seen of 11 planted failed sign-ins were found, and failed-logon auditing is not provably off ('$($script:auditSetting)') -- the real-record spray case cannot be allowed to skip on that" }
if ($seen -ge 11) {
  $r = RunE 'Spray' @{}
  if ($r.Markers -ne 'dz_spray_hit' -or $r.Out -notmatch '(?m)^\[WARNING\] High unique account count - possible password spray attack$' -or $r.Out -notmatch ('dzci_spray_' + $PID + '_')) { throw "eleven real failed sign-ins under eleven names were not the spray WARNING naming them: [$($r.Markers)] $($r.Out)" }
  Write-Host 'event scan: eleven real failed sign-ins are the spray WARNING, the account names read from the records themselves'
} else { Write-Host "[ SKIP ] real-spray case not run: this runner recorded $seen of 11 failed sign-ins (failed-logon auditing off); the self-test pins the judgement" }
# A REAL 7045, both directions. The malign twin: a service whose image path
# is under C:\Users\Public. The benign twin: the same install carrying the
# harness MARKER in its image path, which must be excluded and counted.
# Touches: service:dz_ci_evscan_bad, service:dz_ci_evscan_own (both deleted
# in finally; the System log keeps the two install records, as it does for
# every harness plant).
$bad = 'dz_ci_evscan_bad'; $own = 'dz_ci_evscan_own'
try {
  & sc.exe create $bad binPath= 'C:\Users\Public\dz_ci_evscan_absent.exe' start= demand | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "sc create $bad failed ($LASTEXITCODE)" }
  & sc.exe create $own binPath= 'C:\Users\Public\dz_selftest_evscan_absent.exe' start= demand | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "sc create $own failed ($LASTEXITCODE)" }
  $r = $null
  for ($i = 0; $i -lt 10; $i++) { $r = RunE 'ServiceInstalls' @{}; if ($r.Out -match 'dz_ci_evscan_absent\.exe') { break }; Start-Sleep -Seconds 1 }
  if ($r.Markers -notmatch 'dz_svc7045_hit' -or $r.Out -notmatch '(?m)^\[WARNING\]\[T1543\.003\] Suspicious service installations found:' -or $r.Out -notmatch 'dz_ci_evscan_absent\.exe') { throw "a service installed from C:\Users\Public was not the finding: [$($r.Markers)] $($r.Out)" }
  if ($r.Out -match 'dz_selftest_evscan_absent') { throw "the harness's own install was listed as a finding: $($r.Out)" }
  if ($r.Out -notmatch '(?m)^\[INFO\] \d+ service-install event\(s\) were doze_sec''s own test harness') { throw "the excluded install was not declared with a count: $($r.Out)" }
  Write-Host 'event scan: a real Event 7045 from a staging path is the finding; the marked twin is excluded and counted'
} finally {
  $ErrorActionPreference = 'Continue'
  & sc.exe delete $bad | Out-Null; & sc.exe delete $own | Out-Null
  $global:LASTEXITCODE = 0
}
exit 0
