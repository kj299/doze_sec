# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# Read-only: it reads the runner's processes, command lines, DNS cache,
# scheduled tasks, services, named pipes, Run values and the files the IOC
# lists name; it writes only under the temp folder (the self-test's list
# copies). It lives in .github/ so it never reaches a USB stick.
#
# tests\ioc_list_twins.ps1 on Windows PowerShell 5.1: its self-test (the test
# can fail), the benign twins and attack samples (the same as on Linux), and
# -Live -- a clean runner is the one machine on which no ThreatLists entry may
# match anything. It prints what it measured before it judges.
$ErrorActionPreference = 'Stop'
& .\tests\ioc_list_twins.ps1 -SelfTest
if ($LASTEXITCODE -ne 0) { throw 'tests\ioc_list_twins.ps1 -SelfTest failed on Windows PowerShell 5.1' }
& .\tests\ioc_list_twins.ps1 -Live
if ($LASTEXITCODE -ne 0) { throw 'a ThreatLists entry matches this clean runner, a benign twin, or misses its attack sample (lines above)' }
exit 0
