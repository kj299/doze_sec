# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner,
# from the step named:
#   cleanup_selftest.ps1 -SelfTest on 5.1 (a plant the cold cleanup cannot read or remove is FAILED and exit 1, never ABSENT or REMOVED)
# It lives in .github/ so it never reaches a USB stick (make_usb_stick.ps1
# excludes the directory), and outside the workflow file because GitHub
# refuses to run a workflow file over its size limit.
#
# tests\cleanup_selftest.ps1 is the panic button after an interrupted harness
# run. Until 2026-12-10 it answered ABSENT for a plant it could not read and
# REMOVED for one it failed to remove, and no CI job had ever run it. Its
# -SelfTest makes HKCU\Software\dz_cleanup_selftest_<pid>: two keys this
# account is denied (Delete; reading values) that the real removers must
# answer FAILED for, and plain keys and a temp file they must answer REMOVED
# and then ABSENT for, on this engine.
# A terminating error ends this body with exit 1. A statement-terminating
# error inside `try { } finally { $ErrorActionPreference = 'Continue' }`
# otherwise resumes AFTER the finally, and the body runs its own exit 0:
# #327's 18k step read success that way. lint.yml enforces this line.
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
$ErrorActionPreference = 'Stop'
. .\.github\ci\lib\expect.ps1

$out = (& powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\tests\cleanup_selftest.ps1 -SelfTest 2>&1 | ForEach-Object { "$_" }) -join "`n"
$rc = $LASTEXITCODE
Write-Host $out
Expect ($rc -eq 0) ('the self-test exits 0 (it exited ' + $rc + ')')
Expect ($out -notmatch '\[SKIP\]') 'no case was skipped: the registry, file, service and account cases must run on Windows'
foreach ($must in 'a plant that cannot be READ is FAILED, never ABSENT',
                  'a removal that throws is FAILED with its error, never REMOVED',
                  'Windows: a value that is not there is ABSENT',
                  'Windows: a value in a key this account may not read is FAILED, never ABSENT',
                  'Windows: a key this account may not delete is FAILED, never REMOVED, and is still there',
                  'Windows: those two failures are listed and make the exit 1',
                  'Windows: a marker element is stripped from a list and the rest are kept in order',
                  'Windows: the service manager''s does-not-exist answer (1060) reads absent, and a real service present',
                  'Windows: the Guest account (SID -501) is read by SID and answers present or absent',
                  'Windows: HKCU\Software\dz_cleanup_selftest_') {
    Expect ($out -match ('(?m)^\[OK\]   ' + [regex]::Escape($must))) ('case passed: ' + $must)
}
$n = @($out -split "`n" | Where-Object { $_ -match '^\[OK\]   ' }).Count
Expect ($n -ge 30) ('at least 30 cases ran (' + $n + ')')
$left = @(Get-ChildItem -LiteralPath 'HKCU:\Software' | Where-Object { $_.PSChildName -match '^dz_cleanup_selftest_\d+$' })
Expect ($left.Count -eq 0) 'the self-test left no key behind' (($left | ForEach-Object { $_.PSChildName }) -join ', ')
Complete-Expectations
Write-Host ('cleanup_selftest -SelfTest OK on 5.1 (' + $n + ' cases)')
