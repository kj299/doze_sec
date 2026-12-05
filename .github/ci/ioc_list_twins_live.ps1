# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# Read-only: it reads the runner's processes, command lines, DNS cache,
# scheduled tasks, services, named pipes, the registry keys the IOC list
# names and the files the IOC lists name; it writes only under the temp
# folder (list copies). It lives in .github/ so it never reaches a USB stick.
#
# tests\ioc_list_twins.ps1 on Windows PowerShell 5.1: its self-test (the test
# can fail), the benign twins and attack samples (the same as on Linux), and
# -Live -- a clean runner is the one machine on which no ThreatLists entry may
# match anything. It prints what it measured before it judges.
#
# -Live had never run on Windows until 2026-12-05 (a variable named $live
# was its own -Live switch and threw), so it had never been shown to FAIL: a
# live check that cannot fail reads as a pass whatever the lists hold. So
# controls run it against list copies given an entry this runner certainly
# carries, one per Section 18 check it reads live -- a process (svchost), a
# pipe (lsass), a service (EventLog), a task folder (\Microsoft\Windows\),
# a DNS cache line (ipconfig's own "Record Name" label), a command line
# (svchost.exe -k), a registry value by name and by key alone (Winlogon),
# and a file (kernel32.dll) -- and each must fail BY NAME. A security-state
# row (one with a bad value) is reported, not failed, so its control
# requires the CONFIG line and exit 0.
#
# Every unmet expectation is reported, not only the first
# (.github/ci/lib/expect.ps1's rule): a call that THROWS is caught and
# listed too, so the controls still run.
$ErrorActionPreference = 'Stop'
$unmet = New-Object System.Collections.Generic.List[string]

try {
    & .\tests\ioc_list_twins.ps1 -SelfTest
    if ($LASTEXITCODE -ne 0) { $unmet.Add('tests\ioc_list_twins.ps1 -SelfTest failed on Windows PowerShell 5.1 (lines above)') }
} catch { $unmet.Add("tests\ioc_list_twins.ps1 -SelfTest threw: $($_.Exception.Message)") }
try {
    & .\tests\ioc_list_twins.ps1 -Live
    if ($LASTEXITCODE -ne 0) { $unmet.Add('a ThreatLists entry matches this clean runner, a benign twin, or misses its attack sample, or a source could not be read (lines above)') }
} catch { $unmet.Add("tests\ioc_list_twins.ps1 -Live threw: $($_.Exception.Message)") }

$controls = @(
    @{ List = 'ioc_processes.txt';  Add = 'svchost';                        Expect = "LIVE \[18a\] ioc_processes\.txt entry 'svchost' matches this clean machine" },
    @{ List = 'ioc_named_pipes.txt'; Add = '^lsass$';                       Expect = "LIVE \[18b\] ioc_named_pipes\.txt entry '\^lsass\$' matches this clean machine" },
    @{ List = 'ioc_services.txt';   Add = '^EventLog$';                     Expect = "LIVE \[18c\] ioc_services\.txt entry '\^EventLog\$' matches this clean machine" },
    @{ List = 'ioc_scheduled_tasks.txt'; Add = '\Microsoft\Windows\';      Expect = "LIVE \[18e\] ioc_scheduled_tasks\.txt entry '\\Microsoft\\Windows\\' matches this clean machine" },
    @{ List = 'ioc_lolbins.txt';    Add = 'svchost.exe -k';                 Expect = "LIVE \[18g\] ioc_lolbins\.txt entry 'svchost\.exe -k' matches this clean machine" },
    @{ List = 'ioc_domains.txt';    Add = 'Record Name';                    Expect = "LIVE \[18f\] ioc_domains\.txt entry 'Record Name' matches this clean machine" },
    @{ List = 'ioc_registry.txt';   Add = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon|Shell'; Expect = "LIVE \[18h\] ioc_registry\.txt entry 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\|Shell' matches this clean machine" },
    @{ List = 'ioc_registry.txt';   Add = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon|Shell|explorer.exe'; Exit = 0; Expect = "\[INFO\] CONFIG \[18h\] ioc_registry\.txt security-state row 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\|Shell\|explorer\.exe' is set on this machine" },
    @{ List = 'ioc_registry.txt';   Add = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon|'; Expect = "LIVE \[18h\] ioc_registry\.txt entry 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\|' matches this clean machine" },
    @{ List = 'ioc_file_paths.txt'; Add = '%WINDIR%\System32\kernel32.dll'; Expect = "LIVE \[18d\] ioc_file_paths\.txt entry '%WINDIR%\\System32\\kernel32\.dll' exists on this clean machine" }
)
foreach ($c in $controls) {
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('dz_twins_live_' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    try {
        Copy-Item -Path '.\ThreatLists\ioc_*.txt' -Destination $tmp
        Add-Content -LiteralPath (Join-Path $tmp $c.List) -Value $c.Add
        $out = @(); $code = -1
        try { $out = @(& .\tests\ioc_list_twins.ps1 -LiveOnly -ListDir $tmp); $code = $LASTEXITCODE }
        catch { $unmet.Add("-Live with '$($c.Add)' added to $($c.List) threw: $($_.Exception.Message)") }
        Write-Output ("CONTROL {0} += '{1}': exit {2}" -f $c.List, $c.Add, $code)
        $out | Where-Object { $_ -match '^(MEASURED|\[FAIL\] LIVE|\[INFO\] CONFIG)' } | Select-Object -First 4 | ForEach-Object { Write-Output "  $_" }
        $want = if ($c.ContainsKey('Exit')) { $c.Exit } else { 1 }
        if ($code -ne $want) { $unmet.Add("-Live with '$($c.Add)' added to $($c.List) exited $code, not $want") }
        if (-not @($out | Where-Object { $_ -match $c.Expect }).Count) { $unmet.Add("-Live with '$($c.Add)' added to $($c.List) did not name it as matching this machine") }
    } finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
}
if ($unmet.Count) { foreach ($u in $unmet) { Write-Output "UNMET: $u" }; throw "$($unmet.Count) expectation(s) unmet (listed above)" }
Write-Output '[OK] -Live: nothing matches this runner, and it fails on an entry the runner carries in each of the eight Section 18 checks it reads live.'
exit 0
