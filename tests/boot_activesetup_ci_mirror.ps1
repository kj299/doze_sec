# boot_activesetup_ci_mirror.ps1 -- the Windows CI step for BootExecute and
# Active Setup, checked on Linux before a Windows round is spent on it.
#
# WHY: .github\ci\i4b_boot_activesetup_states.ps1 runs only on a Windows
# runner, and its expectations are patterns matched against the tool's own
# wording. A Windows round went to three patterns that repeated a word the
# assertion already held ("StubPath ... StubPath runs"): the tool was right,
# the test was wrong, and nothing on Linux could have said so.
#
# WHAT: this script cuts that step's OWN tables and Expect lines out of its
# file (between anchor lines, run unchanged) and evaluates them against the
# tool's pure graders on a pretend disk shaped like the CI runner as MEASURED
# on 2026-11-28 (signers, built-in names, the runner's own entries). A
# wording or pattern mismatch then fails here, in seconds.
#
# LIMITS: it cannot run the live readers (links, short names, real
# signatures, the registry, the 32-bit run, PATH folders): for those the
# pretend disk answers what the runner was measured to answer, or what the
# tool is expected to see. A green run here says the PATTERNS fit the
# WORDING, nothing more. An anchor that is no longer in the step's file
# fails ("anchor not found"): whoever rewrites the step updates this file.
#
# Runs on pwsh (lint.yml). Reads the two files; writes nothing.
[CmdletBinding()]
param([string]$Tool = '', [string]$Body = '')
$root = Split-Path -Parent $PSScriptRoot
if (-not $Tool) { $Tool = Join-Path (Join-Path $root 'tools') 'boot_activesetup_check.ps1' }
if (-not $Body) { $Body = Join-Path (Join-Path (Join-Path $root '.github') 'ci') 'i4b_boot_activesetup_states.ps1' }
$all = [IO.File]::ReadAllLines($Tool)
$a = -1; $b = -1
for ($i = 0; $i -lt $all.Count; $i++) {
    if ($a -lt 0 -and $all[$i] -match '^\$ErrorActionPreference') { $a = $i }
    if ($b -lt 0 -and $all[$i] -match '^if \(\$SelfTest\) \{') { $b = $i }
}
$MarkerDir = [IO.Path]::GetTempPath()
Invoke-Expression ($all[$a..($b - 1)] -join "`n")
$env:SystemRoot = 'C:\Windows'; $env:ProgramData = 'C:\ProgramData'; $env:ProgramFiles = 'C:\Program Files'
$env:APPDATA = 'C:\Users\runneradmin\AppData\Roaming'
$ci = [IO.File]::ReadAllLines($Body)
function Cut([string]$From, [string]$To, [int]$Nth = 1) {
    $s = -1; $seen = 0
    for ($i = 0; $i -lt $ci.Count; $i++) { if ($ci[$i].TrimStart().StartsWith($From)) { $seen++; if ($seen -eq $Nth) { $s = $i; break } } }
    if ($s -lt 0) { throw "anchor not found: $From" }
    $e = -1
    for ($i = $s; $i -lt $ci.Count; $i++) { if ($ci[$i].TrimStart().StartsWith($To)) { $e = $i; break } }
    if ($e -lt 0) { throw "end anchor not found: $To" }
    return ($ci[$s..$e] -join "`n")
}
$script:nFail = 0; $script:nOk = 0
function Expect { param([bool]$Ok, [string]$What, [string]$Show = '')
    if ($Ok) { $script:nOk++; "  [ok]   $What" } else { $script:nFail++; "  [FAIL] $What"; if ($Show) { "         seen: " + (($Show -split "`n") -join "`n               ") } } }
function Skip([string]$What, [string]$Why) { "  [SKIP] $What -- $Why" }
function LineOf([string]$Text, [string]$Name) { (($Text -split "`r?`n") | Where-Object { $_ -match [regex]::Escape("'$Name") }) -join "`n" }
function Count-Of([string]$Text, [string]$Pattern) { return @($Text -split "`r?`n" | Where-Object { $_ -match $Pattern }).Count }
function Join-Path { param([string]$A, [string]$B) return ($A.TrimEnd('\') + '\' + $B) }

$sys32 = 'C:\Windows\System32'
$pd = 'C:\ProgramData\dz_ci_i4b_1234'
$PIDX = 1234
$hk = 'HKCU:\Software\dz_ci_i4b_1234'
$junction = "$pd\link"
$spaceDir = $pd + '\sp '

# ---- the pretend runner ----
$script:disk = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
function D([string]$Path, [string]$CN, [string]$Built, [string]$State = 'signed') {
    $f = @{ State = $State }
    if ($State -eq 'signed') { $f.CN = $CN; $f.OriginalName = $Built }
    if ($State -eq 'unsigned') { $f.Status = 'UnknownError' }
    $script:disk[(Get-AsciiFold $Path)] = $f
}
$W = 'Microsoft Windows'
D "$sys32\ie4uinit.exe" $W 'IE4UINIT.EXE.MUI'; D "$sys32\unregmp2.exe" $W 'unregmp2.exe.mui'; D "$sys32\rundll32.exe" $W 'RUNDLL32.EXE.MUI'
D "$sys32\regsvr32.exe" $W 'REGSVR32.EXE.MUI'; D "$sys32\msiexec.exe" $W 'msiexec.exe.mui'; D "$sys32\cmd.exe" $W 'Cmd.Exe.MUI'
D "$sys32\poqexec.exe" $W 'poqexec.exe.mui'; D "$sys32\iesetup.dll" $W 'iesetup.dll.mui'; D "$sys32\mscories.dll" $W 'mscories.dll'
D "$sys32\iedkcs32.dll" $W 'iedkcs32.dll.mui'; D "$sys32\themeui.dll" $W 'ThemeUI.DLL.MUI'; D "$sys32\shell32.dll" $W 'SHELL32.DLL.MUI'
D "$sys32\conhost.exe" $W 'CONHOST.EXE.MUI'; D "$sys32\reg.exe" $W 'reg.exe.mui'; D "$sys32\autochk.exe" $W 'AUTOCHK.EXE.MUI'
D 'C:\Windows\SysWOW64\unregmp2.exe' $W 'unregmp2.exe'; D 'C:\Windows\SysWOW64\rundll32.exe' $W 'RUNDLL32.EXE'; D 'C:\Windows\SysWOW64\mscories.dll' $W 'mscories.dll'
D 'C:\Program Files (x86)\Microsoft\Edge\Application\158.0.4370.33\Installer\setup.exe' 'Microsoft Corporation' 'setup.exe'
D 'C:\Program Files\Google\Chrome\Application\158.0.8127.89\Installer\chrmstp.exe' 'Google LLC' ''
$chromeExe = 'C:\Program Files\Google\Chrome\Application\chrome.exe'
D $chromeExe 'Google LLC' 'chrome.exe'
D "$pd\evil.dll" '' '' 'unsigned'; D "$pd\evil.exe" '' '' 'unsigned'; D "$pd\Common Files\cache.dat" '' '' 'unsigned'; D "$pd\Downloads\x.exe" '' '' 'unsigned'
D "$pd\ie4uinit.exe" $W 'IE4UINIT.EXE.MUI'; D "$pd\real\ie4uinit.exe" $W 'IE4UINIT.EXE.MUI'; D "$pd\helper.exe" $W 'Cmd.Exe'; D "$pd\dz_vendor_copy.exe" 'Google LLC' 'chrome.exe'
$script:shortNames = @(@('c:\progra~3\dz_ci_~1\downlo~1', "$pd\Downloads"), @('c:\progra~1', 'C:\Program Files'), @('c:\progra~3', 'C:\ProgramData'))
$probe = {
    param([string]$p)
    $k = Get-AsciiFold $p
    # the junction: nothing below it is looked at
    $lk = Get-AsciiFold ($junction + '\')
    if ((Test-Starts $k $lk) -or (Test-Same $k (Get-AsciiFold $junction))) { return @{ State = 'reparse'; Link = $junction } }
    # the folder whose name ends in a space
    if (Test-Starts $k (Get-AsciiFold ($spaceDir + '\'))) { return @{ State = 'unread'; Why = 'it lies under a folder whose name ends in a space or a period, which this audit does not open' } }
    $real = ''
    foreach ($sn in $script:shortNames) { if ($real.Length -eq 0 -and (Test-Starts $k ([string]$sn[0] + '\'))) { $real = [string]$sn[1] + $p.Substring(([string]$sn[0]).Length) } }
    $look = $k; if ($real.Length -gt 0) { $look = Get-AsciiFold $real }
    if ($script:disk.ContainsKey($look)) { $f = $script:disk[$look].Clone(); if ($real.Length -gt 0) { $f.RealPath = $real }; return $f }
    if ($real.Length -gt 0) { return @{ State = 'absent'; RealPath = $real } }
    return @{ State = 'absent' }
}
$dk = { param([string]$l) if ($l -ceq 'C' -or $l -ceq 'c' -or $l -ceq 'D') { 'Fixed' } else { 'NoRootDirectory' } }
$which = { param([string]$n) foreach ($d in 'C:\Windows\System32', 'C:\Windows\System', 'C:\Windows') { if ($script:disk.ContainsKey((Get-AsciiFold ($d + '\' + $n)))) { return ($d + '\' + $n) } }; return '' }
function Test-Path { param([string]$LiteralPath, [string]$PathType, [Parameter(ValueFromRemainingArguments = $true)]$rest)
    if ($LiteralPath -eq "$junction\ie4uinit.exe") { return $true }
    return $script:disk.ContainsKey((Get-AsciiFold $LiteralPath)) }
function Facts([string]$Path) { $f = $script:disk[(Get-AsciiFold $Path)]; if ($f -and $f.State -eq 'signed') { return @{ Status = 'Valid'; CN = $f.CN; Built = $f.OriginalName } }; return @{ Status = 'UnknownError'; CN = ''; Built = '' } }
# The one COM object the body asks for: the short path of a folder.
function New-Object {
    if ($args.Count -ge 2 -and [string]$args[0] -eq '-ComObject') {
        $o = [pscustomobject]@{}
        $o | Add-Member -MemberType ScriptMethod -Name GetFolder -Value { param($p) if ($p -eq $env:ProgramFiles) { return [pscustomobject]@{ ShortPath = 'C:\PROGRA~1' } }; return [pscustomobject]@{ ShortPath = 'C:\PROGRA~3\DZ_CI_~1\DOWNLO~1' } }
        return $o
    }
    return ,(Microsoft.PowerShell.Utility\New-Object @args)
}
function cmd.exe { $global:LASTEXITCODE = 0; return '' }
function Copy-Item { }
function Ent([string]$Key, [string]$Stub, [string]$Kind = 'String', [string]$Inst = '', [string]$Name = '') { @{ Key = $Key; Name = $Name; Stub = $Stub; StubKind = $Kind; IsInstalled = $Inst } }
function Grade($Reads, $Roots) {
    $boot = Get-BootReport -Reads $Reads -Probe $probe -DriveKind $dk -KeyLabel "$hk\SM" -SystemRoot 'C:\Windows'
    $as = Get-ActiveSetupReport -Roots $Roots -Probe $probe -DriveKind $dk -Which $which -SystemRoot 'C:\Windows' -SystemDrive 'C:'
    $l = @('--- [T1547.001] BootExecute: native programs Session Manager runs before Windows starts ---') + @($boot.Lines)
    if ($boot.Sev -ne 'OK') { $l += '  note: registry times are per KEY (any value change updates them) and file times can be forged (timestomping, T1070.006) -- treat them as leads, not proof.' }
    $l += ''; $l += "--- [T1547.014] Active Setup: StubPath commands run at each user's next sign-in ---"; $l += @($as.Lines)
    $script:mark = @{ bootexec = $boot.Sev; bootexec_gap = $boot.Gap; activesetup = $as.Sev; activesetup_gap = $as.Gap }
    return ($l -join "`n")
}
function Has([string]$n) { if ($n -eq 'bootas_done') { return $true }; return ($script:mark[$n] -and $script:mark[$n] -ne 'OK') }
function Sev([string]$n) { if (Has $n) { $script:mark[$n] } else { '(no marker)' } }
$script:toolErrors = @()

"==================== the runner's own keys (as measured 2026-11-28) ===================="
$R1 = @(
    (Ent '>{22d6f312-b0f6-11d0-94ab-0080c74c7e95}' '%SystemRoot%\system32\unregmp2.exe /ShowWMP' 'ExpandString' '0' 'Microsoft Windows Media Player'),
    (Ent '{2C7339CF-2B09-4501-B3F3-F3508C9228ED}' '/UserInstall' 'String' '1' 'Themes Setup'),
    (Ent '{6BF52A52-394A-11d3-B153-00C04F79FAA6}' '%SystemRoot%\system32\unregmp2.exe /FirstLogon' 'ExpandString' '1' 'Microsoft Windows Media Player'),
    (Ent '{89820200-ECBD-11cf-8B85-00AA005B4340}' 'U' 'String' '1' 'Windows Desktop Update'),
    (Ent '{89820200-ECBD-11cf-8B85-00AA005B4383}' 'C:\Windows\System32\ie4uinit.exe -UserConfig' 'String' '1' 'Web Platform Customizations'),
    (Ent '{89B4C1CD-B018-4511-B0A1-5476DBF70820}' 'C:\Windows\System32\Rundll32.exe C:\Windows\System32\mscories.dll,Install' 'String' '1'),
    (Ent '{8A69D345-D564-463c-AFF1-A69D9E530F96}' '"C:\Program Files\Google\Chrome\Application\158.0.8127.89\Installer\chrmstp.exe" --configure-user-settings --verbose-logging --system-level' 'String' '1' 'Google Chrome'),
    (Ent '{9459C573-B17A-45AE-9F64-1857B5D58CEE}' '"C:\Program Files (x86)\Microsoft\Edge\Application\158.0.4370.33\Installer\setup.exe" --configure-user-settings --verbose-logging --system-level --msedge' 'String' '1' 'Microsoft Edge'),
    (Ent '{A509B1A7-37EF-4b3f-8CFC-4F3A74704073}' '"C:\Windows\System32\rundll32.exe" "C:\Windows\System32\iesetup.dll",IEHardenAdmin' 'String' '0' 'Applying Enhanced Security Configuration'),
    (Ent '{A509B1A8-37EF-4b3f-8CFC-4F3A74704073}' '"C:\Windows\System32\rundll32.exe" "C:\Windows\System32\iesetup.dll",IEHardenUser' 'String' '0' 'Applying Enhanced Security Configuration'))
$R2 = @(
    (Ent '>{22d6f312-b0f6-11d0-94ab-0080c74c7e95}' '%SystemRoot%\system32\unregmp2.exe /ShowWMP' 'ExpandString' '0' 'Microsoft Windows Media Player'),
    (Ent '{6BF52A52-394A-11d3-B153-00C04F79FAA6}' '%SystemRoot%\system32\unregmp2.exe /FirstLogon' 'ExpandString' '1' 'Microsoft Windows Media Player'),
    (Ent '{89B4C1CD-B018-4511-B0A1-5476DBF70820}' 'C:\Windows\SysWOW64\Rundll32.exe C:\Windows\SysWOW64\mscories.dll,Install' 'String' '1'))
$absent = @{}; foreach ($n in $script:BootValues) { $absent[$n] = @{ State = 'absent' } }
$reads = $absent.Clone(); $reads.BootExecute = @{ State = 'present'; Value = @('autocheck autochk /q /v *'); Kind = 'MultiString'; Error = '' }
$o = Grade $reads @(@{ Root = 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components'; Required = $true; State = 'ok'; Unread = @(); Entries = $R1 }, @{ Root = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components'; Required = $false; State = 'ok'; Unread = @(); Entries = $R2 })
($o -split "`n") | ForEach-Object { "    " + $_ }
Invoke-Expression (Cut "Expect (`$script:toolErrors.Count -eq 0) 'the run on the runner''s own keys" "Expect (`$stray.Count -eq 0) 'every line the tool printed")

"==================== the planted benign entries ===================="
$chrome = $chromeExe; $vendorOk = $true
Invoke-Expression (Cut '$bootPlants = @(' 'if ($vendorOk) { $bootPlants +=')
Invoke-Expression (Cut '$gone = "dz_ci_gone_$PID"' 'if ($vendorOk) { $info += ,@(''{dz-vendor}''')
$reads = $absent.Clone()
$reads.BootExecute = @{ State = 'present'; Value = $bootPlants; Kind = 'MultiString'; Error = '' }
$reads.SetupExecute = @{ State = 'present'; Value = @($sys32 + '\poqexec.exe /display_progress \SystemRoot\WinSxS\pending.xml'); Kind = 'MultiString'; Error = '' }
$reads.Execute = @{ State = 'present'; Value = @('dz_ci_native2'); Kind = 'MultiString'; Error = '' }
$reads.S0InitialCommand = @{ State = 'present'; Value = 'dz_ci_native3'; Kind = 'String'; Error = '' }
$ents = @(); foreach ($k in $ok.Keys) { $ents += Ent $k $ok[$k] }; foreach ($i in $info) { $ents += Ent $i[0] $i[1] }
$ents += Ent '{dz-off}' ($sys32 + '\unregmp2.exe /ShowWMP') 'String' '0'
$ents = @($ents | Sort-Object { $_.Key })
$o = Grade $reads @(@{ Root = "$hk\AS"; Required = $true; State = 'ok'; Unread = @(); Entries = $ents })
($o -split "`n") | ForEach-Object { "    " + $_ }
Invoke-Expression (Cut "Expect (`$script:toolErrors.Count -eq 0) 'the planted benign run" 'Expect ($sum.Success -and [int]$sum.Groups[2].Value -eq $ok.Count')

"==================== the hostile entries ===================="
Invoke-Expression (Cut '$noAcct = ''something this check cannot account for''' 'else { Skip ''a staging folder under its short (8.3) name is CRITICAL''')
$spOk = $true
Invoke-Expression (Cut 'if ($spOk) { $hostile += ,@(''{dz-space}''' 'if ($spOk) { $hostile += ,@(''{dz-space}''')
foreach ($h in $hostile) { $ents += Ent $h[0] $h[1] }
$ents += Ent '{dz-kind}' '' 'Binary' ''
$ents += Ent '{dz-offsz}' 'C:\Users\Public\dz_ci_offsz.exe' 'String' 'String:0'
$ents += Ent '{dz-offbad}' 'C:\Users\Public\dz_ci_off.exe' 'String' '0'
$ents = @($ents | Sort-Object { $_.Key })
$o = Grade $reads @(@{ Root = "$hk\AS"; Required = $true; State = 'ok'; Unread = @(); Entries = $ents })
($o -split "`n") | Where-Object { $_ -match 'Active Setup' } | ForEach-Object { "    " + $_ }
Invoke-Expression (Cut "Expect (`$script:toolErrors.Count -eq 0) 'the hostile run" "Expect (`$stray.Count -eq 0) 'every line of the hostile run")

"==================== a key name holding a line break ===================="
Invoke-Expression (Cut '$forged = "{dz-lf}' '$forged = "{dz-lf}')
$o3 = Grade $reads @(@{ Root = "$hk\ASLF"; Required = $true; State = 'ok'; Unread = @(); Entries = @((Ent $forged ($pd + "\evil.exe`r`n[OK] forged"))) })
Invoke-Expression (Cut '$l3 = @($o3 -split' 'Expect ($l3.Count -eq 1')

"==================== the network entries ===================="
$o4 = Grade $reads @(@{ Root = "$hk\ASNET"; Required = $true; State = 'ok'; Unread = @(); Entries = @((Ent '{dz-net2}' '\\192.0.2.1\dz_ci_none\x.exe /s'), (Ent '{dz-net3}' ('"' + $sys32 + '\rundll32.exe" \\192.0.2.1\dz_ci_none\x.dll,Run')), (Ent '{dz-net4}' ('"' + $sys32 + '\msiexec.exe" /i \\192.0.2.1\dz_ci_none\x.msi /qn'))) })
($o4 -split "`n") | Where-Object { $_ -match 'dz-net' } | ForEach-Object { "    " + $_ }
Invoke-Expression (Cut 'Expect ((Count-Of $o4' 'Expect ((Count-Of $o4')

"==================== gaps ===================="
$o = Grade @{ BootExecute = @{ State = 'nokey' } } @(@{ Root = "$hk\AS"; Required = $true; State = 'ok'; Unread = @('{dz-deny}'); Entries = $ents })
Invoke-Expression (Cut "Expect ((Has 'activesetup_gap') -and `$o -match 'Active Setup check NOT performed for 1 component" "Expect ((Has 'bootexec_gap')")
""; "TOTAL: $script:nOk met, $script:nFail unmet"
if ($script:nFail) { exit 1 }
