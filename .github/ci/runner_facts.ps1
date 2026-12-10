# CI ONLY -- run by .github/workflows/runner-facts.yml, which runs ONLY when
# someone starts it by hand (workflow_dispatch), from the step named:
#   Print this runner's raw machine state (read-only)
# It lives in .github/ so it never reaches a USB stick.
#
# WHY: twice a Windows round went to a claim about the runner that nobody had
# measured (its stock Active Setup entries; the literal form of its autochk
# value), and a rule written from memory was wrong both times. Before a rule
# or a CI assertion leans on what a clean Windows machine holds, run this and
# read the answer. It costs one short Windows job, not the six-job suite.
#
# READ-ONLY. It changes nothing on the machine: it reads the registry, the
# task scheduler, the service manager, file signatures and two folders, and
# writes only runner_facts.txt in the workspace (uploaded as an artifact).
# Every section that cannot be read says so and the rest still print.
$ErrorActionPreference = 'Stop'
$script:out = New-Object System.Collections.Generic.List[string]

function Say { param([string]$Text) $script:out.Add($Text); Write-Host $Text }
function Section {
    param([string]$Title, [scriptblock]$Body)
    Say ''
    Say ('==== ' + $Title + ' ====')
    try { & $Body } catch { Say ('[COULD NOT READ] ' + (($_.Exception.Message) -replace '\s+', ' ')) }
}
function Show-Values {
    # Every value of a registry key, as name = data, without expanding
    # environment strings (the stored text is the fact).
    param([string]$Path)
    $k = Get-Item -LiteralPath $Path -EA Stop
    $names = @($k.GetValueNames())
    if ($names.Count -eq 0) { Say ('  (' + $Path + ': no values)'); return }
    foreach ($n in $names) {
        $d = $k.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($d -is [array]) { $d = ($d | ForEach-Object { [string]$_ }) -join ' | ' }
        $shown = $n; if (-not $shown) { $shown = '(default)' }
        Say ('  ' + $Path + ' :: ' + $shown + ' [' + $k.GetValueKind($n) + '] = ' + [string]$d)
    }
}
function Show-KeyIfThere {
    param([string]$Path)
    try { Show-Values $Path }
    catch [System.Management.Automation.ItemNotFoundException] { Say ('  (' + $Path + ': key not present)') }
}

Section 'Machine' {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    Say ('  ' + $os.Caption + ' | version ' + $os.Version + ' | build ' + $os.BuildNumber + ' | ' + $os.OSArchitecture)
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    Say ('  EditionID ' + $cv.EditionID + ' | DisplayVersion ' + $cv.DisplayVersion + ' | UBR ' + $cv.UBR + ' | InstallationType ' + $cv.InstallationType)
    Say ('  PowerShell ' + $PSVersionTable.PSVersion + ' (' + $PSVersionTable.PSEdition + ') | culture ' + [Globalization.CultureInfo]::CurrentCulture.Name + ' | UI ' + [Globalization.CultureInfo]::CurrentUICulture.Name)
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $admin = (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    Say ('  account ' + $id.Name + ' | administrator token: ' + $admin)
}

Section 'Run and RunOnce keys' {
    foreach ($p in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
                   'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
                   'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce') { Show-KeyIfThere $p }
}

Section 'Startup folders (a shortcut shows its target and arguments)' {
    $shell = New-Object -ComObject WScript.Shell
    foreach ($dir in [Environment]::GetFolderPath('CommonStartup'), [Environment]::GetFolderPath('Startup')) {
        $items = @(Get-ChildItem -LiteralPath $dir -Force -EA Stop)
        if ($items.Count -eq 0) { Say ('  (' + $dir + ': empty)'); continue }
        foreach ($i in $items) {
            $line = '  ' + $i.FullName
            if ($i.Extension -ieq '.lnk') { $l = $shell.CreateShortcut($i.FullName); $line += ' -> ' + $l.TargetPath + ' ' + $l.Arguments }
            Say $line
        }
    }
}

Section 'Winlogon, Session Manager BootExecute, and Lsa values' {
    Show-KeyIfThere 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $sm = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    foreach ($n in 'BootExecute', 'SetupExecute', 'Execute', 'S0InitialCommand') {
        if (@($sm.GetValueNames()) -contains $n) { Say ('  Session Manager :: ' + $n + ' = ' + ((@($sm.GetValue($n)) | ForEach-Object { '[' + [string]$_ + ']' }) -join ' ')) }
        else { Say ('  Session Manager :: ' + $n + ' (not present)') }
    }
    Show-KeyIfThere 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
}

Section 'Active Setup installed components (StubPath)' {
    foreach ($root in 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components') {
        foreach ($c in @(Get-ChildItem -LiteralPath $root -EA Stop)) {
            $v = $c.GetValue('StubPath', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($null -ne $v) { Say ('  ' + $c.PSChildName + ' :: IsInstalled=' + [string]$c.GetValue('IsInstalled') + ' :: StubPath=' + [string]$v) }
        }
    }
}

Section 'Scheduled tasks and what each one runs' {
    foreach ($t in @(Get-ScheduledTask | Sort-Object TaskPath, TaskName)) {
        $acts = @()
        foreach ($a in @($t.Actions)) {
            if ($a.CimClass.CimClassName -eq 'MSFT_TaskExecAction') { $acts += ('exec: ' + $a.Execute + ' ' + $a.Arguments) }
            elseif ($a.CimClass.CimClassName -eq 'MSFT_TaskComHandlerAction') { $acts += ('com: ' + $a.ClassId) }
            else { $acts += ($a.CimClass.CimClassName) }
        }
        Say ('  ' + $t.TaskPath + $t.TaskName + ' [' + $t.State + '; ' + $t.Principal.UserId + '] ' + ($acts -join ' ; '))
    }
}

Section 'Services (start mode, state, account, command line)' {
    foreach ($s in @(Get-CimInstance -ClassName Win32_Service | Sort-Object Name)) {
        Say ('  ' + $s.Name + ' [' + $s.StartMode + '/' + $s.State + '; ' + $s.StartName + '] ' + $s.PathName)
    }
}

Section 'PATH folders (machine, then user), and whether each exists' {
    foreach ($scope in 'Machine', 'User') {
        foreach ($d in @(([Environment]::GetEnvironmentVariable('Path', $scope) -split ';') | Where-Object { $_ })) {
            $x = [Environment]::ExpandEnvironmentVariables($d)
            Say ('  ' + $scope + ' :: ' + $d + ' :: exists=' + (Test-Path -LiteralPath $x -PathType Container))
        }
    }
}

Section 'Defender exclusion store: can an administrator read it directly?' {
    # tests\cleanup_selftest.ps1 reads this store when Defender is stopped.
    # Printed: whether it opens, and how many path exclusions it holds -- not
    # the paths.
    foreach ($kind in 'Paths', 'Processes', 'Extensions') {
        $p = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\' + $kind
        try { $k = Get-Item -LiteralPath $p -EA Stop; Say ('  ' + $p + ' :: readable, ' + @($k.GetValueNames()).Count + ' value(s)') }
        catch [System.Management.Automation.ItemNotFoundException] { Say ('  ' + $p + ' :: absent (no such key)') }
        catch { Say ('  ' + $p + ' :: NOT readable: ' + (($_.Exception.Message) -replace '\s+', ' ')) }
    }
    Say ('  WinDefend service: ' + [string](Get-Service -Name WinDefend -EA Stop).Status)
}

Section 'Signatures of stock programs in System32' {
    foreach ($n in 'cmd.exe', 'conhost.exe', 'cscript.exe', 'explorer.exe', 'msiexec.exe', 'mshta.exe', 'regsvr32.exe', 'rundll32.exe', 'svchost.exe', 'wscript.exe', 'WindowsPowerShell\v1.0\powershell.exe', 'autochk.exe', 'ie4uinit.exe') {
        $p = Join-Path ([Environment]::GetFolderPath('System')) $n
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { Say ('  ' + $p + ' :: not present'); continue }
        $sig = Get-AuthenticodeSignature -LiteralPath $p
        $subj = ''; if ($sig.SignerCertificate) { $subj = $sig.SignerCertificate.Subject }
        $vi = (Get-Item -LiteralPath $p).VersionInfo
        Say ('  ' + $p + ' :: ' + $sig.Status + ' :: ' + $sig.SignatureType + ' :: ' + $subj + ' :: OriginalFilename=' + $vi.OriginalFilename)
    }
}

$file = Join-Path (Get-Location).Path 'runner_facts.txt'
[IO.File]::WriteAllLines($file, $script:out.ToArray())
Write-Host ''
Write-Host ('Wrote ' + $script:out.Count + ' lines to ' + $file)
