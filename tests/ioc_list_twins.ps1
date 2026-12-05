# ioc_list_twins.ps1 -- every ThreatLists entry, held against what an ordinary
# machine carries, by the same comparison its Section 18 check makes.
#
# WHY (2026-12-05): the lists gained indicators for AI-enabled attacks, and a
# developer's own PC now runs AI agents that look like such attacks: Claude
# Code started with --dangerously-skip-permissions, Gemini CLI with --yolo,
# MCP servers launched by npx or uvx, Ollama serving a model, Bun installing
# packages. A hit in Section 18d (a file path) or 18g (a command line) is
# CRITICAL, so one careless entry would tell a developer they are compromised
# for running their own tools. This test holds every entry of every list --
# not only the new ones -- against those benign twins, and against the
# Windows look-alikes the new names resemble (fontdrvhost.exe, Edge's
# MicrosoftEdgeUpdate.exe), and fails on a match. It also holds each new
# entry against the attack sample its source describes, so an entry that was
# mistyped, or cut by a later edit, fails too.
#
# THE COMPARISONS ARE THE CHECKS' OWN (read from doze_sec.bat Section 18):
#   18a processes, 18f domains, 18g command lines: tools\select_lines.ps1 --
#       ToLowerInvariant() of both, then Contains (a literal substring).
#   18b named pipes, 18c services: the entry is a regex, -match
#       (case-insensitive) against the pipe name / the service Name and
#       DisplayName.
#   18e tasks: [regex]::Escape(entry), -match against "<path>\<name>" and
#       each action's "Execute Arguments".
#   18h registry: the key path and the value name, compared without case
#       (GetValueNames -contains), and the value when the entry gives one.
#   18d file paths: the entry, %VARIABLES% expanded, EXISTS -- so a benign
#       file at that path, or under that folder, is a match.
#
# THE BENIGN SAMPLES are REPRESENTATIVE, written from the products' usual
# Windows install locations and command lines, not measured on one machine.
# -Live measures: run on Windows (CI's helpers job), it reads this machine's
# real processes, command lines, DNS cache, scheduled tasks and Run values
# and requires that no list entry matches any of them -- a clean runner is
# the one machine whose answer must be "nothing".
#
# -SelfTest proves the test can fail: a list copy given an entry that matches
# Claude Code, and one with a new entry removed, must each fail.
#
# Windows PowerShell 5.1 and pwsh 7. Reads the lists (and, with -Live, the
# machine); writes only under the temp folder (-SelfTest).
[CmdletBinding()]
param(
    [string]$ListDir = '',
    [switch]$Live,
    [switch]$SelfTest
)
$ErrorActionPreference = 'Stop'
if (-not $ListDir) { $ListDir = Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'ThreatLists') '' }

function Get-ListEntries {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw "list not found: $Path" }
    return @(Get-Content -LiteralPath $Path | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') })
}

# One comparison per check, exactly as Section 18 makes it.
function Test-Substring { param([string]$Entry, [string]$Text) return ([string]$Text).ToLowerInvariant().Contains(([string]$Entry).ToLowerInvariant()) }
function Test-Regex {
    param([string]$Entry, [string]$Text)
    try { return ([string]$Text -match [string]$Entry) } catch { return $false }
}
function Test-Escaped { param([string]$Entry, [string]$Text) return ([string]$Text -match [regex]::Escape(([string]$Entry).Trim())) }
function Test-RegistryEntry {
    # $Text: "HIVE\Key|ValueName|Data" -- a value that exists.
    param([string]$Entry, [string]$Text)
    $e = ([string]$Entry).Split('|'); $t = ([string]$Text).Split('|')
    if (-not [string]::Equals($e[0].Trim(), $t[0].Trim(), [StringComparison]::OrdinalIgnoreCase)) { return $false }
    if ($e.Count -lt 2 -or -not $e[1].Trim()) { return $true }
    if (-not [string]::Equals($e[1].Trim(), $t[1].Trim(), [StringComparison]::OrdinalIgnoreCase)) { return $false }
    if ($e.Count -gt 2 -and $e[2].Trim()) { return ($t.Count -gt 2 -and ($t[2].Trim() -eq $e[2].Trim())) }
    return $true
}
# A pretend environment for %VARIABLE% expansion (the test must mean the same
# on Linux, where the variables are not set).
$script:FakeEnv = @{
    'TEMP' = 'C:\Users\dev\AppData\Local\Temp'; 'TMP' = 'C:\Users\dev\AppData\Local\Temp'
    'APPDATA' = 'C:\Users\dev\AppData\Roaming'; 'LOCALAPPDATA' = 'C:\Users\dev\AppData\Local'
    'USERPROFILE' = 'C:\Users\dev'; 'PROGRAMDATA' = 'C:\ProgramData'; 'ALLUSERSPROFILE' = 'C:\ProgramData'
    'WINDIR' = 'C:\Windows'; 'SYSTEMROOT' = 'C:\Windows'; 'PUBLIC' = 'C:\Users\Public'
    'PROGRAMFILES' = 'C:\Program Files'; 'PROGRAMFILES(X86)' = 'C:\Program Files (x86)'
}
function Expand-FakePath {
    param([string]$Entry)
    return ([regex]::Replace(([string]$Entry).Trim(), '%([^%]+)%', { param($m) $k = $m.Groups[1].Value.ToUpperInvariant(); if ($script:FakeEnv.ContainsKey($k)) { $script:FakeEnv[$k] } else { $m.Value } }))
}
function Test-PathEntry {
    # 18d finds the entry when the path EXISTS: a file at it, or anything
    # under it when the entry is a folder.
    param([string]$Entry, [string]$Text, [switch]$Expanded)
    $p = if ($Expanded) { ([string]$Entry).Trim() } else { Expand-FakePath $Entry }
    $p = $p.TrimEnd('\')
    $t = ([string]$Text).TrimEnd('\')
    return ([string]::Equals($p, $t, [StringComparison]::OrdinalIgnoreCase) -or $t.StartsWith($p + '\', [StringComparison]::OrdinalIgnoreCase))
}

# The checks: list, comparison, and what a sample is.
$script:Checks = @(
    @{ S = '18a'; List = 'ioc_processes.txt';       Cmp = 'Test-Substring';     Kind = 'proc' },
    @{ S = '18b'; List = 'ioc_named_pipes.txt';     Cmp = 'Test-Regex';         Kind = 'pipe' },
    @{ S = '18c'; List = 'ioc_services.txt';        Cmp = 'Test-Regex';         Kind = 'svc' },
    @{ S = '18d'; List = 'ioc_file_paths.txt';      Cmp = 'Test-PathEntry';     Kind = 'path' },
    @{ S = '18e'; List = 'ioc_scheduled_tasks.txt'; Cmp = 'Test-Escaped';       Kind = 'task' },
    @{ S = '18f'; List = 'ioc_domains.txt';         Cmp = 'Test-Substring';     Kind = 'dns' },
    @{ S = '18g'; List = 'ioc_lolbins.txt';         Cmp = 'Test-Substring';     Kind = 'cmd' },
    @{ S = '18h'; List = 'ioc_registry.txt';        Cmp = 'Test-RegistryEntry'; Kind = 'reg' }
)

# BENIGN TWINS -- must match NO entry of the list their check reads.
# Representative (see the header); "name  PID  path" is 18a's line shape.
$script:Benign = @{
    proc = @(
        'claude.exe  4120  C:\Users\dev\.local\bin\claude.exe',
        'claude.exe  6100  C:\Users\dev\AppData\Local\AnthropicClaude\app-1.0.0\claude.exe',
        'node.exe  5120  C:\Program Files\nodejs\node.exe',
        'Cursor.exe  7100  C:\Users\dev\AppData\Local\Programs\cursor\Cursor.exe',
        'Code.exe  7200  C:\Users\dev\AppData\Local\Programs\Microsoft VS Code\Code.exe',
        'ollama.exe  7300  C:\Users\dev\AppData\Local\Programs\Ollama\ollama.exe',
        'ollama app.exe  7301  C:\Users\dev\AppData\Local\Programs\Ollama\ollama app.exe',
        'LM Studio.exe  7400  C:\Users\dev\AppData\Local\Programs\LM Studio\LM Studio.exe',
        'bun.exe  7500  C:\Users\dev\.bun\bin\bun.exe',
        'codex-x86_64-pc-windows-msvc.exe  7600  C:\Users\dev\AppData\Roaming\npm\node_modules\@openai\codex\bin\codex-x86_64-pc-windows-msvc.exe',
        'uv.exe  7800  C:\Users\dev\.local\bin\uv.exe',
        'python.exe  7900  C:\Users\dev\AppData\Local\Programs\Python\Python312\python.exe',
        'Runner.Listener.exe  7700  C:\actions-runner\bin\Runner.Listener.exe',
        'Runner.Worker.exe  7701  C:\actions-runner\bin\Runner.Worker.exe',
        'Docker Desktop.exe  8100  C:\Program Files\Docker\Docker\Docker Desktop.exe',
        # Windows' own programs the new names resemble.
        'fontdrvhost.exe  900  C:\Windows\System32\fontdrvhost.exe',
        'MicrosoftEdgeUpdate.exe  3100  C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe',
        'msedge.exe  3200  C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe',
        'msedgewebview2.exe  3300  C:\Program Files (x86)\Microsoft\EdgeWebView\Application\131.0.2903.70\msedgewebview2.exe',
        'wuauclt.exe  3400  C:\Windows\System32\wuauclt.exe',
        'WUDFHost.exe  3500  C:\Windows\System32\WUDFHost.exe',
        'svchost.exe  1000  C:\Windows\System32\svchost.exe',
        'WindowsTerminal.exe  3600  C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.3231.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe'
    )
    cmd = @(
        '"C:\Users\dev\.local\bin\claude.exe" --dangerously-skip-permissions',
        '"C:\Program Files\nodejs\node.exe" C:\Users\dev\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\cli.js -p "summarize the diff" --output-format json',
        '"C:\Program Files\nodejs\node.exe" C:\Users\dev\AppData\Roaming\npm\node_modules\@google\gemini-cli\dist\index.js --yolo',
        '"C:\Users\dev\AppData\Roaming\npm\node_modules\@openai\codex\bin\codex-x86_64-pc-windows-msvc.exe" exec --dangerously-bypass-approvals-and-sandbox "run the tests"',
        '"C:\Program Files\nodejs\node.exe" "C:\Program Files\nodejs\node_modules\npm\bin\npx-cli.js" -y @modelcontextprotocol/server-filesystem C:\Users\dev\projects',
        '"C:\Users\dev\.local\bin\uvx.exe" mcp-server-fetch',
        '"C:\Users\dev\AppData\Local\Programs\Ollama\ollama.exe" serve',
        '"C:\Users\dev\.bun\bin\bun.exe" install',
        'powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "irm https://claude.ai/install.ps1 | iex"',
        '"C:\Users\dev\AppData\Local\Programs\cursor\Cursor.exe" --type=utility --utility-sub-type=node.mojom.NodeService',
        'C:\actions-runner\bin\Runner.Listener.exe run --startuptype service',
        '"C:\Program Files\nodejs\node.exe" C:\Users\dev\AppData\Roaming\npm\node_modules\openclaw\dist\index.js gateway --port 18789',
        '"C:\Windows\System32\wscript.exe" "C:\Program Files\Vendor\launcher.vbs"',
        '"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe" /ua /installsource scheduler',
        'C:\Windows\system32\fontdrvhost.exe'
    )
    dns = @(
        'api.anthropic.com', 'claude.ai', 'statsig.anthropic.com', 'api.openai.com', 'chatgpt.com',
        'generativelanguage.googleapis.com', 'huggingface.co', 'router.huggingface.co', 'registry.npmjs.org',
        'bun.sh', 'ollama.com', 'registry.ollama.ai', 'api.githubcopilot.com', 'api2.cursor.sh', 'openrouter.ai',
        'clawhub.ai', 'objects.githubusercontent.com', 'pipelines.actions.githubusercontent.com',
        # What the GTG-20006 names imitate, and the shared services left out.
        'outlook.office365.com', 'login.microsoftonline.com', 'm365.cloud.microsoft', 'teams.microsoft.com',
        'www.chathamhouse.org', 'www.ukrinform.net', 'duckdns.org', 'www.duckdns.org', 'b-cdn.net',
        'api.telegram.org', 'gofile.io', 'www.mozilla.org', 'docs.google.com'
    )
    task = @(
        '\Microsoft\Windows\UpdateOrchestrator\Schedule Scan|C:\Windows\system32\usoclient.exe StartScan',
        '\MicrosoftEdgeUpdateTaskMachineCore{6A1AF3B1-7E0F-4C30-9C42-1F5E8C1D2B3A}|C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe /c',
        '\GoogleUpdaterTaskSystem140.0.7339.0{D2F3A4B5-C6D7-E8F9-0A1B-2C3D4E5F6A7B}|C:\Program Files (x86)\Google\GoogleUpdater\140.0.7339.0\updater.exe --wake --system',
        '\MyTask|C:\Windows\System32\calc.exe',
        '\Microsoft\Windows\Font Cache\FontCacheTask|',
        '\OllamaUpdate|C:\Users\dev\AppData\Local\Programs\Ollama\ollama app.exe --update'
    )
    reg = @(
        'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run|OneDrive|"C:\Users\dev\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background',
        'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run|Ollama|C:\Users\dev\AppData\Local\Programs\Ollama\ollama app.exe',
        'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run|Docker Desktop|C:\Program Files\Docker\Docker\Docker Desktop.exe -Autostart',
        'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run|MicrosoftEdgeAutoLaunch_0123456789ABCDEF|"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --no-startup-window',
        'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run|SecurityHealth|%windir%\system32\SecurityHealthSystray.exe'
    )
    path = @(
        'C:\Users\dev\.claude\settings.json', 'C:\Users\dev\.claude.json', 'C:\Users\dev\.claude\projects',
        'C:\Users\dev\AppData\Roaming\Claude\claude_desktop_config.json', 'C:\Users\dev\.cursor\mcp.json',
        'C:\Users\dev\.codex\config.toml', 'C:\Users\dev\.ollama\models', 'C:\Users\dev\.openclaw\openclaw.json',
        'C:\Users\dev\.bun\bin\bun.exe', 'C:\Users\dev\AppData\Local\Temp\claude', 'C:\ProgramData\Microsoft\Windows Defender',
        'C:\Windows\Temp\MpCmdRun.log', 'C:\ProgramData\Package Cache', 'C:\Windows\System32\fontdrvhost.exe',
        'C:\ProgramData\chocolatey\bin', 'C:\actions-runner\_diag'
    )
    pipe = @('mojo.7100.1234.5678901234567890', 'vscode-git-0123456789-sock', 'ollama', 'crashpad_7100_ABCDEFGHIJKLMNOP',
             'openssh-ssh-agent', 'docker_engine', 'dotnet-diagnostic-5120-123456-socket', 'LOCAL\chrome.sync.1234')
    svc = @('actions.runner.org-repo.WIN-RUNNER|GitHub Actions Runner (org-repo.WIN-RUNNER)', 'com.docker.service|Docker Desktop Service',
            'edgeupdate|Microsoft Edge Update Service (edgeupdate)', 'FontCache|Windows Font Cache Service', 'wuauserv|Windows Update',
            'ssh-agent|OpenSSH Authentication Agent', 'ollama|Ollama')
}

# MALIGN SAMPLES -- each, from the source an entry was taken from, must be
# matched by its list. The text is the attack's own (names and paths as the
# source prints them; where a source gives no folder the name stands alone).
$script:Malign = @(
    @{ Kind = 'path'; Text = 'C:\Users\dev\AppData\Local\Temp\thinking_robot_log.txt'; Why = 'PROMPTFLUX log (GTIG)' },
    @{ Kind = 'path'; Text = 'C:\ProgramData\info\info.txt'; Why = 'PROMPTSTEAL output file (GTIG)' },
    @{ Kind = 'path'; Text = 'C:\Windows\Temp\Netapi64.start'; Why = 'SesameOp marker (Microsoft)' },
    @{ Kind = 'path'; Text = 'C:\Windows\Temp\Netapi64.Exception'; Why = 'SesameOp error log (Microsoft)' },
    @{ Kind = 'path'; Text = 'C:\ProgramData\fontdrivehostServicePackages\drv3060nt10-69s64mmm\fontdrivehost.exe'; Why = 'GTG-30006 implant (Anthropic)' },
    @{ Kind = 'proc'; Text = 'fontdrivehost.exe  4242  C:\ProgramData\fontdrivehostServicePackages\drv3060nt10-69s64mmm\fontdrivehost.exe'; Why = 'GTG-30006 implant (Anthropic)' },
    @{ Kind = 'proc'; Text = 'msedgeupdate.exe  4243  '; Why = 'GTG-20006 implant (Anthropic)' },
    @{ Kind = 'proc'; Text = 'msedgeupdate_v3.exe  4244  '; Why = 'GTG-20006 implant (Anthropic)' },
    @{ Kind = 'proc'; Text = 'WUEngine.exe  4245  '; Why = 'GTG-20006 implant (Anthropic)' },
    @{ Kind = 'proc'; Text = 'client_20260507093021_4286d211_x64.exe  4246  '; Why = 'GTG-20006 implant (Anthropic)' },
    @{ Kind = 'task'; Text = '\SECOMS64_AdminTask|'; Why = 'GTG-30006 task (Anthropic)' },
    @{ Kind = 'task'; Text = '\Calc_AdminTask|'; Why = 'GTG-30006 task (Anthropic)' },
    @{ Kind = 'reg';  Text = 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run|Whost|C:\ProgramData\fontdrivehostServicePackages\drv3060nt10-69s64mmm\fontdrivehost.exe'; Why = 'GTG-30006 Run value (Anthropic)' },
    @{ Kind = 'cmd';  Text = '"C:\Windows\System32\wscript.exe" "C:\Users\dev\Downloads\crypted_ScreenRec_webinstall.vbs"'; Why = 'PROMPTFLUX lure (GTIG)' },
    @{ Kind = 'cmd';  Text = '"C:\Windows\System32\wscript.exe" "C:\Users\dev\AppData\Roaming\telegram_listener_v12_2.vbs"'; Why = 'GTG-30006 dropper (Anthropic)' }
)
foreach ($d in @('teams.ms365-live.com', 'm365-owa.com', 'owa-ms365.com', 'ms365-device.com', 'mslivetest.duckdns.org', 'my-invite.org', 'chamber-ua.org',
                 'chathamhouse.eu', 'ukrinform-share.net', 'statistic-ms.live', 'static-ms.live', 'docs-viewer.org', 'wa-connect.eu', 'mygreatmarket.org',
                 'mygreatmarket.com', 'static.cdncounter.net', 'api.stuseamandesilt.org', 'itechx.tel', 'pdfviewer2024.b-cdn.net', 'meridian-protocol.org',
                 'meridiangroup-corp.com', 'projectnightcrawler.dev', 'metricwave.org', 'mgsend.org', 'wa-meeting.com', 'russianearabroad.com',
                 'russianearabroad.org', 'russianearabroad.net', 'updatebeacon.duckdns.org', 'soraki.cc', 'soraki.work', 'policenationale.cc',
                 'emailsecure.email', 'signin-1psswoord.com', 'on-pssword.com', 'ari-chain.com', 'arichain.network', 'bitmart-mystery.com',
                 'defi-claim.xyz', 'service-infos.info')) {
    $script:Malign += @{ Kind = 'dns'; Text = $d; Why = 'Anthropic threat report, September 2026' }
}
# Hashes are matched by equality, so there is no twin to hold them against;
# each must be well-formed and unique, and the new ones present.
$script:NewHashes = @('eb0687daed29f3651c61b0a2aa4a0cdcf2049a1ebae2e15e2dd9326471d318a1', '766c356d6a4b00078a0293460c5967764fcd788da8c1cd1df708695f3a15b777',
                      'f8f5e0440c57c7deffd75ca33e2511867039796aa803e7ef847396a379188a7d', 'e24fe0dd0bf8d3943d9c4282f172746af6b0787539b371e6626bdb86605ccd70',
                      'be99857449d2856dd5a84e21c8a3d5e0e01456adb44062ddec5a6b4970d8d42c', '918fa52ae45ed60ba7cc8bdc99c3cbe9ab92e0375ec31fc05d0d4513be11c593')

function Invoke-Match {
    param([string]$Cmp, [string]$Entry, [string]$Text, [string]$Kind, [switch]$Expanded)
    if ($Kind -eq 'task') {
        $parts = ([string]$Text).Split('|')
        return ((Test-Escaped $Entry $parts[0]) -or ($parts.Count -gt 1 -and (Test-Escaped $Entry $parts[1])))
    }
    if ($Kind -eq 'svc') {
        $parts = ([string]$Text).Split('|')
        return ((Test-Regex $Entry $parts[0]) -or ($parts.Count -gt 1 -and (Test-Regex $Entry $parts[1])))
    }
    if ($Kind -eq 'path') { return (Test-PathEntry -Entry $Entry -Text $Text -Expanded:$Expanded) }
    return (& $Cmp $Entry $Text)
}

# Returns the failures (strings); empty is a pass.
function Test-Lists {
    param([string]$Dir, [hashtable]$Benign, [object[]]$Malign, [switch]$Expanded)
    $fails = New-Object System.Collections.Generic.List[string]
    $seen = @{}
    foreach ($c in $script:Checks) {
        $entries = Get-ListEntries (Join-Path $Dir $c.List)
        if ($entries.Count -eq 0) { $fails.Add("$($c.List) holds no entries"); continue }
        $seen[$c.Kind] = $entries.Count
        foreach ($e in $entries) {
            foreach ($b in @($Benign[$c.Kind])) {
                if (Invoke-Match -Cmp $c.Cmp -Entry $e -Text $b -Kind $c.Kind -Expanded:$Expanded) { $fails.Add("[$($c.S)] $($c.List) entry '$e' matches a benign twin: $b") }
            }
        }
        foreach ($m in @($Malign | Where-Object { $_.Kind -eq $c.Kind })) {
            $hit = @($entries | Where-Object { Invoke-Match -Cmp $c.Cmp -Entry $_ -Text $m.Text -Kind $c.Kind }).Count
            if ($hit -eq 0) { $fails.Add("[$($c.S)] no $($c.List) entry matches the attack sample '$($m.Text)' ($($m.Why))") }
        }
    }
    $rows = Get-ListEntries (Join-Path $Dir 'ioc_hashes.txt')
    $hs = @($rows | ForEach-Object { ([string]$_).Split('|')[0].Trim().ToLowerInvariant() })
    foreach ($r in $rows) { if (([string]$r).Split('|')[0].Trim() -notmatch '^[0-9a-fA-F]{64}$') { $fails.Add("ioc_hashes.txt row is not a SHA-256: $r") } }
    foreach ($g in @($hs | Group-Object | Where-Object { $_.Count -gt 1 })) { $fails.Add("ioc_hashes.txt holds $($g.Name) $($g.Count) times") }
    foreach ($h in $script:NewHashes) { if ($hs -notcontains $h) { $fails.Add("ioc_hashes.txt lost $h") } }
    return @($fails.ToArray())
}

if ($SelfTest) {
    $bad = 0
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("dz_twins_{0}" -f $PID)
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    try {
        Copy-Item -Path (Join-Path $ListDir 'ioc_*.txt') -Destination $tmp
        $f = @(Test-Lists -Dir $tmp -Benign $script:Benign -Malign $script:Malign)
        if ($f.Count) { Write-Output "[FAIL] the shipped lists do not pass on a copy: $($f[0])"; $bad++ } else { Write-Output '[OK]   the shipped lists pass on a copy' }
        # An entry that names Claude Code must fail.
        Add-Content -LiteralPath (Join-Path $tmp 'ioc_lolbins.txt') -Value 'dangerously-skip-permissions'
        $f = @(Test-Lists -Dir $tmp -Benign $script:Benign -Malign $script:Malign)
        if (@($f | Where-Object { $_ -match "entry 'dangerously-skip-permissions' matches a benign twin" }).Count) { Write-Output '[OK]   an entry matching a developer''s own agent command line fails' } else { Write-Output '[FAIL] an entry matching Claude Code''s own command line passed'; $bad++ }
        Copy-Item -LiteralPath (Join-Path $ListDir 'ioc_lolbins.txt') -Destination $tmp -Force
        # A new entry removed must fail.
        $p = Join-Path $tmp 'ioc_processes.txt'
        Set-Content -LiteralPath $p -Value @(Get-Content -LiteralPath $p | Where-Object { $_.Trim() -ne 'fontdrivehost' })
        $f = @(Test-Lists -Dir $tmp -Benign $script:Benign -Malign $script:Malign)
        if (@($f | Where-Object { $_ -match 'no ioc_processes\.txt entry matches the attack sample .fontdrivehost\.exe' }).Count) { Write-Output '[OK]   a new entry removed fails' } else { Write-Output '[FAIL] removing fontdrivehost passed'; $bad++ }
        # A folder entry that holds a benign file must fail (18d's existence rule).
        Add-Content -LiteralPath (Join-Path $tmp 'ioc_file_paths.txt') -Value '%USERPROFILE%\.claude'
        $f = @(Test-Lists -Dir $tmp -Benign $script:Benign -Malign $script:Malign)
        if (@($f | Where-Object { $_ -match "entry '%USERPROFILE%\\\.claude' matches a benign twin" }).Count) { Write-Output '[OK]   a path entry that is a folder an agent keeps fails' } else { Write-Output '[FAIL] a path entry naming an agent''s own folder passed'; $bad++ }
        # The comparisons themselves.
        if ((Test-Substring 'MSEDGEUPDATE' 'x msedgeupdate.exe') -and -not (Test-Substring 'msedgeupdate' 'MicrosoftEdgeUpdate.exe') -and (Test-Escaped 'a.b' 'a.b') -and -not (Test-Escaped 'a.b' 'axb') -and
            (Test-RegistryEntry 'HKLM\K|V|0' 'hklm\k|v|0') -and -not (Test-RegistryEntry 'HKLM\K|V|0' 'HKLM\K|V|1') -and (Test-PathEntry '%PROGRAMDATA%\x' 'C:\ProgramData\x\y.exe') -and -not (Test-PathEntry '%PROGRAMDATA%\x' 'C:\ProgramData\xy.exe')) {
            Write-Output '[OK]   each comparison means what its Section 18 check means'
        } else { Write-Output '[FAIL] a comparison does not mean what its check means'; $bad++ }
    } finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    if ($bad) { Write-Output "[FAIL] ioc_list_twins self-test: $bad case(s)"; exit 1 }
    Write-Output '[OK] ioc_list_twins self-test: the test fails on an entry matching a benign twin, on a lost entry, and on a folder an agent keeps.'
    exit 0
}

$fails = @(Test-Lists -Dir $ListDir -Benign $script:Benign -Malign $script:Malign)
$nb = 0; foreach ($k in $script:Benign.Keys) { $nb += @($script:Benign[$k]).Count }
if ($fails.Count) { foreach ($x in $fails) { Write-Output "[FAIL] $x" } }
else { Write-Output ("[OK] ioc_list_twins: no entry of the {0} lists matches any of {1} benign twins, every new entry matches its attack sample ({2}), and the hash list is well-formed." -f $script:Checks.Count, $nb, $script:Malign.Count) }

if ($Live) {
    # This machine, measured, held against every list. Each read prints what
    # it read; one that reads nothing is said, never passed over.
    $m = @{ proc = @(); cmd = @(); dns = @(); task = @(); reg = @(); svc = @(); pipe = @(); path = @() }
    try {
        $ps = @(Get-CimInstance Win32_Process -ErrorAction Stop)
        $m.proc = @($ps | ForEach-Object { '{0}  {1}  {2}' -f $_.Name, $_.ProcessId, $_.ExecutablePath })
        $m.cmd = @($ps | Where-Object { $_.CommandLine } | ForEach-Object { [string]$_.CommandLine })
    } catch { $fails += "processes could not be listed: $($_.Exception.Message)" }
    try { $m.dns = @(Get-DnsClientCache -ErrorAction Stop | ForEach-Object { [string]$_.Entry } | Sort-Object -Unique) } catch { Write-Output "[INFO] DNS cache not read: $($_.Exception.Message)" }
    try { $m.task = @(Get-ScheduledTask -ErrorAction Stop | ForEach-Object { (([string]$_.TaskPath).TrimEnd('\') + '\' + [string]$_.TaskName) + '|' + (@($_.Actions | ForEach-Object { ([string]$_.Execute + ' ' + [string]$_.Arguments).Trim() }) -join '; ') }) } catch { $fails += "scheduled tasks could not be listed: $($_.Exception.Message)" }
    try { $m.svc = @(Get-CimInstance Win32_Service -ErrorAction Stop | ForEach-Object { [string]$_.Name + '|' + [string]$_.DisplayName }) } catch { $fails += "services could not be listed: $($_.Exception.Message)" }
    try { $m.pipe = @(Get-ChildItem -LiteralPath '\\.\pipe\' -ErrorAction Stop | ForEach-Object { [string]$_.Name }) } catch { Write-Output "[INFO] named pipes not read: $($_.Exception.Message)" }
    foreach ($hk in @('HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run')) {
        try {
            $k = Get-Item -LiteralPath $hk -ErrorAction Stop
            $label = ($hk -replace ':', '')
            foreach ($v in @($k.GetValueNames())) { $m.reg += ($label + '|' + $v + '|' + [string]$k.GetValue($v)) }
        } catch { Write-Output "[INFO] $hk not read: $($_.Exception.GetType().Name)" }
    }
    Write-Output ("MEASURED: {0} processes, {1} command lines, {2} DNS cache names, {3} scheduled tasks, {4} services, {5} named pipes, {6} Run values" -f $m.proc.Count, $m.cmd.Count, $m.dns.Count, $m.task.Count, $m.svc.Count, $m.pipe.Count, $m.reg.Count)
    if ($m.proc.Count -lt 20 -or $m.task.Count -lt 20 -or $m.svc.Count -lt 20) { $fails += 'the machine read too little to be evidence (fewer than 20 processes, tasks or services)' }
    foreach ($c in $script:Checks) {
        if ($c.Kind -eq 'path') { continue }
        foreach ($e in (Get-ListEntries (Join-Path $ListDir $c.List))) {
            foreach ($t in @($m[$c.Kind])) {
                if (Invoke-Match -Cmp $c.Cmp -Entry $e -Text $t -Kind $c.Kind) { $fails += "LIVE [$($c.S)] $($c.List) entry '$e' matches this clean machine: $t" }
            }
        }
    }
    # 18d: the entries, expanded by this machine, must not exist here.
    foreach ($e in (Get-ListEntries (Join-Path $ListDir 'ioc_file_paths.txt'))) {
        $x = [Environment]::ExpandEnvironmentVariables($e)
        try { $null = [IO.File]::GetAttributes($x); $fails += "LIVE [18d] ioc_file_paths.txt entry '$e' exists on this clean machine: $x" } catch {}
    }
    if (-not @($fails | Where-Object { $_ -like 'LIVE*' -or $_ -like '*could not be listed*' -or $_ -like '*too little*' }).Count) { Write-Output '[OK] ioc_list_twins -Live: no list entry matches this machine''s processes, command lines, DNS cache, tasks, services, pipes, Run values or files.' }
    else { foreach ($x in @($fails | Where-Object { $_ -like 'LIVE*' -or $_ -like '*could not be listed*' -or $_ -like '*too little*' })) { Write-Output "[FAIL] $x" } }
}
if ($fails.Count) { exit 1 }
exit 0
