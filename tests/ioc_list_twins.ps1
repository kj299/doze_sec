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
# MicrosoftEdgeUpdate.exe, the per-user WebView2 runtime), and fails on a
# match. It also holds each new entry against the attack sample its source
# describes, so an entry that was mistyped, or cut by a later edit, fails too.
#
# THE COMPARISONS AND THE LINES ARE THE CHECKS' OWN (doze_sec.bat Section 18):
#   18a processes, 18g command lines: tools\select_lines.ps1 over the lines
#       tools\ioc_proc_snapshot.ps1 writes, "<name>  <PID>  <path>" (18a) and
#       "<name>  <PID>  <command line>" (18g) -- ToLowerInvariant() of both,
#       then Contains; an entry is trimmed.
#   18f domains: select_lines over EVERY line `ipconfig /displaydns` prints,
#       so a record's header, its CNAME data and its labels are all text an
#       entry can match.
#   18b named pipes, 18c services: the entry, UNTRIMMED, is a regex; -match
#       (case-insensitive) against the pipe name / the service Name and
#       DisplayName. An entry that is not a valid regex is skipped silently by
#       the bat, so here it is a failure: it is dead in the audit.
#   18e tasks: [regex]::Escape(entry), -match against "<path>\<name>" and
#       each action's "Execute Arguments".
#   18h registry: the key path and the value name, compared without case
#       (GetValueNames -contains), and the value when the entry gives one.
#       An entry with no value name is a hit when the key exists and holds
#       any value or subkey, so a twin AT or UNDER that key matches it.
#   18d file paths: the entry, %VARIABLES% expanded, EXISTS -- so a benign
#       file at that path, or under that folder, is a match. A variable this
#       test does not know is a failure, never a silent non-match.
#
# THE BENIGN SAMPLES are REPRESENTATIVE, written from the products' usual
# Windows install locations and command lines, not measured on one machine:
# a pass says no entry matches THESE, not that none can match a developer's
# PC. -Live measures: run on Windows (CI's helpers job), it reads this
# machine's real processes, command lines, DNS cache (ipconfig's own text),
# scheduled tasks, services and pipes, asks this machine's registry every
# 18h entry the way 18h does, and tests every 18d path; no list entry may
# match -- a clean runner is the one machine whose answer must be
# "nothing". A source it cannot read is a failure. The exceptions are
# NAMED, one row each, in $script:MeasuredCleanStates below, each with the
# measurement behind it: a hit on one is printed by name with its value as
# "MEASURED-CLEAN [18h]" and counted in the verdict, never passed over, and
# is not a failure. A row is never excused by its shape: an earlier draft
# excused every row that gives a bad value, which also excused WDigest
# UseLogonCredential=1 (a credential-access finding) and the bad-value
# control itself.
#
# -SelfTest proves the test can fail, in each of the eight checks: list
# copies given an entry that matches a benign twin, a lost entry, an invalid
# regex, an unknown variable and a quarantined hash must each fail.
#
# Windows PowerShell 5.1 and pwsh 7. Reads the lists (and, with -Live, the
# machine); writes only under the temp folder (-SelfTest).
[CmdletBinding()]
param(
    [string]$ListDir = '',
    [switch]$Live,
    [switch]$LiveOnly,
    [switch]$SelfTest
)
$ErrorActionPreference = 'Stop'
if (-not $ListDir) { $ListDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'ThreatLists' }

# -Raw: the line as the bat's 18b/18c reader keeps it (no trim).
function Get-ListEntries {
    param([string]$Path, [switch]$Raw)
    if (-not (Test-Path -LiteralPath $Path)) { throw "list not found: $Path" }
    $lines = @(Get-Content -LiteralPath $Path | Where-Object { $_ -and $_ -notmatch '^\s*#' })
    if ($Raw) { return $lines }
    return @($lines | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
}

# One comparison per check, as Section 18 makes it.
function Test-Substring { param([string]$Entry, [string]$Text) return ([string]$Text).ToLowerInvariant().Contains(([string]$Entry).ToLowerInvariant()) }
function Test-Regex {
    param([string]$Entry, [string]$Text)
    try { return ([string]$Text -match [string]$Entry) } catch { return $false }
}
function Test-RegexValid {
    param([string]$Entry)
    try { $null = New-Object System.Text.RegularExpressions.Regex -ArgumentList ([string]$Entry); return $true } catch { return $false }
}
function Test-Escaped { param([string]$Entry, [string]$Text) return ([string]$Text -match [regex]::Escape(([string]$Entry).Trim())) }
function Test-RegistryEntry {
    # $Text: "HIVE\Key|ValueName|Data" -- a value that exists. The entry is
    # split as the bat splits it ($line.Split('|')); the sample keeps any
    # '|' inside its data.
    param([string]$Entry, [string]$Text)
    $e = ([string]$Entry).Split('|'); $t = @([string]$Text -split '\|', 3)
    # Get-Item reads 'HKLM:\K\' as 'HKLM:\K', so a trailing \ means nothing.
    $ek = $e[0].Trim().TrimEnd('\'); $tk = $t[0].Trim().TrimEnd('\')
    if ($e.Count -lt 2 -or -not $e[1].Trim()) {
        # Key-only: a hit when the key holds any value or subkey -- a sample
        # at the key or under it.
        return ([string]::Equals($ek, $tk, [StringComparison]::OrdinalIgnoreCase) -or $tk.StartsWith($ek + '\', [StringComparison]::OrdinalIgnoreCase))
    }
    if (-not [string]::Equals($ek, $tk, [StringComparison]::OrdinalIgnoreCase)) { return $false }
    if ($t.Count -lt 2 -or -not [string]::Equals($e[1].Trim(), $t[1].Trim(), [StringComparison]::OrdinalIgnoreCase)) { return $false }
    if ($e.Count -gt 2 -and $e[2].Trim()) { return ($t.Count -gt 2 -and ($t[2] -eq $e[2].Trim())) }
    return $true
}
# A pretend environment for %VARIABLE% expansion (the test must mean the same
# on Linux, where the variables are not set). [Environment]::ExpandEnvironmentVariables
# leaves a variable it does not know as text, so an entry naming one never
# exists and is dead: Test-Lists fails on any variable this table lacks.
$script:FakeEnv = @{
    'TEMP' = 'C:\Users\dev\AppData\Local\Temp'; 'TMP' = 'C:\Users\dev\AppData\Local\Temp'
    'APPDATA' = 'C:\Users\dev\AppData\Roaming'; 'LOCALAPPDATA' = 'C:\Users\dev\AppData\Local'
    'USERPROFILE' = 'C:\Users\dev'; 'PROGRAMDATA' = 'C:\ProgramData'; 'ALLUSERSPROFILE' = 'C:\ProgramData'
    'WINDIR' = 'C:\Windows'; 'SYSTEMROOT' = 'C:\Windows'; 'PUBLIC' = 'C:\Users\Public'; 'SYSTEMDRIVE' = 'C:'
    'PROGRAMFILES' = 'C:\Program Files'; 'PROGRAMFILES(X86)' = 'C:\Program Files (x86)'; 'PROGRAMW6432' = 'C:\Program Files'
    'COMMONPROGRAMFILES' = 'C:\Program Files\Common Files'; 'COMMONPROGRAMFILES(X86)' = 'C:\Program Files (x86)\Common Files'
    'HOMEDRIVE' = 'C:'; 'HOMEPATH' = '\Users\dev'; 'ONEDRIVE' = 'C:\Users\dev\OneDrive'
}
function Expand-FakePath {
    param([string]$Entry)
    return ([regex]::Replace(([string]$Entry).Trim(), '%([^%]+)%', { param($m) $k = $m.Groups[1].Value.ToUpperInvariant(); if ($script:FakeEnv.ContainsKey($k)) { $script:FakeEnv[$k] } else { $m.Value } }))
}
function Test-PathEntry {
    # 18d finds the entry when the path EXISTS: a file at it, or anything
    # under it when the entry is a folder.
    param([string]$Entry, [string]$Text)
    $p = (Expand-FakePath $Entry).TrimEnd('\')
    $t = ([string]$Text).TrimEnd('\')
    return ([string]::Equals($p, $t, [StringComparison]::OrdinalIgnoreCase) -or $t.StartsWith($p + '\', [StringComparison]::OrdinalIgnoreCase))
}

# The lines a check reads, built from a sample.
#   cmd: "<name>  <PID>  <command line>", the name being the leaf of the
#        program the line starts with (ioc_proc_snapshot's Format-ProcLine).
#   dns: an `ipconfig /displaydns` record -- "name" or "name|cname".
function Get-SampleLines {
    param([string]$Kind, [string]$Text)
    if ($Kind -eq 'cmd') {
        $t = ([string]$Text).Trim()
        $exe = if ($t.StartsWith('"')) { $t.Substring(1).Split('"')[0] } else { $t.Split(' ')[0] }
        # Split by hand: Split-Path on Linux does not treat \ as a separator.
        $name = @($exe -split '[\\/]')[-1]
        return @(($name + '  4242  ' + $t) -replace '[\r\n]+', ' ')
    }
    if ($Kind -eq 'dns') {
        $p = ([string]$Text).Split('|'); $n = $p[0]
        # Each element parenthesised: in an array literal the comma binds
        # before +, so '    ' + $n, '----' would be ONE string.
        $lines = @('Windows IP Configuration', ('    ' + $n), '    ----------------------------------------', ('    Record Name . . . . . : ' + $n))
        if ($p.Count -gt 1 -and $p[1]) {
            $lines += @('    Record Type . . . . . : 5', '    Time To Live  . . . . : 3600', '    Data Length . . . . . : 8', '    Section . . . . . . . : Answer', ('    CNAME Record  . . . . : ' + $p[1]))
        } else {
            $lines += @('    Record Type . . . . . : 1', '    Time To Live  . . . . : 300', '    Data Length . . . . . : 4', '    Section . . . . . . . : Answer', '    A (Host) Record . . . : 203.0.113.10')
        }
        return $lines
    }
    return @([string]$Text)
}

# The checks: list, comparison, how the list is read, and what a sample is.
$script:Checks = @(
    @{ S = '18a'; List = 'ioc_processes.txt';       Cmp = 'Test-Substring';     Kind = 'proc'; Raw = $false },
    @{ S = '18b'; List = 'ioc_named_pipes.txt';     Cmp = 'Test-Regex';         Kind = 'pipe'; Raw = $true },
    @{ S = '18c'; List = 'ioc_services.txt';        Cmp = 'Test-Regex';         Kind = 'svc';  Raw = $true },
    @{ S = '18d'; List = 'ioc_file_paths.txt';      Cmp = 'Test-PathEntry';     Kind = 'path'; Raw = $false },
    @{ S = '18e'; List = 'ioc_scheduled_tasks.txt'; Cmp = 'Test-Escaped';       Kind = 'task'; Raw = $false },
    @{ S = '18f'; List = 'ioc_domains.txt';         Cmp = 'Test-Substring';     Kind = 'dns';  Raw = $false },
    @{ S = '18g'; List = 'ioc_lolbins.txt';         Cmp = 'Test-Substring';     Kind = 'cmd';  Raw = $false },
    @{ S = '18h'; List = 'ioc_registry.txt';        Cmp = 'Test-RegistryEntry'; Kind = 'reg';  Raw = $false }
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
        'msedgewebview2.exe  3301  C:\Users\dev\AppData\Local\Microsoft\EdgeWebView\Application\131.0.2903.70\msedgewebview2.exe',
        'wuauclt.exe  3400  C:\Windows\System32\wuauclt.exe',
        'WUDFHost.exe  3500  C:\Windows\System32\WUDFHost.exe',
        'svchost.exe  1000  C:\Windows\System32\svchost.exe',
        'rundll32.exe  3700  C:\Windows\System32\rundll32.exe',
        'WindowsTerminal.exe  3600  C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.3231.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe',
        # What the 2026-12-06 supply-chain names resemble.
        'backgroundTaskHost.exe  4100  C:\Windows\System32\backgroundTaskHost.exe',
        'wt.exe  4200  C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.3231.0_x64__8wekyb3d8bbwe\wt.exe',
        'Q-Dir_x64.exe  4300  C:\Program Files\Q-Dir\Q-Dir_x64.exe',
        'DesktopOK_x64.exe  4400  C:\Users\dev\Downloads\DesktopOK_x64.exe',
        'Radmin.exe  4500  C:\Program Files (x86)\Radmin Viewer 3\Radmin.exe'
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
        # The full-word order installers and management agents write: "bypass
        # -nop" once matched it as a substring (removed 2026-12-05).
        'powershell.exe -ExecutionPolicy Bypass -NoProfile -NonInteractive -File "C:\Program Files\Vendor\Agent\update.ps1"',
        'powershell.exe -ep Bypass -NoProfile -File "C:\Users\dev\.claude\hooks\format.ps1"',
        '"C:\Users\dev\AppData\Local\Programs\cursor\Cursor.exe" --type=utility --utility-sub-type=node.mojom.NodeService',
        'C:\actions-runner\bin\Runner.Listener.exe run --startuptype service',
        '"C:\Program Files\nodejs\node.exe" C:\Users\dev\AppData\Roaming\npm\node_modules\openclaw\dist\index.js gateway --port 18789',
        '"C:\Windows\System32\wscript.exe" "C:\Program Files\Vendor\launcher.vbs"',
        # A person's own Telegram bot (the GTG-30006 entry is the dropper's full name).
        '"C:\Users\dev\AppData\Local\Programs\Python\Python312\python.exe" C:\Users\dev\bots\telegram_listener_v12.py',
        # WebView2, which the MIOU clipper's folder imitates, and rundll32 by ordinal.
        '"C:\Users\dev\AppData\Local\Microsoft\EdgeWebView\Application\131.0.2903.70\msedgewebview2.exe" --embedded-browser-webview=1 --webview-exe-name=claude.exe',
        'C:\Windows\system32\rundll32.exe C:\Windows\system32\shell32.dll,#44',
        '"C:\Windows\system32\rundll32.exe" "C:\Windows\system32\shell32.dll",#44',
        '"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe" /ua /installsource scheduler',
        'C:\Windows\system32\fontdrvhost.exe',
        # Windows Terminal, Windows' own background task host, node running a
        # person's own sync.js, Radmin and a Python sitecustomize.
        '"C:\Users\dev\AppData\Local\Microsoft\WindowsApps\wt.exe" -w 0 nt -d C:\Users\dev\projects',
        'C:\Windows\system32\backgroundTaskHost.exe -ServerName:BackgroundTaskHost.WebAccountProvider',
        '"C:\Program Files\nodejs\node.exe" C:\Users\dev\projects\app\sync.js',
        '"C:\Program Files (x86)\Radmin Viewer 3\Radmin.exe" /connect:10.0.0.5',
        '"C:\Users\dev\AppData\Local\Programs\Python\Python312\python.exe" -m pip install bun-utils',
        'C:\Windows\system32\svchost.exe -k UPnPHost -p',
        '"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe"',
        '"C:\Users\Public\Documents\Shared Tools\setup.exe" /S',
        '"C:\Users\dev\AppData\Local\Programs\Python\Python312\pythonw.exe" C:\Users\dev\tools\tray.py'
    )
    dns = @(
        'api.anthropic.com', 'claude.ai', 'statsig.anthropic.com', 'api.openai.com', 'chatgpt.com',
        'generativelanguage.googleapis.com', 'huggingface.co', 'router.huggingface.co', 'registry.npmjs.org',
        'bun.sh', 'ollama.com', 'registry.ollama.ai', 'api.githubcopilot.com', 'api2.cursor.sh', 'openrouter.ai',
        'clawhub.ai', 'objects.githubusercontent.com', 'pipelines.actions.githubusercontent.com',
        'npm.pkg.github.com', 'pypi.org', 'files.pythonhosted.org', 'cdn.jsdelivr.net', 'unpkg.com',
        # Records with CNAME data: 18f reads that line too.
        'www.anthropic.com|anthropic.map.fastly.net', 'registry.npmjs.org|registry.npmjs.org.cdn.cloudflare.net',
        'msedge.api.cdp.microsoft.com|api.cdp.microsoft.com.akadns.net',
        # What the new names imitate, and the shared services left out.
        'outlook.office365.com', 'login.microsoftonline.com', 'm365.cloud.microsoft', 'teams.microsoft.com',
        'www.chathamhouse.org', 'www.ukrinform.net', 'duckdns.org', 'www.duckdns.org', 'b-cdn.net',
        'api.telegram.org', 'gofile.io', 'www.mozilla.org', 'addons.mozilla.org', 'docs.google.com',
        'oast.fun', 'workers.dev', 'soraki.workers.dev', 'ip-api.com', 'ipinfo.io', 'ipapi.co',
        # The vendors and services the 2026-12-06 entries sit beside.
        'litellm.ai', 'docs.litellm.ai', 'update.easeus.com', 'www2.aomeisoftware.com', 'www.softwareok.com',
        'sentry.lcd.injective.network', 'replit.com', 'storage.googleapis.com', 'ipfs.io', 'files.catbox.moe',
        'steamcommunity.com', 'azurestaticapps.net', 'teams.microsoft.com',
        'litellm.dev.corp.example', 'storage-data.company.example', 'www.server24.com', 'myapp-00-0a1b2c3d.worf.replit.dev'
    )
    task = @(
        '\Microsoft\Windows\UpdateOrchestrator\Schedule Scan|C:\Windows\system32\usoclient.exe StartScan',
        '\MicrosoftEdgeUpdateTaskMachineCore{6A1AF3B1-7E0F-4C30-9C42-1F5E8C1D2B3A}|C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe /c',
        '\GoogleUpdaterTaskSystem140.0.7339.0{D2F3A4B5-C6D7-E8F9-0A1B-2C3D4E5F6A7B}|C:\Program Files (x86)\Google\GoogleUpdater\140.0.7339.0\updater.exe --wake --system',
        '\MyTask|C:\Windows\System32\calc.exe',
        '\Microsoft\Windows\Font Cache\FontCacheTask|',
        '\OllamaUpdate|C:\Users\dev\AppData\Local\Programs\Ollama\ollama app.exe --update',
        '\Microsoft\Windows\UPnP\UPnPHostConfig|C:\Windows\system32\sc.exe config upnphost start= auto',
        '\MicrosoftEdgeUpdateTaskMachineUA|C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe /ua /installsource scheduler'
    )
    reg = @(
        'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon|Shell|explorer.exe',
        'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon|Userinit|C:\Windows\system32\userinit.exe,',
        'HKCU\SOFTWARE\Classes\CLSID\{018D5C66-4533-4307-9B53-224DE2ED1FE6}\InprocServer32||C:\Users\dev\AppData\Local\Microsoft\OneDrive\25.020.0202.0002\FileSyncShell64.dll',
        'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|EnableLUA|1',
        'HKLM\SYSTEM\CurrentControlSet\Control\Lsa|RunAsPPL|2',
        'HKLM\SYSTEM\CurrentControlSet\Control\Lsa|RunAsPPL|1',
        'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run|MicrosoftEdgeAutoLaunch_9F4A1B2C3D|"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --no-startup-window --win-session-start',
        'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run|OneDrive|"C:\Users\dev\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background',
        'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run|Ollama|C:\Users\dev\AppData\Local\Programs\Ollama\ollama app.exe',
        'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run|Docker Desktop|C:\Program Files\Docker\Docker\Docker Desktop.exe -Autostart',
        'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run|MicrosoftEdgeAutoLaunch_0123456789ABCDEF|"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --no-startup-window',
        'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run|SecurityHealth|%windir%\system32\SecurityHealthSystray.exe'
    )
    path = @(
        'C:\Users\dev\.claude\settings.json', 'C:\Users\dev\.claude.json', 'C:\Users\dev\.claude\projects',
        'C:\Users\dev\AppData\Roaming\Claude\claude_desktop_config.json', 'C:\Users\dev\.cursor\mcp.json',
        'C:\Users\dev\.codex\config.toml', 'C:\Users\dev\.gemini\settings.json', 'C:\Users\dev\.ollama\models',
        'C:\Users\dev\.openclaw\openclaw.json', 'C:\Users\dev\.vscode\extensions', 'C:\Users\dev\.cache\huggingface',
        'C:\Users\dev\.bun\bin\bun.exe', 'C:\Users\dev\.local\bin\uv.exe', 'C:\Users\dev\AppData\Local\uv\cache',
        'C:\Users\dev\AppData\Local\Programs\Ollama\ollama.exe', 'C:\Users\dev\AppData\Local\Programs\cursor\Cursor.exe',
        'C:\Users\dev\AppData\Roaming\npm\node_modules', 'C:\Users\dev\AppData\Local\npm-cache\_cacache',
        'C:\Users\dev\AppData\Local\Microsoft\EdgeWebView\Application\131.0.2903.70\msedgewebview2.exe',
        'C:\Users\dev\AppData\Local\Temp\claude', 'C:\ProgramData\Microsoft\Windows Defender',
        'C:\Windows\Temp\MpCmdRun.log', 'C:\ProgramData\Package Cache', 'C:\Windows\System32\fontdrvhost.exe',
        'C:\ProgramData\chocolatey\bin', 'C:\actions-runner\_diag',
        # What the 2026-12-06 supply-chain paths sit beside.
        'C:\Users\dev\AppData\Local\Microsoft\WindowsApps\wt.exe', 'C:\Windows\System32\backgroundTaskHost.exe',
        'C:\Program Files\nodejs\node.exe', 'C:\Users\dev\projects\app\sync.js', 'C:\ProgramData\Microsoft\Windows\DeviceMetadataCache',
        'C:\Program Files (x86)\Radmin Viewer 3\Radmin.exe', 'C:\Users\dev\AppData\Local\Temp\npm-12345-0123abcd',
        'C:\Users\dev\AppData\Local\Programs\Python\Python312\Lib\site-packages\sitecustomize.py', 'C:\Users\Public\Documents',
        'C:\Users\dev\Downloads\Q-Dir_Installer_x64.exe', 'C:\ProgramData\Microsoft\DeviceSync', 'C:\Temp\build.log',
        'C:\Program Files\Nitro\Pro\14\NitroPDF.exe', 'C:\Users\dev\AppData\Local\Nitro Pro\settings.xml'
    )
    pipe = @('mojo.7100.1234.5678901234567890', 'chrome.7100.1.12345678', 'vscode-git-0123456789-sock', 'ollama',
             'crashpad_7100_ABCDEFGHIJKLMNOP', 'openssh-ssh-agent', 'docker_engine', 'dotnet-diagnostic-5120-123456-socket',
             'LOCAL\chrome.sync.1234')
    svc = @('actions.runner.org-repo.WIN-RUNNER|GitHub Actions Runner (org-repo.WIN-RUNNER)', 'com.docker.service|Docker Desktop Service',
            'edgeupdate|Microsoft Edge Update Service (edgeupdate)', 'FontCache|Windows Font Cache Service', 'wuauserv|Windows Update',
            'ssh-agent|OpenSSH Authentication Agent', 'ollama|Ollama')
}

# MALIGN SAMPLES -- each, from the source an entry was taken from, must be
# matched by its list. The text is the attack's own (names and paths as the
# source prints them; where a source gives no folder the name stands alone).
$script:Malign = @(
    @{ Kind = 'path'; Text = 'C:\Users\dev\AppData\Local\Temp\thinking_robot_log.txt'; Why = 'PROMPTFLUX log (GTIG)' },
    @{ Kind = 'path'; Text = 'C:\Windows\Temp\Netapi64.start'; Why = 'SesameOp marker (Microsoft)' },
    @{ Kind = 'path'; Text = 'C:\Windows\Temp\Netapi64.Exception'; Why = 'SesameOp error log (Microsoft)' },
    @{ Kind = 'path'; Text = 'C:\ProgramData\fontdrivehostServicePackages\drv3060nt10-69s64mmm\fontdrivehost.exe'; Why = 'GTG-30006 implant (Anthropic)' },
    @{ Kind = 'path'; Text = 'C:\Users\dev\AppData\Local\Microsoft\EdgeWebView\msedgeview.dll'; Why = 'MIOU clipper (Apiiro)' },
    @{ Kind = 'proc'; Text = 'fontdrivehost.exe  4242  C:\ProgramData\fontdrivehostServicePackages\drv3060nt10-69s64mmm\fontdrivehost.exe'; Why = 'GTG-30006 implant (Anthropic)' },
    @{ Kind = 'proc'; Text = 'msedgeupdate.exe  4243  '; Why = 'GTG-20006 implant (Anthropic)' },
    @{ Kind = 'proc'; Text = 'msedgeupdate_v3.exe  4244  '; Why = 'GTG-20006 implant (Anthropic)' },
    @{ Kind = 'proc'; Text = 'WUEngine.exe  4245  '; Why = 'GTG-20006 implant (Anthropic)' },
    @{ Kind = 'proc'; Text = 'client_20260507093021_4286d211_x64.exe  4246  '; Why = 'GTG-20006 implant (Anthropic)' },
    @{ Kind = 'task'; Text = '\SECOMS64_AdminTask|'; Why = 'GTG-30006 task (Anthropic)' },
    @{ Kind = 'task'; Text = '\Calc_AdminTask|'; Why = 'GTG-30006 task (Anthropic)' },
    @{ Kind = 'reg';  Text = 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run|Whost|C:\ProgramData\fontdrivehostServicePackages\drv3060nt10-69s64mmm\fontdrivehost.exe'; Why = 'GTG-30006 Run value (Anthropic)' },
    @{ Kind = 'cmd';  Text = '"C:\Windows\System32\wscript.exe" "C:\Users\dev\Downloads\crypted_ScreenRec_webinstall.vbs"'; Why = 'PROMPTFLUX lure (GTIG)' },
    @{ Kind = 'cmd';  Text = '"C:\Windows\System32\wscript.exe" "C:\Users\dev\AppData\Roaming\telegram_listener_v12_2.vbs"'; Why = 'GTG-30006 dropper (Anthropic)' },
    @{ Kind = 'cmd';  Text = 'rundll32.exe "C:\Users\dev\AppData\Local\Microsoft\EdgeWebView\msedgeview.dll",#3'; Why = 'MIOU clipper persistence (Apiiro)' },
    @{ Kind = 'cmd';  Text = 'rundll32.exe C:\Users\dev\AppData\Local\Microsoft\EdgeWebView\msedgeview.dll,#3'; Why = 'MIOU clipper persistence, unquoted' },
    @{ Kind = 'cmd';  Text = 'rundll32.exe msedgeview.dll,#3'; Why = 'MIOU clipper persistence, from its own folder' },
    @{ Kind = 'cmd';  Text = 'powershell.exe -ep bypass -nop -c "iex $d"'; Why = 'short-switch bypass form (kept when "bypass -nop" was removed)' },
    @{ Kind = 'cmd';  Text = 'powershell.exe -ExecutionPolicy Bypass -NoP -C "iex $d"'; Why = 'short -NoP after the full word (kept when "bypass -nop" was removed)' },
    @{ Kind = 'pipe'; Text = 'CrHlp_9f3a1c07'; Why = 'MIOU / Beretta stealer pipe (Apiiro)' },
    # Developer supply chain (2026-12-06).
    @{ Kind = 'path'; Text = 'C:\ProgramData\wt.exe'; Why = 'axios: renamed PowerShell (Datadog, Microsoft)' },
    @{ Kind = 'path'; Text = 'C:\Users\dev\AppData\Local\Temp\6202033.vbs'; Why = 'axios dropper' },
    @{ Kind = 'path'; Text = 'C:\Users\dev\AppData\Local\Temp\6202033.ps1'; Why = 'axios payload' },
    @{ Kind = 'path'; Text = 'C:\ProgramData\NodePackages\protocal.cjs'; Why = 'Mastra implant in its drop folder (Microsoft)' },
    @{ Kind = 'path'; Text = 'C:\Users\dev\AppData\Local\Temp\NitroPromotion.exe'; Why = 'UNC7017 ADAPTAGENT launcher (GTIG)' },
    @{ Kind = 'path'; Text = 'C:\Users\dev\AppData\Local\Nitro Pro\NitroPromotion.exe'; Why = 'UNC7017 ADAPTAGENT launcher (GTIG)' },
    @{ Kind = 'task'; Text = '\NitroRuntime|powershell -Command "Start-Process ''C:\Users\dev\AppData\Local\Temp\NitroPromotion.exe'' -WindowStyle Hidden"'; Why = 'UNC7017 ADAPTAGENT task (GTIG)' },
    @{ Kind = 'cmd';  Text = '"C:\Users\dev\AppData\Local\Radmin\FamItrfc.exe" --runtimechk'; Why = 'UNC7017 AOMEI task action, quoted (GTIG)' },
    @{ Kind = 'path'; Text = 'C:\Users\dev\AppData\Local\NodeJS\sync.js'; Why = 'Miasma drop path (Microsoft)' },
    @{ Kind = 'path'; Text = 'C:\Users\dev\AppData\Local\Temp\tmp.dpkg_14527.lock'; Why = 'ChainDrop lock (Datadog)' },
    @{ Kind = 'path'; Text = 'C:\Users\dev\AppData\Local\Temp\._cloudplatform-single-spa_init.js'; Why = 'dependency-confusion payload (Microsoft)' },
    @{ Kind = 'path'; Text = 'C:\Users\dev\AppData\Local\Temp\._wb-track_init.js'; Why = 'dependency-confusion payload (Microsoft)' },
    @{ Kind = 'path'; Text = 'C:\Users\dev\AppData\Local\Temp\._t-in-one_init.js'; Why = 'dependency-confusion payload (Microsoft)' },
    @{ Kind = 'path'; Text = 'C:\Users\dev\AppData\Local\Radmin\csvc\RuntimeComponent.dll'; Why = 'UNC7017 SHINYROAD (GTIG)' },
    @{ Kind = 'path'; Text = 'C:\ProgramData\Microsoft\DeviceSync\b2\py39\pythonw.exe'; Why = 'SoftwareOK DeviceSync RAT (Microsoft)' },
    @{ Kind = 'path'; Text = 'C:\Temp\winhost.exe'; Why = 'SoftwareOK native backdoor (Microsoft)' },
    @{ Kind = 'path'; Text = 'C:\Users\Public\backgroundTask.exe'; Why = 'SoftwareOK native backdoor (Microsoft)' },
    @{ Kind = 'path'; Text = 'C:\Users\Public\backgroundTaskHost.exe'; Why = 'SoftwareOK file created on disk (Microsoft)' },
    @{ Kind = 'reg';  Text = 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run|MicrosoftUpdate|C:\ProgramData\system.bat'; Why = 'axios / Mastra Run value' },
    @{ Kind = 'reg';  Text = 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run|NvmProtocal|powershell -w h'; Why = 'Mastra Run value (Microsoft)' },
    @{ Kind = 'reg';  Text = 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run|miasma-monitor|node sync.js'; Why = 'Miasma Run value (Microsoft)' },
    @{ Kind = 'reg';  Text = 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run|DeviceSyncUpdate_b2|C:\ProgramData\Microsoft\DeviceSync\b2\py39\pythonw.exe'; Why = 'SoftwareOK Run value (Microsoft)' },
    @{ Kind = 'task'; Text = '\RadminComponentRuntime|C:\Users\dev\AppData\Local\Radmin\FamItrf2.exe --runtimechk'; Why = 'UNC7017 task (GTIG)' },
    @{ Kind = 'task'; Text = '\UPnp\MicrosoftEdge_dcntel|C:\ProgramData\Microsoft\DeviceSync\b2\py39\pythonw.exe py_client_dsv2.py'; Why = 'SoftwareOK task (Microsoft)' },
    @{ Kind = 'cmd';  Text = 'C:\ProgramData\wt.exe -w hidden -ep bypass -file C:\Users\dev\AppData\Local\Temp\6202033.ps1'; Why = 'axios RAT (Microsoft)' },
    @{ Kind = 'cmd';  Text = 'node C:\Users\dev\AppData\Local\NodeJS\sync.js'; Why = 'Miasma (Microsoft)' },
    @{ Kind = 'cmd';  Text = 'node setup_bun.js'; Why = 'Shai-Hulud 2.0 preinstall (Microsoft)' },
    @{ Kind = 'cmd';  Text = 'C:\Users\dev\.bun\bin\bun.exe bun_environment.js'; Why = 'Shai-Hulud 2.0 payload (Microsoft)' },
    @{ Kind = 'cmd';  Text = 'C:\Users\dev\AppData\Local\Radmin\FamItrf2.exe --runtimechk'; Why = 'UNC7017 EaseUS task action (GTIG)' },
    @{ Kind = 'cmd';  Text = 'C:\ProgramData\Microsoft\DeviceSync\b2\py39\python.exe py_client_b2_dll.py'; Why = 'SoftwareOK RAT b2 (Microsoft)' },
    @{ Kind = 'cmd';  Text = 'C:\ProgramData\Microsoft\DeviceSync\b2\py39\pythonw.exe py_client_dsv2.py'; Why = 'SoftwareOK RAT dsv2 (Microsoft)' },
    @{ Kind = 'cmd';  Text = 'C:\Temp\KKKD.PluginHost.exe master#plugin-1009 \\.\pipe\x7f'; Why = 'SoftwareOK plugin worker argument (Microsoft)' },
    @{ Kind = 'cmd';  Text = 'C:\Users\Public\backgroundTask.exe'; Why = 'SoftwareOK native backdoor (Microsoft)' },
    @{ Kind = 'proc'; Text = 'bridle.exe  5100  C:\Users\dev\AppData\Local\Temp\x\bridle.exe'; Why = 'MUT-4831 Vidar (Datadog)' }
)
foreach ($d in @('teams.ms365-live.com', 'm365-owa.com', 'owa-ms365.com', 'ms365-device.com', 'mslivetest.duckdns.org', 'my-invite.org', 'chamber-ua.org',
                 'chathamhouse.eu', 'ukrinform-share.net', 'statistic-ms.live', 'static-ms.live', 'docs-viewer.org', 'wa-connect.eu', 'mygreatmarket.org',
                 'mygreatmarket.com', 'static.cdncounter.net', 'api.stuseamandesilt.org', 'itechx.tel', 'pdfviewer2024.b-cdn.net', 'meridian-protocol.org',
                 'meridiangroup-corp.com', 'projectnightcrawler.dev', 'metricwave.org', 'mgsend.org', 'wa-meeting.com', 'russianearabroad.com',
                 'russianearabroad.org', 'russianearabroad.net', 'updatebeacon.duckdns.org', 'esvfecawvjmchjslqyemho2fiduc59wzn.oast.fun',
                 'emailsecure.email', 'mozilla.ws', 'signin-1psswoord.com', 'on-pssword.com', 'ari-chain.com', 'arichain.network', 'bitmart-mystery.com',
                 'defi-claim.xyz', 'service-infos.info')) {
    $script:Malign += @{ Kind = 'dns'; Text = $d; Why = 'Anthropic threat report, September 2026' }
}
foreach ($d in @('api.failproxy.space', 'api.nailproxy.space', 'spellmarketplace.club')) { $script:Malign += @{ Kind = 'dns'; Text = $d; Why = 'MIOU (Apiiro)' } }
foreach ($d in @('sfrclak.com', 'teams.onweblive.org', 'maskasd.com', 'awqhnjewqjkl.icu',
                 'testnet.archival.chain.grpc-web.injective.network', 'oob.moika.tech', 'aab.sportsontheweb.net', 'www.litellm.dev',
                 'promotion.storage-data.com', 'aomei.storage-data.com', 'mail.c1a2.top', 'cloudfronts.top', 'nv.d.khabeir.com', 'gra.khabeir.com', 'a.t.rizbegadget.shop',
                 'p.x.rizbegadget.shop', 'cvt.technicalprorj.xyz', 'gor.technicalprorj.xyz', 'gz.technicalprorj.xyz', 'ftp.nadimgadget.shop',
                 'gra.nadimgadget.shop', 'iu.server24x.com', 'stg.server24x.com', 't.y.server24x.com', 'stg.server24.com', 'stg.mistonecorp.net',
                 'eed964e7-461c-4428-9c46-808d77ede57c-00-26f8c6izoatcc.worf.replit.dev')) { $script:Malign += @{ Kind = 'dns'; Text = $d; Why = 'developer supply chain (2026-12-06)' } }
foreach ($d in @('npm-cache.com', 'pypi-get.com', 'js-mirror.com')) { $script:Malign += @{ Kind = 'dns'; Text = $d; Why = 'ChainDrop (Microsoft)' } }
# A CNAME line carries the C2 too: 18f reads it.
$script:Malign += @{ Kind = 'dns'; Text = 'cdn-assets.example.net|api.failproxy.space'; Why = 'MIOU C2 reached through a CNAME' }

# Hashes are matched by equality, so there is no twin to hold them against;
# each must be well-formed and unique, the new ones present, and the
# quarantined ones absent.
$script:NewHashes = @('eb0687daed29f3651c61b0a2aa4a0cdcf2049a1ebae2e15e2dd9326471d318a1', '766c356d6a4b00078a0293460c5967764fcd788da8c1cd1df708695f3a15b777',
                      'f8f5e0440c57c7deffd75ca33e2511867039796aa803e7ef847396a379188a7d', 'e24fe0dd0bf8d3943d9c4282f172746af6b0787539b371e6626bdb86605ccd70',
                      'be99857449d2856dd5a84e21c8a3d5e0e01456adb44062ddec5a6b4970d8d42c', '918fa52ae45ed60ba7cc8bdc99c3cbe9ab92e0375ec31fc05d0d4513be11c593',
                      'b6abbfece488080e23f5498ecf006ec02de9fa98b74ce3c385c53a0696ec0e0c',
                      # Developer supply chain (2026-12-06), copied by script from the sources.
                      '617b67a8e1210e4fc87c92d1d1da45a2f311c08d26e89b12307cf583c900d101',
                      'ed8560c1ac7ceb6983ba995124d5917dc1a00288912387a6389296637d5f815c',
                      '50eae63d3e24be9ca8803f4b5a0408aef97ee3fab7af018d8c2dde7c359edd65',
                      '1d1bf5e8c1539d2f05b1429235b8f4990f87036774be95157b315a7803dd5526',
                      '11e576df44e9c9eef72b9f5b699291bcdb200a19130778ec231e5b0987b913ad',
                      '9a58e8f49edf5644e5728f74cf36f560d3d486fa51db4db69d927963c7aca450',
                      'b360b6db0c2b668317edc1504a7c39ef047f0d925c8f113b521f6724c157ae21',
                      '8fbaa74b27dc1e89abfc694e834378746f0ad37a688098c5f8f511410157c8b8',
                      '5837bc26a73cfb46ffd466cf889f03ce2f6a48f1f3fd42ec8be22189d51cab1e',
                      '14b31918075e6130b9123158743db0a81e2d7bfcf6d39731ee7d9200a98cd591',
                      '8c8090aca8ddb1cf968d2b810457e0cfce97c03cd721f70d2eca7f37f2681fc4',
                      '7b252be444dee2fb2a57043a823dc5b5e1fae970aea91ee2c8339aa70329969d',
                      'f953ede39cdbb0bf2375925ac920be8854d80c8d3aae1cafb1fa58d185731d6e',
                      '434b67dd403c74752b336fbb4fc94ee3a6fb615168e3fd31baea71d1a356ecd8',
                      '8ac6901a941788ab9675a9ec9bebdbc00074cb76f19a7d84c2e1b0ddbcee4f48',
                      'cf9e2433540d0b8ae8c9f4c9d5f11770343d413c1cfb201c5edae7155f88585a',
                      'd1a2cf8882c254156848f4a12b6c6837a3cf0e460f876c6f8b00d32a1560640a',
                      '7afa1e77c115eaa7798237039fde67c8a69686e7d9a4034a8df54aff2d1a126d',
                      '1b7b7947527a05f0fae268b16894440549c2dd512d421a06960e27b5fb1d5fa0',
                      'c41bd9eefd7a63fa329b24144a3483abac012ebc11bd5606b6c8295251d46422',
                      '551e5744b24019f016f9ee8dd3a2c00429da587b20321abaef55c18c0a655a5d',
                      '7524fcf3ffc44fc2e9a53af761c2a308edac31d02df3dfb1a4b57504243aec48',
                      'b45ba4a1d9a25116b94e95ef48d63fffda7d77bd358d17d74c7575ce39986b84',
                      'ee782d990bdeb1d8dd12ad36f1202f8810c63be92a56ad382ba8f117a5c05be3',
                      'c12651f2988bb5e05afd1f4b1e6bce618111a4703f1aadc006bfacc6ac7e1d90',
                      'f96cab94d9f0e0000dfef8b9fce16bcefd23679443cc8ba8f7811a55ea5799ec',
                      '8c172c421129bda890b504e89d1bb72af477be9896b22a576920c050442b4a04',
                      '5b43284e48edee4acbab49bc5a68eb21d3a369a058d859689b6a5dd2042a5e2a',
                      'bdbbe28cde3dee061536e524bc2a14316015db0c958cad83023790d32a4f8d99',
                      '393d2f9f05affa88aaa19f29f041d28fe5c3e1fc2fd84c76d1e2f1aa6da74a83',
                      'ff4ec1cca4746e33d1205ed434e1e2ac9cee71fec477b032f56d3bde577626d2',
                      '1e94b4d50d9d10e20b509d4606c7ca0b35d35c6d7f0bf24242c4050c238e054d',
                      'b64997b57f3b9459fef2ba8d5ab5826a72b1532937c8f9104d63c9f5d5266924',
                      '288ec3ce9379e2f29f246d2fb1286bdf95c4dade99d6b037ead18db35b2a859c',
                      'be30ca3f9298487611dd1d689d963665d8a74e494ad22006b6257518acf8ca44',
                      '7b4d5c4ab6db6ccdd0a0ad40d4177c85e7c1daa7c58b691303ff9608e8397b6c',
                      'efff67d3ac9fc5f70710c3d915f58c1e9a35ad86a3bc9f716ba72533f13ee1a1',
                      '4b2097d8cbec7d29068111628a7689941c047fcf5478ab0796b9638979c2a535',
                      'aa49d14ddd6c0c24febab8dce52ce3835eb1c9280738978da70b1eae0d718925',
                      '9247039186ec01688d19be3ade8e18fa086301145b7c00cc24465147764c63b8',
                      '5c4c6ef3aed460f7ea15025bc160768e00c988747b943c99faf9f09b73f86e18',
                      'b3ce55c72f4e23252235f9698bd6078880ceaca310ba16ee859a5a2d6cc39a92')
# 18h rows a clean CI runner was MEASURED to carry. On such a machine the
# audit still raises the row (an 18h WARNING, "Registry IOC match"); -Live
# names the hit instead of failing on it. Each entry says what was measured.
$script:MeasuredCleanStates = @{
    'HKLM\SYSTEM\CurrentControlSet\Control\Lsa|RunAsPPL|0' = 'one GitHub windows-latest runner carried an explicit RunAsPPL=0 (helpers job of 7a9eb1f, 2026-12-05); the runner of e94f072 did not'
}
# Quarantined 2026-12-05: untraceable and look typed (see ioc_hashes.txt).
$script:Quarantined = @('3a081fce120a4f9b0c7c1f54c5f0e4af3b0b5d7e9c6a2d8f1b3e5a7c9d0f2e4b', '0cae1fb0c3b3c34e6d10a87c4fcb69b31d7ff8a2d5e4c6b8a0f2e4d6c8b0a2e4')

function Invoke-Match {
    param([string]$Cmp, [string]$Entry, [string]$Text, [string]$Kind)
    if ($Kind -eq 'task') {
        $parts = @([string]$Text -split '\|', 2)
        return ((Test-Escaped $Entry $parts[0]) -or ($parts.Count -gt 1 -and (Test-Escaped $Entry $parts[1])))
    }
    if ($Kind -eq 'svc') {
        $parts = @([string]$Text -split '\|', 2)
        return ((Test-Regex $Entry $parts[0]) -or ($parts.Count -gt 1 -and (Test-Regex $Entry $parts[1])))
    }
    if ($Kind -eq 'path') { return (Test-PathEntry -Entry $Entry -Text $Text) }
    return (& $Cmp $Entry $Text)
}

# Returns the failures (strings); empty is a pass.
function Test-Lists {
    param([string]$Dir, [hashtable]$Benign, [object[]]$Malign)
    $fails = New-Object System.Collections.Generic.List[string]
    foreach ($c in $script:Checks) {
        $entries = @(Get-ListEntries (Join-Path $Dir $c.List) -Raw:$c.Raw)
        if ($entries.Count -eq 0) { $fails.Add("$($c.List) holds no entries"); continue }
        if ($c.Cmp -eq 'Test-Regex') {
            foreach ($e in $entries) { if (-not (Test-RegexValid $e)) { $fails.Add("[$($c.S)] $($c.List) entry '$e' is not a valid regex: the bat skips it without a word, so it can never match") } }
        }
        if ($c.Kind -eq 'path') {
            foreach ($e in $entries) { if ((Expand-FakePath $e) -match '%[^%\\]+%') { $fails.Add("[$($c.S)] $($c.List) entry '$e' names a variable this test does not know: teach `$script:FakeEnv, or the entry is dead") } }
        }
        foreach ($b in @($Benign[$c.Kind])) {
            foreach ($line in (Get-SampleLines -Kind $c.Kind -Text $b)) {
                foreach ($e in $entries) {
                    if (Invoke-Match -Cmp $c.Cmp -Entry $e -Text $line -Kind $c.Kind) { $fails.Add("[$($c.S)] $($c.List) entry '$e' matches a benign twin: $line") }
                }
            }
        }
        foreach ($m in @($Malign | Where-Object { $_.Kind -eq $c.Kind })) {
            $lines = @(Get-SampleLines -Kind $c.Kind -Text $m.Text)
            $hit = @($entries | Where-Object { $e = $_; @($lines | Where-Object { Invoke-Match -Cmp $c.Cmp -Entry $e -Text $_ -Kind $c.Kind }).Count }).Count
            if ($hit -eq 0) { $fails.Add("[$($c.S)] no $($c.List) entry matches the attack sample '$($m.Text)' ($($m.Why))") }
        }
    }
    $rows = Get-ListEntries (Join-Path $Dir 'ioc_hashes.txt')
    $hs = @($rows | ForEach-Object { ([string]$_).Split('|')[0].Trim().ToLowerInvariant() })
    foreach ($r in $rows) { if (([string]$r).Split('|')[0].Trim() -notmatch '^[0-9a-fA-F]{64}$') { $fails.Add("ioc_hashes.txt row is not a SHA-256: $r") } }
    foreach ($g in @($hs | Group-Object | Where-Object { $_.Count -gt 1 })) { $fails.Add("ioc_hashes.txt holds $($g.Name) $($g.Count) times") }
    foreach ($h in $script:NewHashes) { if ($hs -notcontains $h) { $fails.Add("ioc_hashes.txt lost $h") } }
    foreach ($h in $script:Quarantined) { if ($hs -contains $h) { $fails.Add("ioc_hashes.txt holds the quarantined value $h as a live row") } }
    return @($fails.ToArray())
}

if ($SelfTest) {
    $script:bad = 0; $script:ran = 0
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("dz_twins_{0}" -f $PID)
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    # Each case: fresh copies of the lists, one change, and the failure it must cause.
    function Invoke-Weakened {
        param([string]$Name, [string]$List, [string]$Add = '', [string]$Remove = '', [string]$Expect)
        Remove-Item -Path (Join-Path $tmp 'ioc_*.txt') -Force -ErrorAction SilentlyContinue
        Copy-Item -Path (Join-Path $ListDir 'ioc_*.txt') -Destination $tmp
        $p = Join-Path $tmp $List
        if ($Remove) { Set-Content -LiteralPath $p -Value @(Get-Content -LiteralPath $p | Where-Object { $_.Trim() -ne $Remove }) }
        if ($Add) { Add-Content -LiteralPath $p -Value $Add }
        $f = @(Test-Lists -Dir $tmp -Benign $script:Benign -Malign $script:Malign)
        $script:ran++
        if (@($f | Where-Object { $_ -match $Expect }).Count) { Write-Output "[OK]   $Name" }
        else { Write-Output "[FAIL] $Name -- the test did not fail as it must ($($f.Count) other failure(s))"; $script:bad++ }
    }
    try {
        Copy-Item -Path (Join-Path $ListDir 'ioc_*.txt') -Destination $tmp
        $f = @(Test-Lists -Dir $tmp -Benign $script:Benign -Malign $script:Malign)
        if ($f.Count) { Write-Output "[FAIL] the shipped lists do not pass on a copy: $($f[0])"; $script:bad++ } else { Write-Output '[OK]   the shipped lists pass on a copy' }
        # One weakening per check: an entry that names something benign.
        Invoke-Weakened '18a: a process entry naming Ollama fails' 'ioc_processes.txt' -Add 'ollama' -Expect "entry 'ollama' matches a benign twin"
        Invoke-Weakened '18b: a pipe entry naming Chromium''s mojo pipes fails' 'ioc_named_pipes.txt' -Add '^mojo\.' -Expect "entry '\^mojo\\\.' matches a benign twin"
        Invoke-Weakened '18c: a service entry naming the Ollama service fails' 'ioc_services.txt' -Add '^ollama$' -Expect "entry '\^ollama\$' matches a benign twin"
        Invoke-Weakened '18d: a path entry that is a folder an agent keeps fails' 'ioc_file_paths.txt' -Add '%USERPROFILE%\.claude' -Expect "entry '%USERPROFILE%\\\.claude' matches a benign twin"
        Invoke-Weakened '18d: a path entry naming the per-user WebView2 folder fails' 'ioc_file_paths.txt' -Add '%LOCALAPPDATA%\Microsoft\EdgeWebView' -Expect "EdgeWebView' matches a benign twin"
        Invoke-Weakened '18e: a task entry naming Ollama''s updater fails' 'ioc_scheduled_tasks.txt' -Add 'OllamaUpdate' -Expect "entry 'OllamaUpdate' matches a benign twin"
        Invoke-Weakened '18f: a domain entry naming Anthropic''s API fails' 'ioc_domains.txt' -Add 'anthropic.com' -Expect "entry 'anthropic.com' matches a benign twin"
        Invoke-Weakened '18f: an entry found only in a CNAME line fails (18f reads every ipconfig line)' 'ioc_domains.txt' -Add 'map.fastly.net' -Expect "entry 'map.fastly.net' matches a benign twin: +CNAME Record"
        Invoke-Weakened '18f: an entry matching ipconfig''s own labels fails' 'ioc_domains.txt' -Add 'record name' -Expect "entry 'record name' matches a benign twin"
        Invoke-Weakened '18g: an entry matching a developer''s own agent command line fails' 'ioc_lolbins.txt' -Add 'dangerously-skip-permissions' -Expect "entry 'dangerously-skip-permissions' matches a benign twin"
        Invoke-Weakened '18g: the old "bypass -nop" entry fails on the full-word order' 'ioc_lolbins.txt' -Add 'bypass -nop' -Expect "entry 'bypass -nop' matches a benign twin: powershell\.exe +[0-9]+ +powershell\.exe -ExecutionPolicy Bypass -NoProfile"
        Invoke-Weakened '18g: an entry matching only the process name part of the line fails' 'ioc_lolbins.txt' -Add 'msedgewebview2.exe  4242' -Expect "entry 'msedgewebview2\.exe  4242' matches a benign twin"
        Invoke-Weakened '18h: a registry entry naming Ollama''s Run value fails' 'ioc_registry.txt' -Add 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run|Ollama' -Expect "\|Ollama' matches a benign twin"
        # A new entry removed, an entry cut short, a dead entry, a quarantined row back.
        Invoke-Weakened 'a new entry removed fails' 'ioc_processes.txt' -Remove 'fontdrivehost' -Expect 'no ioc_processes\.txt entry matches the attack sample .fontdrivehost\.exe'
        Invoke-Weakened 'the MIOU pipe entry removed fails' 'ioc_named_pipes.txt' -Remove '^CrHlp_[0-9a-fA-F]+$' -Expect 'no ioc_named_pipes\.txt entry matches the attack sample .CrHlp_'
        Invoke-Weakened 'the short-switch bypass entry removed fails' 'ioc_lolbins.txt' -Remove 'bypass -nop -' -Expect 'no ioc_lolbins\.txt entry matches the attack sample .powershell\.exe -ep bypass'
        Invoke-Weakened '18g: "-ep bypass -nop" fails on an agent hook started with -ep Bypass -NoProfile' 'ioc_lolbins.txt' -Add '-ep bypass -nop' -Expect "entry '-ep bypass -nop' matches a benign twin: powershell\.exe +[0-9]+ +powershell\.exe -ep Bypass -NoProfile"
        Invoke-Weakened '18g: an entry that is only a rundll32 ordinal call fails on Windows'' own shell32 call' 'ioc_lolbins.txt' -Add '",#4' -Expect 'entry ''",#4'' matches a benign twin'
        Invoke-Weakened '18h: a RunAsPPL row that names LSA protection ON fails' 'ioc_registry.txt' -Add 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa|RunAsPPL|1' -Expect "RunAsPPL\|1' matches a benign twin"
        Invoke-Weakened '18h: a value entry whose key ends in a backslash still matches' 'ioc_registry.txt' -Add 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\|Shell' -Expect "Winlogon\\\|Shell' matches a benign twin"
        Invoke-Weakened '18h: a key-only entry above a key every PC has fails' 'ioc_registry.txt' -Add 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion|' -Expect "CurrentVersion\|' matches a benign twin: HKLM.+Winlogon"
        Invoke-Weakened 'an invalid regex in a pipe or service list fails' 'ioc_named_pipes.txt' -Add 'evil_[unclosed' -Expect "entry 'evil_\[unclosed' is not a valid regex"
        Invoke-Weakened 'a path entry naming an unknown variable fails' 'ioc_file_paths.txt' -Add '%NOSUCHVAR%\x.exe' -Expect 'names a variable this test does not know'
        Invoke-Weakened '18d: a path entry naming Windows Terminal''s own wt.exe fails' 'ioc_file_paths.txt' -Add '%LOCALAPPDATA%\Microsoft\WindowsApps\wt.exe' -Expect "WindowsApps\\wt\.exe' matches a benign twin"
        Invoke-Weakened '18g: an entry naming Windows'' own backgroundTaskHost fails' 'ioc_lolbins.txt' -Add 'backgroundTaskHost.exe' -Expect "entry 'backgroundTaskHost\.exe' matches a benign twin"
        Invoke-Weakened '18g: the Miasma entry without its user-folder anchor fails' 'ioc_lolbins.txt' -Add '\sync.js' -Expect "entry '\\sync\.js' matches a benign twin"
        Invoke-Weakened '18f: the bare litellm.dev fails on a company''s own gateway name' 'ioc_domains.txt' -Add 'litellm.dev' -Expect "entry 'litellm\.dev' matches a benign twin"
        Invoke-Weakened '18g: an entry for anything run from ProgramData fails on Defender' 'ioc_lolbins.txt' -Add '\ProgramData\' -Expect "ProgramData\\' matches a benign twin: MsMpEng"
        Invoke-Weakened '18f: the tampered vendor origin (update.easeus.com) fails' 'ioc_domains.txt' -Add 'update.easeus.com' -Expect "entry 'update\.easeus\.com' matches a benign twin"
        Invoke-Weakened '18e: an entry naming Windows'' own UPnP task folder fails' 'ioc_scheduled_tasks.txt' -Add '\UPnP\' -Expect "UPnP\\' matches a benign twin"
        Invoke-Weakened 'a supply-chain hash removed fails' 'ioc_hashes.txt' -Remove '617b67a8e1210e4fc87c92d1d1da45a2f311c08d26e89b12307cf583c900d101|axios_WAVESHAPER_Win|Microsoft' -Expect 'ioc_hashes\.txt lost 617b67a8e1210e4fc87c92d1d1da45a2f311c08d26e89b12307cf583c900d101'
        Invoke-Weakened 'a quarantined hash put back fails' 'ioc_hashes.txt' -Add '3a081fce120a4f9b0c7c1f54c5f0e4af3b0b5d7e9c6a2d8f1b3e5a7c9d0f2e4b|AppleJeus|Mandiant' -Expect 'holds the quarantined value 3a081fce'
        # Every excused row must be a row of the list, as written.
        $script:ran++
        $regRows = @(Get-ListEntries (Join-Path $ListDir 'ioc_registry.txt'))
        $stale = @($script:MeasuredCleanStates.Keys | Where-Object { $regRows -notcontains $_ })
        if ($stale.Count -eq 0 -and $script:MeasuredCleanStates.Count -le 3) { Write-Output "[OK]   every measured clean-machine state names a row of ioc_registry.txt, and there are few ($($script:MeasuredCleanStates.Count))" }
        elseif ($stale.Count) { Write-Output "[FAIL] measured clean-machine state(s) not in ioc_registry.txt as written: $($stale -join '; ')"; $script:bad++ }
        else { Write-Output "[FAIL] $($script:MeasuredCleanStates.Count) measured clean-machine states: more than 3 is a list of exceptions, not of measurements"; $script:bad++ }
        # The comparisons themselves.
        $script:ran++
        if ((Test-Substring 'MSEDGEUPDATE' 'x msedgeupdate.exe') -and -not (Test-Substring 'msedgeupdate' 'MicrosoftEdgeUpdate.exe') -and (Test-Escaped 'a.b' 'a.b') -and -not (Test-Escaped 'a.b' 'axb') -and
            (Test-RegistryEntry 'HKLM\K|V|0' 'hklm\k|v|0') -and -not (Test-RegistryEntry 'HKLM\K|V|0' 'HKLM\K|V|1') -and (Test-PathEntry '%PROGRAMDATA%\x' 'C:\ProgramData\x\y.exe') -and -not (Test-PathEntry '%PROGRAMDATA%\x' 'C:\ProgramData\xy.exe') -and
            (Test-Regex 'a ' 'xa y') -and -not (Test-Regex 'a ' 'xay') -and (@(Get-SampleLines -Kind 'cmd' -Text '"C:\p q\x.exe" -a')[0] -ceq 'x.exe  4242  "C:\p q\x.exe" -a') -and
            (@(Get-SampleLines -Kind 'dns' -Text 'a.example').Count -eq 9) -and (@(Get-SampleLines -Kind 'dns' -Text 'a.example')[2] -ceq '    ----------------------------------------') -and
            (Test-RegistryEntry 'HKCU\K|' 'HKCU\K\Sub|V|1') -and -not (Test-RegistryEntry 'HKCU\K|' 'HKCU\Kx|V|1') -and (Test-RegistryEntry 'HKCU\K|V|a|b' 'HKCU\K|V|a')) {
            Write-Output '[OK]   each comparison means what its Section 18 check means (a 18b/18c entry keeps its spaces; a DNS record is 9 separate lines; a key-only 18h entry is hit from under it)'
        } else { Write-Output '[FAIL] a comparison does not mean what its check means'; $script:bad++ }
    } finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    if ($script:bad) { Write-Output "[FAIL] ioc_list_twins self-test: $($script:bad) of $($script:ran) case(s)"; exit 1 }
    Write-Output "[OK] ioc_list_twins self-test: all $($script:ran) cases -- the test fails in each of the eight checks, on a lost entry, an invalid regex, an unknown variable and a quarantined hash."
    exit 0
}

# -LiveOnly (CI's controls): the live pass alone; the twin pass is the same
# for every control and is run once, without it.
$fails = @()
$nb = 0; foreach ($k in $script:Benign.Keys) { $nb += @($script:Benign[$k]).Count }
if (-not $LiveOnly) { $fails = @(Test-Lists -Dir $ListDir -Benign $script:Benign -Malign $script:Malign) }
if ($LiveOnly) { Write-Output '[INFO] -LiveOnly: the twin pass is not run here.' }
elseif ($fails.Count) { foreach ($x in $fails) { Write-Output "[FAIL] $x" } }
else { Write-Output ("[OK] ioc_list_twins: no entry of the {0} lists matches any of {1} benign twins, every new entry matches its attack sample ({2}), and the hash list is well-formed." -f $script:Checks.Count, $nb, $script:Malign.Count) }

if ($Live -or $LiveOnly) {
    # This machine, measured, held against every list -- read the way Section
    # 18 reads it. A source that cannot be read fails: a check that saw nothing
    # has proved nothing.
    # Not $live: PowerShell names ignore case, so that IS the -Live switch,
    # and a list assigned to it throws on Windows PowerShell 5.1 and pwsh.
    $liveFails = New-Object System.Collections.Generic.List[string]
    $m = @{ proc = @(); cmd = @(); dns = @(); task = @(); svc = @(); pipe = @() }
    $cmdNonEmpty = 0
    try {
        $ps = @(Get-CimInstance Win32_Process -ErrorAction Stop)
        $m.proc = @($ps | ForEach-Object { ('{0}  {1}  {2}' -f $_.Name, $_.ProcessId, $_.ExecutablePath) -replace '[\r\n]+', ' ' })
        $m.cmd = @($ps | ForEach-Object { ('{0}  {1}  {2}' -f $_.Name, $_.ProcessId, $_.CommandLine) -replace '[\r\n]+', ' ' })
        $cmdNonEmpty = @($ps | Where-Object { ([string]$_.CommandLine).Trim() }).Count
    } catch { $liveFails.Add("processes could not be listed: $($_.Exception.Message)") }
    $dnsRecords = 0
    try {
        $out = @(& ipconfig.exe /displaydns 2>$null)
        if ($LASTEXITCODE -ne 0) { throw "ipconfig /displaydns exited $LASTEXITCODE" }
        $m.dns = @($out | ForEach-Object { [string]$_ } | Where-Object { $_.Trim() })
        $dnsRecords = @($m.dns | Where-Object { $_ -match '^\s*-{10,}\s*$' }).Count
    } catch { $liveFails.Add("the DNS cache could not be read: $($_.Exception.Message)") }
    try { $m.task = @(Get-ScheduledTask -ErrorAction Stop | ForEach-Object { (([string]$_.TaskPath).TrimEnd('\') + '\' + [string]$_.TaskName) + '|' + (@($_.Actions | ForEach-Object { ([string]$_.Execute + ' ' + [string]$_.Arguments).Trim() }) -join '; ') }) } catch { $liveFails.Add("scheduled tasks could not be listed: $($_.Exception.Message)") }
    try { $m.svc = @(Get-CimInstance Win32_Service -ErrorAction Stop | ForEach-Object { [string]$_.Name + '|' + [string]$_.DisplayName }) } catch { $liveFails.Add("services could not be listed: $($_.Exception.Message)") }
    try { $m.pipe = @(Get-ChildItem -LiteralPath '\\.\pipe\' -ErrorAction Stop | ForEach-Object { [string]$_.Name }) } catch { $liveFails.Add("named pipes could not be listed: $($_.Exception.Message)") }
    # 18h, asked of this machine's registry exactly as the bat asks it.
    $regAsked = 0; $regAbsent = 0
    $cleanHits = New-Object System.Collections.Generic.List[string]
    foreach ($line in (Get-ListEntries (Join-Path $ListDir 'ioc_registry.txt'))) {
        $parts = $line.Split('|'); $keyPath = $parts[0].Trim()
        $valName = if ($parts.Count -gt 1) { $parts[1].Trim() } else { $null }
        $badVal = if ($parts.Count -gt 2) { $parts[2].Trim() } else { $null }
        if ($keyPath -notmatch '^(HKLM|HKCU)\\') { $liveFails.Add("18h entry '$line' does not start HKLM\ or HKCU\"); continue }
        $psPath = $keyPath -replace '^HKLM\\', 'HKLM:\' -replace '^HKCU\\', 'HKCU:\'
        $regAsked++
        $k = $null
        try { $k = Get-Item -LiteralPath $psPath -ErrorAction Stop }
        catch [System.Management.Automation.ItemNotFoundException] { $regAbsent++; continue }
        catch { $liveFails.Add("18h entry '$line' could not be read: $($_.Exception.GetType().Name)"); continue }
        try {
            if ($valName) {
                if (@($k.GetValueNames()) -contains $valName) {
                    $cur = [string]$k.GetValue($valName)
                    if (-not $badVal -or $cur -eq $badVal) {
                        if ($script:MeasuredCleanStates.ContainsKey($line)) { $cleanHits.Add("MEASURED-CLEAN [18h] ioc_registry.txt entry '$line' is set on this machine: $keyPath\$valName = $cur. The audit raises it here as an 18h WARNING (Registry IOC match); a clean runner was measured to carry it: $($script:MeasuredCleanStates[$line]) -- docs/design/backlog.md") }
                        else { $liveFails.Add("LIVE [18h] ioc_registry.txt entry '$line' matches this clean machine: $keyPath\$valName = $cur") }
                    }
                }
            } else {
                $n = $k.ValueCount + $k.SubKeyCount
                if ($n -gt 0) { $liveFails.Add("LIVE [18h] ioc_registry.txt entry '$line' matches this clean machine: $keyPath [EXISTS, $n entr(ies)]") }
            }
        } catch { $liveFails.Add("18h entry '$line' could not be read: $($_.Exception.GetType().Name)") }
    }
    foreach ($x in $cleanHits) { Write-Output "[INFO] $x" }
    Write-Output ("MEASURED: {0} processes ({1} with a command line), {2} DNS cache records ({3} ipconfig lines), {4} scheduled tasks, {5} services, {6} named pipes, {7} registry entries asked ({8} keys absent, {9} measured clean-machine state(s) set)" -f $m.proc.Count, $cmdNonEmpty, $dnsRecords, $m.dns.Count, $m.task.Count, $m.svc.Count, $m.pipe.Count, $regAsked, $regAbsent, $cleanHits.Count)
    if ($m.proc.Count -lt 20 -or $cmdNonEmpty -lt 20 -or $m.task.Count -lt 20 -or $m.svc.Count -lt 20 -or $m.pipe.Count -lt 5) { $liveFails.Add('the machine read too little to be evidence (fewer than 20 processes, command lines, tasks or services, or 5 pipes)') }
    if ($dnsRecords -lt 1) { $liveFails.Add('the DNS cache held no record, so the domains were held against nothing') }
    foreach ($c in $script:Checks) {
        if ($c.Kind -eq 'path' -or $c.Kind -eq 'reg') { continue }
        foreach ($e in (Get-ListEntries (Join-Path $ListDir $c.List) -Raw:$c.Raw)) {
            foreach ($t in @($m[$c.Kind])) {
                if (Invoke-Match -Cmp $c.Cmp -Entry $e -Text $t -Kind $c.Kind) { $liveFails.Add("LIVE [$($c.S)] $($c.List) entry '$e' matches this clean machine: $t") }
            }
        }
    }
    # 18d: the entries, expanded by this machine, must not exist here. Only
    # "not found" is absence; any other answer is a path not checked.
    foreach ($e in (Get-ListEntries (Join-Path $ListDir 'ioc_file_paths.txt'))) {
        $x = [Environment]::ExpandEnvironmentVariables($e)
        try { $null = [IO.File]::GetAttributes($x); $liveFails.Add("LIVE [18d] ioc_file_paths.txt entry '$e' exists on this clean machine: $x") }
        catch {
            $ex = $_.Exception; if ($ex.InnerException) { $ex = $ex.InnerException }
            if (-not ($ex -is [System.IO.FileNotFoundException] -or $ex -is [System.IO.DirectoryNotFoundException])) { $liveFails.Add("18d entry '$e' could not be checked ($x): $($ex.GetType().Name)") }
        }
    }
    $also = if ($cleanHits.Count) { "; $($cleanHits.Count) measured clean-machine state(s) set, named above, which the audit raises here" } else { '' }
    if ($liveFails.Count -eq 0) { Write-Output ("[OK] ioc_list_twins -Live: no list entry matches this machine's processes, command lines, DNS cache, tasks, services, pipes, registry or files" + $also + '.') }
    else { foreach ($x in $liveFails) { Write-Output "[FAIL] $x" }; $fails += @($liveFails.ToArray()) }
}
if ($fails.Count) { exit 1 }
exit 0
