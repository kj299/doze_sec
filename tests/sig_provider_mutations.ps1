# sig_provider_mutations.ps1 -- each rule of tools\sig_provider_check.ps1
# listed here, weakened by itself, must FAIL that tool's own self-test.
#
# WHY: its first form passed 84 cases and read [OK] for four changed signature
# judges (a decoy value, a list of two strings, a step it did not know, a
# borrowed function). The review that found them also weakened fourteen rules
# and ten copies still passed. A test that passes without its rule tests
# nothing.
#
# Each entry replaces ONE exact piece of the tool's source with a weaker one
# and runs the copy's -SelfTest, which must exit non-zero with a [FAIL]. An
# entry whose text is not in the tool exactly once fails too: whoever rewrites
# a rule rewrites its mutation.
#   X comparing text   R reading the registry   D naming and placing a DLL
#   G entries Windows has   A entries that were added   T the altered file
#   V the verdict   P opening a path
#
# -Canary adds a change that weakens nothing; the run must report it as a
# survivor and exit 1. lint.yml runs that and -AnchorsOnly on every push, and
# the full set when the tool or this file changed.
#
# Reads the tool, writes only under the temp folder, runs the copies'
# self-tests (pure: a pretend registry and disk). 5.1 and pwsh. About five
# seconds of one processor per entry.
[CmdletBinding()]
param(
    [switch]$Canary,
    [string[]]$Only = @(),
    [int]$Throttle = 0,
    [switch]$AnchorsOnly
)
$ErrorActionPreference = 'Stop'
$tool = Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'tools') 'sig_provider_check.ps1'
$src = ([IO.File]::ReadAllText($tool)) -replace "`r`n", "`n"
$exe = (Get-Process -Id $PID).Path
if ($Throttle -lt 1) { $Throttle = [Math]::Max(1, [Math]::Min(4, [Environment]::ProcessorCount)) }

$Mutations = @(
    @{ Id = 'X01'; What = 'text is compared by language rules'
       Old = 'return [string]::Equals($A, $B, [StringComparison]::Ordinal)'
       New = 'return [string]::Equals($A, $B, ''InvariantCulture'')' },
    @{ Id = 'X02'; What = 'case is ignored in every comparison'
       Old = 'return [string]::Equals($A, $B, [StringComparison]::Ordinal)'
       New = 'return [string]::Equals($A, $B, ''OrdinalIgnoreCase'')' },
    @{ Id = 'X03'; What = 'lower case by language rules'
       Old = '    if ($s -cmatch ''\A[\x20-\x7E]*\z'') { return $s.ToLowerInvariant() }
'
       New = '    return $s.ToLowerInvariant()
' },
    @{ Id = 'X04'; What = 'text with a foreign letter keeps its capitals'
       Old = 'if ([int]$c -ge 65 -and [int]$c -le 90)'
       New = 'if ($false)' },
    @{ Id = 'X05'; What = 'a foreign letter is printed as it is'
       Old = '[void]$sb.Append((''<U+{0:X4}>'' -f [int]$c))'
       New = '[void]$sb.Append($c)' },
    @{ Id = 'R01'; What = 'the decoy Dll stands in for $DLL'
       Old = '$dllName = $(if ($trust) { ''$dll'' } else { ''dll'' })'
       New = '$dllName = ''dll''' },
    @{ Id = 'R02'; What = 'the decoy $Function is read as the function'
       Old = 'elseif ($trust) { @(''$function'') }'
       New = 'elseif ($trust) { @(''$function'') } elseif ($Vals.ContainsKey(''$Function'')) { @(''$function'') }' },
    @{ Id = 'R04'; What = 'a key with only the other familys names is skipped'
       Old = '''callbackallocfunction'', ''callbackfreefunction'')) { $touch = $true }'
       New = '''callbackallocfunction'', ''callbackfreefunction'')) { }' },
    @{ Id = 'R05'; What = 'any value that holds several strings is a list'
       Old = 'List = $isList; Extra'
       New = 'List = (@($dlls).Count -gt 1 -or $isList); Extra' },
    @{ Id = 'R06'; What = 'the kind of a DLL value is not asked'
       Old = 'if (-not $fits) { [void]$extra.Add('
       New = 'if ($false) { [void]$extra.Add(' },
    @{ Id = 'R07'; What = 'a binary value is read byte by byte'
       Old = 'if (Test-OnList $k @(''String'', ''ExpandString'', ''MultiString''))'
       New = 'if ($true)' },
    @{ Id = 'R09'; What = 'the kind of a function value is not asked'
       Old = '[void]$extra.Add(''its function as a value of the kind '' + $k); '
       New = '' },
    @{ Id = 'R10'; What = 'an identifier in small letters is another one'
       Old = 'if ($usage) { $txt[2] = ([string]$txt[2]).ToUpperInvariant() }'
       New = '' },
    @{ Id = 'R12'; What = 'the outermost reason is named'
       Old = 'while ($Ex.InnerException) { $Ex = $Ex.InnerException }'
       New = '' },
    @{ Id = 'D01'; What = 'a 32-bit entry is looked up in System32'
       Old = '$sys = $w + $(if (Test-Same $View ''32on64'') { ''\syswow64\'' } else { ''\system32\'' })'
       New = '$sys = $w + ''\system32\''' },
    @{ Id = 'D02'; What = 'a folder below System32 counts as System32'
       Old = '$(if ($rest -cmatch ''\\'') { ''sys\'' + $rest } else { $rest })'
       New = '$rest.Substring($rest.LastIndexOf(''\'') + 1)' },
    @{ Id = 'D03'; What = '%ProgramFiles% is one folder for both kinds of program'
       Old = '$(if (Test-Same $View ''32on64'') { $x86 } else { $script:ProgramDirs[0] })'
       New = '$script:ProgramDirs[0]' },
    @{ Id = 'D05'; What = 'everything below System32 is safe'
       Old = '\A(system32|syswow64)\\(windowspowershell\\v1\.0\\)?[^\\]+\z'
       New = '\A(system32|syswow64)\\.+\z' },
    @{ Id = 'D06'; What = 'every folder is safe'
       Old = '    $w = (ConvertTo-PlainLower $Root).TrimEnd(''\'') + ''\''
    if (-not'
       New = '    return $true
    if (-not' },
    @{ Id = 'D07'; What = 'the older place of pwrshsip.dll is forgotten'
       Old = 'if (Test-Same $f[1] ''pwrshsip.dll'')'
       New = 'if ($false)' },
    @{ Id = 'G01'; What = 'the function is not compared'
       Old = '            if (Test-Same $w.Func $E.Func) {
'
       New = '            if ($true) {
' },
    @{ Id = 'G02'; What = 'a DLL named without its folder is clean'
       Old = 'if ($ref.Bare -and -not (Test-Same $ref.Short ''wintrust.dll''))'
       New = 'if ($false)' },
    @{ Id = 'G03'; What = 'another function of wintrust.dll is only a warning'
       Old = 'if (Test-OnList $want[0].Dll @(''wintrust.dll'', '''')) { $r.G = ''hit'''
       New = 'if (Test-OnList $want[0].Dll @(''wintrust.dll'', '''')) { $r.G = ''odd''' },
    @{ Id = 'G04'; What = 'a default rule changed is only a warning'
       Old = '@(''wintrust.dll'', '''')'
       New = '@(''wintrust.dll'')' },
    @{ Id = 'G05'; What = 'a function every DLL has is only a warning'
       Old = '$lowFunc -cmatch ''\Adll'' -or ($steps.Count'
       New = '($steps.Count' },
    @{ Id = 'G06'; What = 'a function of another step is only a warning'
       Old = ' -or ($steps.Count -and -not (Test-OnList $area $steps))) { $r.G = ''hit'''
       New = ') { $r.G = ''hit''' },
    @{ Id = 'G07'; What = 'a DLL where a clean Windows names none is judged as any other'
       Old = 'if ($want.Count -and -not $want[0].Dll) {'
       New = 'if ($false) {' },
    @{ Id = 'G09'; What = 'any DLL of the same name will do'
       Old = 'if ($osOwn -and $safe -and (Test-Same $base $wBase))'
       New = 'if (Test-Same $base $wBase)' },
    @{ Id = 'G13'; What = 'another DLL that is missing is an attack'
       Old = 'if ($false -eq $f.There) { $r.G = ''odd''; $r.Why = ''another DLL, which is not there''; return $r }'
       New = '' },
    @{ Id = 'G14'; What = 'another DLL that cannot be read is an attack'
       Old = 'if ($null -eq $f.There -or (Test-Same $f.State ''unread'')) { $r.G = ''unread''; $r.Why = ''it names another'
       New = 'if ($false) { $r.G = ''unread''; $r.Why = ''it names another' },
    @{ Id = 'G17'; What = 'what lies beside a clean entry is ignored'
       Old = 'if ($E.Extra -and -not (Test-Same $r.G ''hit''))'
       New = 'if ($false)' },
    @{ Id = 'A01'; What = 'an added DLL elsewhere is listed'
       Old = '    if (-not $here) {
        $r.G = ''odd'''
       New = '    if (-not $here) {
        $r.G = ''listed''' },
    @{ Id = 'A02'; What = 'the folder of an added DLL is not asked'
       Old = 'if (-not $safe) { $r.G = ''odd'''
       New = 'if ($false) { $r.G = ''odd''' },
    @{ Id = 'A03'; What = 'an added DLL nobody could look at is listed'
       Old = 'if ($null -eq $f.There) { $r.G = ''unread'''
       New = 'if ($null -eq $f.There) { $r.G = ''listed''' },
    @{ Id = 'A04'; What = 'a missing DLL without a folder is listed'
       Old = 'if ($ref.Bare) { $r.G = ''odd'''
       New = 'if ($false) { $r.G = ''odd''' },
    @{ Id = 'A06'; What = 'a signature that could not be read is no gap'
       Old = 'if (Test-Same $f.State ''unread'') { $r.G = ''unread''; $r.Why = ''its DLL''''s'
       New = 'if ($false) { $r.G = ''unread''; $r.Why = ''its DLL''''s' },
    @{ Id = 'A07'; What = 'an added DLL with no valid signature is listed'
       Old = 'if (-not (Test-Same $f.State ''valid'')) { $r.G = ''odd'''
       New = 'if (-not (Test-Same $f.State ''valid'')) { $r.G = ''listed''' },
    @{ Id = 'A08'; What = 'Windows not saying whose it is does not matter'
       Old = 'if ($null -eq $f.Os) { $r.G = ''unread'''
       New = 'if ($null -eq $f.Os) { $r.G = ''listed''' },
    @{ Id = 'A09'; What = 'a list for any step is fine'
       Old = 'if ($E.List -and -not $Known.ContainsKey($area + ''|default'') -and -not $harmless)'
       New = 'if ($false)' },
    @{ Id = 'A10'; What = 'any function of Windows will do'
       Old = 'if (-not $made) { $r.G = ''odd'''
       New = 'if ($false) { $r.G = ''odd''' },
    @{ Id = 'A11'; What = 'every step is harmless'
       Old = '$harmless = ($area -cmatch $script:Harmless)'
       New = '$harmless = $true' },
    @{ Id = 'A12'; What = 'a function of the table in another step will do'
       Old = '(Test-OnList $area $steps))
'
       New = '$steps.Count)
' },
    @{ Id = 'A13'; What = 'the name of the step is not looked for in a function'
       Old = 'if (-not $made -and $tail -and $lowFunc.EndsWith('
       New = 'if ($false -and $lowFunc.EndsWith(' },
    @{ Id = 'A16'; What = 'any DLL of Windows may read Microsofts own data'
       Old = '($name -cnotmatch $script:Standard -or ('
       New = '($true -or (' },
    @{ Id = 'A17'; What = 'a newer reader of Windows own is odd'
       Old = ' -or ((Test-OnList $ref.Short @(''wintrust.dll'', ''cryptdlg.dll'', ''inetcomm.dll'')) -and $lowFunc -cmatch ''decode(ex)?\z''))) { $made = $true }'
       New = ')) { $made = $true }' },
    @{ Id = 'A18'; What = 'a product may take over what Windows judges itself'
       Old = 'if (-not $harmless -and $name -cmatch $script:Standard) {'
       New = 'if ($false) {' },
    @{ Id = 'T01'; What = 'an accepted altered file is not noticed'
       Old = '    if (Test-Same $C.Altered ''Valid'') { return ''lies'' }
'
       New = '' },
    @{ Id = 'T02'; What = 'Windows refusing its own file is not noticed'
       Old = '    if (-not (Test-Same $C.Own ''Valid'')) { return ''broken'' }
'
       New = '' },
    @{ Id = 'T03'; What = 'any refusal of the altered file will do'
       Old = 'if (Test-Same $C.Altered ''HashMismatch'') { return ''works'' }'
       New = 'return ''works''' },
    @{ Id = 'T04'; What = 'a test that failed counts as done'
       Old = 'if ($C.Error) { return ''unread'' }'
       New = 'if ($C.Error) { return ''works'' }' },
    @{ Id = 'T05'; What = 'no program to test with is no gap'
       Old = 'if (Test-Same $tp ''none'')'
       New = 'if ($false)' },
    @{ Id = 'T06'; What = 'no script to test with is not said'
       Old = 'if (Test-Same $ts ''none'') { [void]$out'
       New = 'if ($false) { [void]$out' },
    @{ Id = 'T07'; What = 'a copy left behind is not said'
       Old = 'if ($Tests.Left)'
       New = 'if ($false)' },
    @{ Id = 'T08'; What = 'a 32-bit programs signature is looked for in the 64-bit place'
       Old = '{ 144 } else { 128 }'
       New = '{ 144 } else { 144 }' },
    @{ Id = 'V02'; What = 'missing entries Windows needs are not raised'
       Old = 'if ($gone.Count) { $r.Odd = $true;'
       New = 'if ($false) { $r.Odd = $true;' },
    @{ Id = 'V04'; What = 'a list without Windows own DLL is there'
       Old = 'if ($g.Own -or -not $e.List) {'
       New = 'if ($true) {' },
    @{ Id = 'V05'; What = 'other missing entries are not said'
       Old = 'if ($fewer.Count) { [void]$out'
       New = 'if ($false) { [void]$out' },
    @{ Id = 'V06'; What = 'the [OK] claims all is Windows own beside products'
       Old = '$(if ($listed.Count -or $fewer.Count)'
       New = '$(if ($false)' },
    @{ Id = 'V08'; What = 'a gap raises nothing'
       Old = '        $r.Gap = $true
'
       New = '' },
    @{ Id = 'V10'; What = 'a judge DLL that cannot be read is no gap'
       Old = '-or -not (Test-Same $f.Place ''local'') -or (Test-Same $f.State ''unread'') -or ('
       New = '-or (' },
    @{ Id = 'V11'; What = 'Windows not saying whose a judge DLL is does not matter'
       Old = ' -or ($f.There -and (Test-Same $f.State ''valid'') -and $null -eq $f.Os)'
       New = '' },
    @{ Id = 'V14'; What = 'nothing found at all reads clean'
       Old = 'if ($all.Count -eq 0 -and $gaps.Count -eq 0)'
       New = 'if ($false)' },
    @{ Id = 'V15'; What = 'lines beyond the limit are dropped'
       Old = 'if ($n -gt $script:MaxLines) { [void]$out.Add(''    also: '' + (Get-KeyText $h.E) + '' -> '' + (Get-Asked $h.E)); continue }
        [void]$out.Add(''[CRITICAL]'
       New = 'if ($n -gt $script:MaxLines) { continue }
        [void]$out.Add(''[CRITICAL]' },
    @{ Id = 'V16'; What = 'the 32-bit key is printed as the 64-bit one'
       Old = '$(if (Test-Same $E.View ''32on64'') { ''WOW6432Node\'' } else { '''' })'
       New = '''''' },
    @{ Id = 'V17'; What = 'the needed list loses revocation'
       Old = '    ''oid\encodingtype 1\certdllverifyrevocation|default'')'
       New = '    )' },
    @{ Id = 'P01'; What = 'a mapped drive is opened'
       Old = 'if ($k -ceq ''Network'') { return ''remote'' }'
       New = 'if ($k -ceq ''Network'') { return ''local'' }' },
    @{ Id = 'D04'; What = '.. and short names are not asked about in a folder'
       Old = 'if ($Path -cmatch ''[~%]|'
       New = 'if ($false -and $Path -cmatch ''[~%]|' },
    @{ Id = 'D08'; What = 'a folder whose name only starts like Program Files is safe'
       Old = '$Path.StartsWith(($d + ''\''), [StringComparison]::Ordinal)'
       New = '$Path.StartsWith($d, [StringComparison]::Ordinal)' },
    @{ Id = 'D09'; What = 'a short name in a folder is not asked about'
       Old = '''[~%]|\\\.{1,2}'
       New = '''[%]|\\\.{1,2}' },
    @{ Id = 'D10'; What = 'a dot or a space at the end of a folder is not asked about'
       Old = '|[ .]\\|\A\\'') { return $false }'
       New = '|\A\\'') { return $false }' },
    @{ Id = 'D11'; What = 'any depth below the .NET folder is safe'
       Old = 'framework(64|arm64)?\\v[0-9.]+\\[^\\]+\z'
       New = 'framework(64|arm64)?\\v[0-9.]+\\.+\z' },
    @{ Id = 'D12'; What = 'the Program Files prefix is compared by language rules'
       Old = '$Path.StartsWith(($d + ''\''), [StringComparison]::Ordinal)'
       New = '$Path.StartsWith(($d + ''\''), [StringComparison]::InvariantCulture)' },
    @{ Id = 'D13'; What = 'the .NET folder is looked for by its text, not by the kind of program'
       Old = 'foreach ($b in $(if (Test-Same $View ''64'') { ''64'', ''arm64'' } else { '''' }))'
       New = 'foreach ($b in ''64'', ''arm64'', '''')' },
    @{ Id = 'D14'; What = 'two backslashes are another folder'
       Old = ' -creplace ''(?<!\A)\\{2,}'', ''\'''
       New = '' },
    @{ Id = 'D15'; What = 'the full name drops the kind of program'
       Old = '$(if (Test-Same $View ''32on64'') { ''\SysWOW64\'' } else { ''\System32\'' })'
       New = '''\System32\''' },
    @{ Id = 'R13'; What = 'names are taken from the .Keys of a dictionary'
       Old = 'foreach ($kv in $Vals.GetEnumerator()) {'
       New = 'foreach ($kv in @($Vals.Keys | ForEach-Object { @{ Key = $_; Value = $Vals[$_] } })) {' },
    @{ Id = 'R14'; What = 'the kind of a list is not asked'
       Old = '$fits = (Test-Same $k ''MultiString'')'
       New = '$fits = $true' },
    @{ Id = 'R15'; What = 'a key that answers with nothing is skipped'
       Old = '{ [void]$Unread.Add($View + '': '' + $at + '' (listed, but it does not open)''); continue }'
       New = '{ continue }' },
    @{ Id = 'R16'; What = 'variables are filled in while reading'
       Old = '[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames'
       New = '[Microsoft.Win32.RegistryValueOptions]::None' },
    @{ Id = 'R17'; What = 'the option to come first is not noticed'
       Old = '$touch = $true; $flags = $true; continue'
       New = '$touch = $true; continue' },
    @{ Id = 'R18'; What = 'the option to come first may be text'
       Old = ' -and (Test-Same ([string]$kv.Value.Kind) ''DWord''))'
       New = ')' },
    @{ Id = 'G18'; What = 'the option to come first is never raised'
       Old = 'if ($E.Flags -and -not (Test-Same $r.G ''hit'')) {'
       New = 'if ($false) {' },
    @{ Id = 'G19'; What = 'nor for a standard kind of data'
       Old = '-not (Test-Same $r.G ''listed'') -or $nm -cmatch $script:Standard -or'
       New = '-not (Test-Same $r.G ''listed'') -or' },
    @{ Id = 'G20'; What = 'a clean entry through a variable is clean'
       Old = 'elseif ($ref.Var) { $r.G = ''odd'''
       New = 'elseif ($false) { $r.G = ''odd''' },
    @{ Id = 'G22'; What = 'an untested DLL in an entry of Windows is a finding'
       Old = 'if (Test-Same $Believe ''unknown'') { $r.G = ''unread''; $r.Why = ''it names'
       New = 'if ($false) { $r.G = ''unread''; $r.Why = ''it names' },
    @{ Id = 'G10'; What = 'a real copy in an open folder will do'
       Old = 'if ($osOwn -and $safe -and (Test-Same $base $wBase))'
       New = 'if ($osOwn -and (Test-Same $base $wBase))' },
    @{ Id = 'A19'; What = 'a variable along the path reads as a missing file'
       Old = 'if ($ref.Path -cmatch ''%'') {'
       New = 'if ($false) {' },
    @{ Id = 'A20'; What = 'a file name without an ending is taken as it is'
       Old = 'if ($ref.Path -cnotmatch ''\.[a-z0-9_]+\z'') {'
       New = 'if ($false) {' },
    @{ Id = 'A21'; What = 'an untested signature is believed'
       Old = 'if (Test-Same $Believe ''unknown'') { $r.G = ''unread''; $r.Why = ''its DLL was'
       New = 'if ($false) { $r.G = ''unread''; $r.Why = ''its DLL was' },
    @{ Id = 'A22'; What = 'sip in the name of a DLL earns trust'
       Old = '        # The DLL''s own name says nothing:'
       New = '        if ($tail -and $ref.Short -cmatch ''sip'' -and -not (Test-Same $ref.Short ''appxsip.dll'') -and $lowFunc -and $lowFunc -cnotmatch ''\Adll'') { $made = $true }
        # The DLL''s own name says nothing:' },
    @{ Id = 'A23'; What = 'a product may add a step to a check of Windows'
       Old = 'if (-not $harmless -and -not $E.List -and $Pairs.Names.Contains($name)) {'
       New = 'if ($false) {' },
    @{ Id = 'A24'; What = 'elliptic curves, DSA and the older hashes are no standard'
       Old = '113549|10045|10040|10046)|1\.3\.(14\.3\.2|36\.3|132)|'
       New = '113549)|' },
    @{ Id = 'A25'; What = 'the NIST algorithms are no standard'
       Old = '|2\.16\.840\.1\.101\.3\.4|'
       New = '|' },
    @{ Id = 'A26'; What = 'the certificate extensions of the internet are no standard'
       Old = '|1\.3\.6\.1\.5\.5\.7|'
       New = '|' },
    @{ Id = 'A27'; What = 'the parts of a certificate are no standard'
       Old = '|2\.5\.29|1\.3\.101|2\.23\.140)'
       New = ')' },
    @{ Id = 'A28'; What = 'no step is harmless (false alarms)'
       Old = '$harmless = ($area -cmatch $script:Harmless)'
       New = '$harmless = $false' },
    @{ Id = 'A30'; What = 'any Windows DLL with a function named Decode may'
       Old = '((Test-OnList $ref.Short @(''wintrust.dll'', ''cryptdlg.dll'', ''inetcomm.dll'')) -and $lowFunc'
       New = '($lowFunc' },
    @{ Id = 'T09'; What = 'a refused real file is asked about before an accepted altered one'
       Old = '    if (Test-Same $C.Altered ''Valid'') { return ''lies'' }
    if (-not (Test-Same $C.Own ''Valid'')) { return ''broken'' }
'
       New = '    if (-not (Test-Same $C.Own ''Valid'')) { return ''broken'' }
    if (Test-Same $C.Altered ''Valid'') { return ''lies'' }
' },
    @{ Id = 'T10'; What = 'a word of Windows nobody knows is a valid signature'
       Old = '    return ''strange''
'
       New = '    return ''valid''
' },
    @{ Id = 'T11'; What = 'an altered file is the same as an unsigned one'
       Old = 'if (Test-OnList $Status @(''HashMismatch'', ''NotTrusted'')) { return ''none'' }'
       New = 'if (Test-OnList $Status @(''HashMismatch'', ''NotTrusted'')) { return ''unsigned'' }' },
    @{ Id = 'V13'; What = 'any signer of a judge DLL is taken for Microsoft'
       Old = '$f.Signer -cmatch ''O=Microsoft Corporation(,|\z)'''
       New = '$true' },
    @{ Id = 'V18'; What = 'Microsoft anywhere in the signer will do'
       Old = '$f.Signer -cmatch ''O=Microsoft Corporation(,|\z)'''
       New = '$f.Signer -cmatch ''Microsoft''' },
    @{ Id = 'V22'; What = 'silent catalogs are not noticed'
       Old = '$silent = (Test-Same ([string]$Tests.Catalogs) ''no'')'
       New = '$silent = $false' },
    @{ Id = 'V23'; What = 'silent catalogs excuse an altered DLL'
       Old = 'if ($silent -and ($ms -or (Test-Same $f.State ''unsigned'')))'
       New = 'if ($silent)' },
    @{ Id = 'V24'; What = 'silent catalogs make a Microsoft signer a finding'
       Old = 'if ($silent -and ($ms -or (Test-Same $f.State ''unsigned'')))'
       New = 'if ($silent -and (Test-Same $f.State ''unsigned''))' },
    @{ Id = 'V25'; What = 'silent catalogs with nothing else wrong are not said'
       Old = 'elseif ($silent) { [void]$gaps.Add('
       New = 'elseif ($false) { [void]$gaps.Add(' },
    @{ Id = 'V26'; What = 'silent catalogs do not stop belief in a products signature'
       Old = 'if ($silent -and (Test-Same $believe ''yes'')) { $believe = ''unknown'' }'
       New = '' },
    @{ Id = 'V27'; What = 'one unsigned DLL brings the advice to reinstall'
       Old = 'if (Test-Same $f.State ''unsigned'') { [void]$sick.Add($p) } else { $wrong = $true }'
       New = '$wrong = $true; if (Test-Same $f.State ''unsigned'') { [void]$sick.Add($p) }' },
    @{ Id = 'V28'; What = 'an altered DLL gets the mild advice'
       Old = 'if (Test-Same $f.State ''unsigned'') { [void]$sick.Add($p) } else { $wrong = $true }'
       New = 'if (Test-Same $f.State ''unsigned'') { [void]$sick.Add($p) }' },
    @{ Id = 'V29'; What = 'warnings beyond the limit are dropped'
       Old = 'if ($n -gt $script:MaxLines) { [void]$out.Add(''    also: '' + (Get-KeyText $h.E) + '' -> '' + (Get-Asked $h.E)); continue }
        if ($h.R.Own'
       New = 'if ($n -gt $script:MaxLines) { continue }
        if ($h.R.Own' },
    @{ Id = 'V31'; What = 'what a clean 32-bit view lacks is counted'
       Old = '|\\(aggregatesslhandshaketime|cryptsvcdllctrl|getsecuretime)\|default\z'''
       New = '''' },
    @{ Id = 'V32'; What = 'a changed judge is not said before Windows is asked'
       Old = '    if ($bad.Count -eq 0) { return '''' }'
       New = '    return ''''' },
    @{ Id = 'V33'; What = 'a check that failed raises nothing'
       Old = '(T1553.003).''); Hit = $false; Odd = $false; Gap = $true } }'
       New = '(T1553.003).''); Hit = $false; Odd = $false; Gap = $false } }' },
    @{ Id = 'V34'; What = 'a verdict without a line passes'
       Old = 'if ($null -eq $V -or @($V.Lines | Where-Object { $_ }).Count -eq 0)'
       New = 'if ($null -eq $V)' },
    @{ Id = 'P02'; What = 'a path that is not local is looked at'
       Old = '$link = $(if (Test-LocalFilePath $Path) {'
       New = '$link = $(if ($true) {' },
    @{ Id = 'P03'; What = 'a link is followed'
       Old = 'if (Test-Same $link ''yes'') { $f.Place = ''link'' }
    elseif (Test-Same $link ''no'') {'
       New = 'if (Test-OnList $link @(''yes'', ''no'')) {' },
    @{ Id = 'P04'; What = 'a pure function looks at the disk'
       Old = '    $f = & $Facts $ref.Path; $r.Signer'
       New = '    try { [void][IO.File]::Exists($ref.Path) } catch { }
    $f = & $Facts $ref.Path; $r.Signer' },
    @{ Id = 'G16'; What = 'another DLL of Windows is an attack'
       Old = '            if ($osOwn) { $r.G = ''odd'''
       New = '            if ($false) { $r.G = ''odd''' },
    @{ Id = 'A29'; What = 'any function of wintrust.dll may read Microsoft data'
       Old = ' -and $lowFunc -cmatch ''decode(ex)?\z''))) { $made = $true }'
       New = '))) { $made = $true }' },
    @{ Id = 'R19'; What = 'a DLL after the end of its list is read'
       Old = 'if ($q.Text.Length -eq 0) { $ended = $true }'
       New = 'if ($q.Text.Length -eq 0) { }' },
    @{ Id = 'R20'; What = 'nor is it said'
       Old = '[void]$extra.Add(''"'' + $q.Text + ''" after the end of its list, where Windows does not read it'')'
       New = '$null = 1' },
    @{ Id = 'R21'; What = 'text behind a hidden end is read'
       Old = 'if ($o) { $s = $s.Substring(0, $i) }'
       New = '' },
    @{ Id = 'R22'; What = 'a hidden end is not said'
       Old = '$o = ($i -ge 0)'
       New = '$o = $false; if ($i -ge 0) { $s = $s.Substring(0, $i); $i = -1 }' },
    @{ Id = 'R23'; What = 'a control character in a name is ordinary'
       Old = 'if ([int]$c -lt 0x20) { $o = $true }'
       New = '' },
    @{ Id = 'R24'; What = 'NULs at the very end are a finding (false alarm)'
       Old = '$s = $s.TrimEnd([char]0); $i'
       New = '$i' },
    @{ Id = 'G23'; What = 'the known attack on another rule is only a warning'
       Old = 'if (-not $moved -and $area -cmatch'
       New = 'if ($false -and $area -cmatch' },
    @{ Id = 'G24'; What = 'a DLL that moved is an attack (false alarm)'
       Old = 'if (Test-Same $w.Func $E.Func) { $moved = $true }'
       New = '' },
    @{ Id = 'G25'; What = 'an emptied list with a hidden DLL is an attack on every signature'
       Old = 'if ($want.Count -and -not $E.List) { ''hit'' } else { ''odd'' }'
       New = 'if ($want.Count) { ''hit'' } else { ''odd'' }' },
    @{ Id = 'G08'; What = 'an entry that names no DLL is only odd'
       Old = 'if ($want.Count -and -not $E.List) { ''hit'' } else { ''odd'' }'
       New = 'if ($false) { ''hit'' } else { ''odd'' }' },
    @{ Id = 'V30'; What = 'entries missing for 32-bit programs are not said'
       Old = '            if ($seen.Contains($v + ''|'' + $k) -or (&'
       New = '            if ((Test-Same $v ''32on64'') -or $seen.Contains($v + ''|'' + $k) -or (&' },
    @{ Id = 'V03'; What = 'entries are called missing when their key was unread'
       Old = 'if ($shut.Contains($v + ''|'' + $q)) { return $true }; $i'
       New = '$i' },
    @{ Id = 'V20'; What = 'the DLLs are skipped without a word'
       Old = 'if (-not $told) { [void]$gaps.Add(''whether the DLLs'
       New = 'if ($false) { [void]$gaps.Add(''whether the DLLs' },
    @{ Id = 'V21'; What = 'a DLL Windows needs is missing and only listed'
       Old = 'if (Test-Same $files[$p] ''needed'') {'
       New = 'if ($false) {' },
    @{ Id = 'V35'; What = 'one unread key excuses every missing entry'
       Old = 'if ($blind -or $half'
       New = 'if ($shut.Count -or $blind -or $half' },
    @{ Id = 'V36'; What = 'a folder that could not be read does not excuse what is below it'
       Old = '$i = $q.LastIndexOf(''\''); $q = $(if ($i -gt 0) { $q.Substring(0, $i) } else { '''' }) }
        return $false'
       New = '$q = '''' }
        return $false' },
    @{ Id = 'V38'; What = 'a long list of untested DLLs is printed in full'
       Old = 'foreach ($kv in $vagueNew.GetEnumerator()) { $n++; if ($n -le $script:MaxLines) {'
       New = 'foreach ($kv in $vagueNew.GetEnumerator()) { $n++; if ($true) {' },
    @{ Id = 'V39'; What = 'the same DLL is printed once an entry'
       Old = '$tk = $g.Path + ''|'' + $e.View'
       New = '$tk = [string]$i + $g.Path + ''|'' + $e.View' },
    @{ Id = 'V40'; What = 'unread keys are printed without end'
       Old = 'foreach ($u in $back) { $n++; if ($n -le $script:MaxLines) {'
       New = 'foreach ($u in $back) { $n++; if ($true) {' },
    @{ Id = 'V41'; What = 'an unread key of Windows drowns in a flood of others'
       Old = 'if ($ofWin.Contains($q)) {'
       New = 'if ($false) {' },
    @{ Id = 'V42'; What = 'unread values excuse every entry below the key'
       Old = '{ [void]$half.Add($v) } else { [void]$shut.Add($v) }'
       New = '{ [void]$shut.Add($v) } else { [void]$shut.Add($v) }' },
    @{ Id = 'V43'; What = 'a note nobody can place excuses nothing'
       Old = '$blind = $true; [void]$front'
       New = '[void]$front' },
    @{ Id = 'V44'; What = 'an entry of Windows drowns in a flood of added ones'
       Old = '$(if ($Known.ContainsKey($g.Key) -and -not $e.List) { ,$vagueWin } else { ,$vagueNew })'
       New = '$vagueNew' },
    @{ Id = 'V47'; What = 'unread values hide the keys below'
       Old = '$what = ''values: '''
       New = '$what = ''''' },
    @{ Id = 'G27'; What = 'a products DLL in place of Windows own is milder while catalogs are silent'
       Old = 'if ($here -and $safe -and $inWin -and'
       New = 'if ($here -and $safe -and' },
    @{ Id = 'G28'; What = 'an emptied judge is said to be right empty'
       Old = 'if ($E.List) { $r.Want = '''' }; $r.Why = ''it names no DLL'''
       New = '$r.Want = ''''; $r.Why = ''it names no DLL''' },
    @{ Id = 'R25'; What = 'a long value name comes before the rest'
       Old = '[void]$others.Add(''a value'
       New = '[void]$extra.Insert(0, ''a value' },
    @{ Id = 'R03'; What = 'a value Windows does not keep there is not mentioned'
       Old = '[void]$others.Add(''a value "'' + $n + ''"'')'
       New = '$null = 1' },
    @{ Id = 'R08'; What = 'an emptied list is an entry that names nothing'
       Old = 'if ($isList -and $extra.Count -eq 0 -and $others.Count -eq 0) { return ,$o }; '
       New = '' },
    @{ Id = 'R11'; What = 'a key that does not open is skipped'
       Old = '} catch { [void]$Unread.Add($View + '': '' + $at + '' ('' + $what + (Get-Reason $_.Exception) + '')'') }'
       New = '} catch { }' },
    @{ Id = 'V07'; What = 'unread keys are dropped'
       Old = '    foreach ($u in $front) { [void]$gaps.Add($u) }
    foreach ($u in $back) { $n++; if ($n -le $script:MaxLines) { [void]$gaps.Add($u) } }
'
       New = '' },
    @{ Id = 'G21'; What = 'an unsigned DLL in an open folder is milder than one in System32'
       Old = 'if ($here -and $safe -and $inWin -and $area -cnotmatch'
       New = 'if ($here -and $inWin -and $area -cnotmatch' },
    @{ Id = 'G12'; What = 'SIP entries of lesser DLLs are treated leniently'
       Old = '$here -and $safe -and $inWin -and $area -cnotmatch ''\\cryptsipdll'' -and'
       New = '$here -and $safe -and $inWin -and' },
    @{ Id = 'V09'; What = 'a judge DLL replaced on the disk raises nothing'
       Old = '        $r.Hit = $true; if (Test-Same $f.State ''unsigned'')'
       New = '        if (Test-Same $f.State ''unsigned'')' },
    @{ Id = 'V37'; What = 'a linked judge DLL is only a gap'
       Old = 'if (Test-Same $f.Place ''link'') {
            $r.Hit'
       New = 'if ($false) {
            $r.Hit' },
    @{ Id = 'G11'; What = 'judges are treated as leniently as the rest'
       Old = ' -and -not (Test-OnList $want[0].Dll $script:JudgeDlls)) {
            # Not a judge'
       New = ') {
            # Not a judge' },
    @{ Id = 'T12'; What = 'one script Windows cannot read speaks for all (false alarm)'
       Old = '    foreach ($c in @($Got)) { if ($c -and (Test-Same $c.Own ''Valid'') -and -not $c.Error) { return $c } }
'
       New = '' },
    @{ Id = 'T13'; What = 'an accepted altered script behind a good one is missed'
       Old = '    foreach ($c in @($Got)) { if ($c -and (Test-Same $c.Altered ''Valid'')) { return $c } }
'
       New = '' },
    @{ Id = 'T14'; What = 'a script that could not be tested hides one that reads wrong'
       Old = '    foreach ($c in @($Got)) { if ($c -and -not $c.Error) { return $c } }
'
       New = '' },
    @{ Id = 'V01'; What = 'a wrong setting does not stop belief in signatures'
       Old = 'if (Test-Same $g.G ''hit'') { $believe = ''no'' }'
       New = '' },
    @{ Id = 'V12'; What = 'a strange signature on a judge DLL passes'
       Old = 'if ((Test-Same $f.State ''valid'') -and $f.Os -eq $true) { $n++; continue }'
       New = 'if ($f.Os -eq $true) { $n++; continue }' },
    @{ Id = 'V45'; What = 'a linked judge DLL goes unsaid while answers are false'
       Old = '    foreach ($p in @($files.Keys | Sort-Object)) {
        $f = & $Facts $p
'
       New = '    foreach ($p in @($files.Keys | Sort-Object)) {
        if ($mad) { continue }
        $f = & $Facts $p
' },
    @{ Id = 'V46'; What = 'signatures are judged while answers are false'
       Old = '        if ($mad) { continue }
'
       New = '' },
    @{ Id = 'V48'; What = 'a changed entry switches off the look at the judge DLLs'
       Old = '$mad = (Test-OnList $tp @(''lies'', ''broken''))'
       New = '$mad = (Test-Same $believe ''no'')' },
    @{ Id = 'A05'; What = 'a signature is believed beside a replaced judge'
       Old = '    if (Test-Same $Believe ''no'') {
        # A lying'
       New = '    if ($false) {
        # A lying' },
    @{ Id = 'A31'; What = 'beside a changed entry the reader is not told which DLL reads as not signed'
       Old = '$(if (Test-OnList $f.State @(''none'', ''unsigned'', ''strange'')) {'
       New = '$(if ($false) {' },
    @{ Id = 'V50'; What = 'one broken judge prints a line for every DLL'
       Old = 'if ($bad[$q].Count -le 3)'
       New = 'if ($true)' },
    @{ Id = 'V51'; What = 'two replaced judge DLLs are called many'
       Old = 'if ($bad[$q].Count -le 3)'
       New = 'if ($bad[$q].Count -le 2)' },
    @{ Id = 'V52'; What = 'the line for many does not name them'
       Old = '$hint + '' The ones that do not (T1553.003): '' + ($bad[$q] -join '', ''))'
       New = '$hint + '' (T1553.003).'')' },
    @{ Id = 'V53'; What = 'DLLs that failed for different reasons share one line'
       Old = 'if (-not $bad.ContainsKey($q)) {'
       New = '$q = ''x''; if (-not $bad.ContainsKey($q)) {' },
    @{ Id = 'V54'; What = 'a few replaced judge DLLs are explained away'
       Old = 'if ($bad[$q].Count -gt $n -and -not $q'
       New = 'if (-not $q' },
    @{ Id = 'V55'; What = 'another companys signature on all of them is explained away'
       Old = ' -and -not $q.StartsWith(''it is signed by'', [StringComparison]::Ordinal)) {'
       New = ') {' }
)
if ($Canary) { $Mutations += @{ Id = 'C00'; What = 'the canary: a comment, which weakens nothing'; Old = '# PURE. Plain words for what an entry judges.'; New = '# PURE. Plain words for what an entry judges!' } }
if ($Only.Count) { $ids = @($Only | ForEach-Object { $_.Split(',') }); $Mutations = @($Mutations | Where-Object { $ids -ccontains $_.Id }) }
if ($Mutations.Count -eq 0) { Write-Output '[FAIL] no mutation was selected'; exit 1 }

$bad = New-Object System.Collections.Generic.List[string]
$jobs = New-Object System.Collections.Generic.List[object]
$dir = Join-Path ([IO.Path]::GetTempPath()) ('dz_spm_' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
try {
    foreach ($mu in $Mutations) {
        $old = ([string]$mu.Old) -replace "`r`n", "`n"; $new = ([string]$mu.New) -replace "`r`n", "`n"
        $n = ([regex]::Matches($src, [regex]::Escape($old))).Count
        if ($n -ne 1) { $bad.Add(("{0} ({1}): its text is in the tool {2} time(s), not once -- the rule was rewritten; rewrite its mutation" -f $mu.Id, $mu.What, $n)); continue }
        if ($AnchorsOnly) { continue }
        $f = Join-Path $dir ($mu.Id + '.ps1')
        [IO.File]::WriteAllText($f, $src.Replace($old, $new))
        $jobs.Add(@{ Mu = $mu; File = $f; Out = ($f + '.out'); Err = ($f + '.err') })
    }
    for ($i = 0; $i -lt $jobs.Count; $i += $Throttle) {
        $batch = @($jobs[$i..([Math]::Min($i + $Throttle, $jobs.Count) - 1)])
        foreach ($j in $batch) {
            $j.Proc = Start-Process -FilePath $exe -ArgumentList @('-NoProfile', '-NonInteractive', '-File', ('"' + $j.File + '"'), '-SelfTest', '-FailFast') -RedirectStandardOutput $j.Out -RedirectStandardError $j.Err -PassThru
            # Without this the exit code of a finished process cannot be read on Windows.
            $null = $j.Proc.Handle
        }
        foreach ($j in $batch) {
            if (-not $j.Proc.WaitForExit(600000)) { try { $j.Proc.Kill() } catch {}; $bad.Add(("{0} ({1}): the weakened copy's self-test did not end within 10 minutes" -f $j.Mu.Id, $j.Mu.What)); continue }
            $j.Proc.WaitForExit()
            $text = ''; try { $text = [IO.File]::ReadAllText($j.Out) } catch {}
            $fails = @($text -split "`r?`n" | Where-Object { $_ -match '^\[FAIL\] ' })
            # The summary line counts as one; a real catch has a named case too.
            if ($j.Proc.ExitCode -ne 0 -and $fails.Count -ge 2) { Write-Output ("[OK]   {0} {1} -- caught: {2}" -f $j.Mu.Id, $j.Mu.What, ([string]$fails[0]).Substring(0, [Math]::Min(110, ([string]$fails[0]).Length))) }
            else { $bad.Add(("{0} ({1}): the weakened copy still PASSES its self-test, or died in it (exit {2}, {3} [FAIL] line(s)) -- no case tests this rule" -f $j.Mu.Id, $j.Mu.What, $j.Proc.ExitCode, $fails.Count)) }
        }
    }
} finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
if ($bad.Count) {
    foreach ($b in $bad) { Write-Output "[FAIL] $b" }
    Write-Output ("[FAIL] {0} of {1} weakened rule(s) went unnoticed by sig_provider_check -SelfTest" -f $bad.Count, $Mutations.Count)
    exit 1
}
if ($AnchorsOnly) { Write-Output ("[OK] sig_provider_mutations: the text of all {0} mutations is in the tool, each once." -f $Mutations.Count); exit 0 }
Write-Output ("[OK] sig_provider_mutations: each of {0} rules, weakened, fails the self-test." -f $Mutations.Count)
exit 0
