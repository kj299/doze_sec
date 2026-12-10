# cleanup_selftest.ps1 -- remove every artifact tests/detection_selftest.ps1
# plants, safely and idempotently, keyed to its markers.
#
# WHY THIS EXISTS: the detection harness plants ~34 known-bad artifacts (WDigest
# enabled, guest account on, a portproxy tunnel, IFEO hijacks, rogue
# credential/LSA/network-provider entries, an AppInit DLL, a hidden account, a
# malicious screensaver, startup scripts, services, files), runs the audit to
# prove the scanner catches them, then removes them. If that run is INTERRUPTED
# -- Ctrl-C, the window closed, a throw before the cleanup loop -- the plants are
# left behind, and several make the machine genuinely less safe than it started.
# This is the panic button: run it any time to guarantee a clean machine.
#
# WHY IT DOES NOT JUST REPLAY THE HARNESS CLEANUP: several of the harness's
# per-case cleanups (LSA packages, NetworkProvider order, AppInit, screensaver)
# only undo their change if a $script:...Prev value was captured DURING planting
# in the same process. Run cold, those are $null and the cleanup silently skips,
# leaving the marker entry in the list. So this removes strictly BY MARKER, never
# by a captured previous value -- which is also the only safe thing to do after
# an interrupted run.
#
# SAFETY: it only ever touches items carrying one of the harness markers, or the
# exact known plant target for the handful of reset-to-default settings (the
# Guest account, the Private firewall profile, WDigest's unsafe 1), and says so
# on each. A protective setting the harness turns on (script-block logging) is
# named and left: it cannot be told from the owner's own. Safe to run when nothing is planted (everything reports
# ABSENT) and safe to run repeatedly.
#
# EVERY ITEM IS ONE OF THREE ANSWERS, decided by Invoke-Removal:
#   ABSENT  -- the check got a NOT-FOUND answer (or found something at that
#              name that is not the plant: kept, and said);
#   REMOVED -- it was there, and a check AFTER the removal finds it gone;
#   FAILED  -- anything else: the check could not read it, or the removal did
#              not take. Listed at the end, exit 1.
# Until 2026-12-10 two removers answered ABSENT on ANY error (an access-denied
# read of a plant read as "already gone", exit 0), two printed REMOVED after a
# removal that threw, and the inline blocks did both. The panic button could
# report a plant it never removed as gone. -SelfTest drives every outcome
# through injected checks, and on Windows through two throwaway keys this
# account is denied.
#
# Windows PowerShell 5.1 compatible. Requires elevation (not for -SelfTest).
# Exit 0 unless an item FAILED (then exit 1, loudly) -- absence is not an error.

[CmdletBinding()]
param(
    # The harness quarantines its output under selftest\ (-selftest); the
    # seeded baseline snapshot lives there too.
    [string]$OutDir = 'C:\SecurityAudit\selftest',
    [switch]$Quiet,
    # Prove the answers above, then exit: no plant is touched. On Windows it
    # makes HKCU\Software\dz_cleanup_selftest_<pid> (three inert keys, two of
    # them with a deny rule for Everyone) and removes it.
    [switch]$SelfTest
)

$ErrorActionPreference = 'Continue'

$MARK    = 'dz_selftest_evil'
$cpGuid  = '{deadbeef-0000-0000-0000-00000000d123}'
$comGuid = '{dead1111-0000-0000-0000-00000000c015}'
# Every value the harness plants carries one of these. \Users\Public\ used to
# be a third alternative, and it removed any AppInit DLL, screensaver or
# logon script there as "ours" -- an attacker's included, with its evidence.
$markRx  = 'dz_selftest|dz_evil'
# Plants the cold cleanup deliberately LEAVES, each with its reason. A plant
# may be left only when it makes the machine no less protected (its Affects
# is empty), and tests\safety_invariants.ps1 checks both: a Touches entry
# whose cold key reads left:<name> must be named here.
$LeftByDesign = @{
    'EnableScriptBlockLogging' = 'it turns PowerShell script-block logging ON, a protective setting that cannot be told from your own or your organisation''s policy'
}

$removed = 0
$absent  = 0
$errors  = @()
$script:results = New-Object System.Collections.Generic.List[object]
$script:muted = $false

function Get-ErrText {
    param($E)
    $m = ''
    if ($E -is [System.Management.Automation.ErrorRecord]) { $m = [string]$E.Exception.Message }
    elseif ($E -is [Exception]) { $m = [string]$E.Message }
    if (-not $m) { $m = [string]$E }
    return ($m -replace '\s+', ' ').Trim()
}

function New-Removal {
    param([string]$What, [string]$State, [string]$Why = '', [string]$Note = '')
    return @{ What = $What; State = $State; Why = $Why; Note = $Note }
}

function Invoke-Removal {
    # PURE: whether the item is there, how to remove it, and how to tell
    # afterwards are all injected, so -SelfTest can drive every outcome.
    # <Probe> answers 'present' (the plant: remove it), 'absent' (a NOT-FOUND
    # answer), 'absent:<note>' (not there, with something the reader should
    # know), 'present:<note>' (the plant, with something the reader should
    # know whatever happens next) or 'foreign:<note>' (something at that name
    # that is not the plant: kept, and the note says so). Any other answer -- nothing, a
    # misspelling, a throw -- is "could not tell": FAILED, never ABSENT. A
    # plant that could not be read must not read as gone.
    # <Remove> may throw; what decides is <Verify> (the probe again unless
    # given) answering 'absent' AFTER the removal.
    # (Locals are ir-prefixed: the injected blocks run in this scope's child
    # and must not find one of these where they meant their caller's.)
    param([string]$What, [scriptblock]$Probe, [scriptblock]$Remove, [scriptblock]$Verify)
    if (-not $Verify) { $Verify = $Probe }
    $irBefore = ''
    try { $irBefore = [string]::Join("`n", [string[]]@(& $Probe)) }
    catch { return (New-Removal $What 'FAILED' ('could not tell whether it is there: ' + (Get-ErrText $_))) }
    if ([string]::Equals($irBefore, 'absent', [StringComparison]::Ordinal)) { return (New-Removal $What 'ABSENT') }
    if ($irBefore.StartsWith('foreign:', [StringComparison]::Ordinal)) { return (New-Removal $What 'ABSENT' '' $irBefore.Substring(8)) }
    if ($irBefore.StartsWith('absent:', [StringComparison]::Ordinal)) { return (New-Removal $What 'ABSENT' '' $irBefore.Substring(7)) }
    $irNote = ''
    if ($irBefore.StartsWith('present:', [StringComparison]::Ordinal)) { $irNote = $irBefore.Substring(8); $irBefore = 'present' }
    if (-not [string]::Equals($irBefore, 'present', [StringComparison]::Ordinal)) {
        return (New-Removal $What 'FAILED' ('could not tell whether it is there (the check answered "' + $irBefore + '")'))
    }
    $irRmErr = ''
    try { [void](& $Remove) } catch { $irRmErr = Get-ErrText $_ }
    $irAfter = ''
    try { $irAfter = [string]::Join("`n", [string[]]@(& $Verify)) }
    catch {
        $irWhy = 'the removal was attempted'
        if ($irRmErr) { $irWhy += ' and failed (' + $irRmErr + ')' }
        return (New-Removal $What 'FAILED' ($irWhy + '; could not check afterwards: ' + (Get-ErrText $_)) $irNote)
    }
    if ($irAfter.StartsWith('absent:', [StringComparison]::Ordinal)) { $irAfter = 'absent' }
    if ($irAfter.StartsWith('present:', [StringComparison]::Ordinal)) { $irAfter = 'present' }
    if ([string]::Equals($irAfter, 'absent', [StringComparison]::Ordinal)) { return (New-Removal $What 'REMOVED' '' $irNote) }
    $irWhy = 'still there after the removal'
    if ($irRmErr) { $irWhy += ' (' + $irRmErr + ')' }
    elseif (-not [string]::Equals($irAfter, 'present', [StringComparison]::Ordinal)) { $irWhy += ' (the check now answers "' + $irAfter + '")' }
    return (New-Removal $What 'FAILED' $irWhy $irNote)
}

function Write-Removal {
    # Counts and prints one answer. FAILED goes to the error list (exit 1).
    param($R)
    if (-not ($R -is [hashtable]) -or -not $R.ContainsKey('State')) {
        $script:errors += ('a removal returned no answer (' + [string]$R + ') -- this script is broken; check by hand')
        return
    }
    $script:results.Add($R)
    if ([string]::Equals($R.State, 'REMOVED', [StringComparison]::Ordinal)) { $script:removed++ }
    elseif ([string]::Equals($R.State, 'ABSENT', [StringComparison]::Ordinal)) { $script:absent++ }
    else { $script:errors += ($R.What + ': ' + $R.Why) }
    if ($script:muted) { return }
    # A note is printed even under -Quiet: it is what the reader must know
    # (something kept that is not ours, a plant that may be an attacker's).
    if ($R.Note) { Write-Host ('  [NOTE   ] ' + $R.What + ': ' + $R.Note) }
    if ($Quiet) { return }
    Write-Host ("  [{0,-7}] {1}" -f $R.State, $R.What)
}

function Get-TeardownExit {
    param([object[]]$List)
    if (@($List).Count -gt 0) { return 1 }
    return 0
}

# --- What is there: each answers 'present' or 'absent', and THROWS on anything
# else, so Invoke-Removal reads it as FAILED. Absent only on a not-found answer.
function Get-ItemState {
    # A registry key or a file system item.
    param([string]$Path)
    try { [void](Get-Item -LiteralPath $Path -Force -EA Stop); return 'present' }
    catch [System.Management.Automation.ItemNotFoundException] { return 'absent' }
}

function Get-RegValue {
    # @{ Found; Data }. Found is false only when the key or the value is not
    # there; a key this account may not read throws.
    param([string]$Path, [string]$Name)
    if ([string]::Equals((Get-ItemState $Path), 'absent', [StringComparison]::Ordinal)) { return @{ Found = $false; Data = $null } }
    $k = Get-Item -LiteralPath $Path -EA Stop
    foreach ($n in @($k.GetValueNames())) {
        if ([string]::Equals([string]$n, $Name, [StringComparison]::OrdinalIgnoreCase)) {
            return @{ Found = $true; Data = $k.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
        }
    }
    return @{ Found = $false; Data = $null }
}

function Get-RegValueState {
    param([string]$Path, [string]$Name)
    if ((Get-RegValue $Path $Name).Found) { return 'present' }
    return 'absent'
}

function Test-HasText {
    param([string]$Text, [string]$Part)
    return ([string]$Text).IndexOf($Part, [StringComparison]::OrdinalIgnoreCase) -ge 0
}

function Get-MultiStringState {
    param([string]$Path, [string]$Name, [string]$Marker)
    $d = Get-RegValue $Path $Name
    if (-not $d.Found) { return 'absent' }
    foreach ($x in @($d.Data)) { if (Test-HasText ([string]$x) $Marker) { return 'present' } }
    return 'absent'
}

function Get-ServiceState {
    # Asks the service manager itself: sc.exe exits with its own error, and
    # 1060 is "does not exist". Anything else is not an answer.
    param([string]$Name)
    $o = & sc.exe query $Name 2>&1
    $c = $LASTEXITCODE
    if ($c -eq 0) { return 'present' }
    if ($c -eq 1060) { return 'absent' }
    throw ('sc.exe query ' + $Name + ' exited ' + $c + ': ' + (($o | Out-String) -replace '\s+', ' ').Trim())
}

function Invoke-Native {
    # Runs a native command; a non-zero exit is a throw, with its output.
    param([string]$Exe, [string[]]$Arguments)
    $o = & $Exe @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) { throw ($Exe + ' ' + ($Arguments -join ' ') + ' exited ' + $LASTEXITCODE + ': ' + (($o | Out-String) -replace '\s+', ' ').Trim()) }
}

# Remove a single registry VALUE if present.
function Remove-RegValue {
    param([string]$Path, [string]$Name, [string]$What)
    Write-Removal (Invoke-Removal $What { Get-RegValueState $Path $Name } { Remove-ItemProperty -LiteralPath $Path -Name $Name -Force -EA Stop })
}

# Remove a registry KEY (and children) if present.
function Remove-RegKey {
    param([string]$Path, [string]$What)
    Write-Removal (Invoke-Removal $What { Get-ItemState $Path } { Remove-Item -LiteralPath $Path -Recurse -Force -EA Stop })
}

# Remove a file/dir if present.
function Remove-Path {
    param([string]$Path, [string]$What)
    Write-Removal (Invoke-Removal $What { Get-ItemState $Path } { Remove-Item -LiteralPath $Path -Recurse -Force -EA Stop })
}

# Strip marker elements from a REG_MULTI_SZ list, preserving the rest.
function Strip-MultiString {
    param([string]$Path, [string]$Name, [string]$Marker, [string]$What)
    Write-Removal (Invoke-Removal $What { Get-MultiStringState $Path $Name $Marker } {
        $cur = @((Get-RegValue $Path $Name).Data)
        $new = [string[]]@($cur | Where-Object { $_ -and -not (Test-HasText ([string]$_) $Marker) })
        Set-ItemProperty -LiteralPath $Path -Name $Name -Value $new -Type MultiString -Force -EA Stop
    })
}

# A file the harness planted at a REAL listed name: ours only when it carries
# the marker. One that does not is a real indicator, and evidence -- kept.
function Get-MarkedFileState {
    param([string]$Path, [string]$Marker, [string]$Foreign)
    if ([string]::Equals((Get-ItemState $Path), 'absent', [StringComparison]::Ordinal)) { return 'absent' }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return ('foreign:' + $Foreign) }
    if (Test-HasText ([IO.File]::ReadAllText($Path)) $Marker) { return 'present' }
    return ('foreign:' + $Foreign)
}

function Get-DefenderExclusionAnswer {
    # PURE: the readers are injected. Whether the harness's Defender exclusion
    # is there. Defender KEEPS its exclusions while it is off and applies them
    # when it starts again -- on its own, when another antivirus goes away, or
    # after a platform update -- so "not running" is not "absent": then its
    # stored settings are read directly, and a store that will not answer is
    # FAILED. Only a Defender that is not installed (the service manager's
    # 1060) holds none. A running Defender that will not answer is FAILED.
    # NOT handled, not measured: under the Defender CSP policy
    # HideExclusionsFromLocalAdmins, Microsoft documents that exclusions are
    # hidden from Get-MpPreference AND from the registry editor; how the store
    # then answers an administrator is not documented, and an EMPTY answer
    # would read as absent here. It needs a managed PC with that policy and
    # Defender stopped (runner-facts measures only the store's default answer).
    param([string]$Path, [scriptblock]$ReadPrefs, [scriptblock]$ServiceState, [scriptblock]$ServiceStatus, [scriptblock]$ReadStore)
    $why = ''
    $ex = $null
    try { $ex = @(& $ReadPrefs) } catch { $why = Get-ErrText $_ }
    if ($null -ne $ex) {
        foreach ($e in $ex) {
            if ([string]$e -match '^N/A') { throw ('Defender did not show this token its exclusion list (' + [string]$e + ')') }
            if ([string]::Equals([string]$e, $Path, [StringComparison]::OrdinalIgnoreCase)) { return 'present' }
        }
        return 'absent'
    }
    if ([string]::Equals([string](& $ServiceState), 'absent', [StringComparison]::Ordinal)) { return 'absent:Microsoft Defender is not installed on this PC, so it holds no exclusion.' }
    if ([string]::Equals([string](& $ServiceStatus), 'Running', [StringComparison]::Ordinal)) { throw ('Defender is running but did not answer: ' + $why) }
    $stored = & $ReadStore
    if ($stored.Found) { return 'present:Defender is not running, but its stored settings still hold this exclusion, and it applies them again when it starts. It can be removed only while Defender runs: turn Defender back on (or remove the other antivirus), then run this script again.' }
    return 'absent:Defender is not running; its stored settings, read directly, hold no such exclusion.'
}

function Get-GuestState {
    # Found by its SID (-501), never by name: the name is localized ("Gast",
    # "Invite"), and "net user guest" names no account there.
    $g = @(Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True' -EA Stop | Where-Object { ([string]$_.SID) -match '-501$' })
    if ($g.Count -eq 0) { return 'absent' }
    if ($g[0].Disabled) { return 'absent' }
    return 'present'
}

function Get-GuestName {
    $g = @(Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True' -EA Stop | Where-Object { ([string]$_.SID) -match '-501$' })
    if ($g.Count -eq 0) { throw 'no local account with a SID ending in -501' }
    return [string]$g[0].Name
}

# The harness's three HOSTS plants share this cleanup; tests\detection_selftest.ps1
# carries an identical copy and tools\lint_shared_copies.ps1 keeps the two
# byte-identical. Copied, not loaded: this script must run standalone.
function Remove-HostsMarkerLines {
    # Drop every HOSTS line that holds the marker and keep every other byte as
    # it was -- encoding, BOM and line endings. The bytes go through Latin-1,
    # which maps each byte to one character and back unchanged, and the text is
    # split after each LF, so nothing is decoded or re-encoded. (Get-Content /
    # Set-Content -Encoding UTF8 rewrote the whole file and, on 5.1, added a
    # BOM.) The file is rewritten only when a line was removed. Another process
    # (the DNS Client, an antivirus) can hold the file for a moment, so a failed
    # read or write is retried; a cleanup that needed more than one attempt
    # says so, and one that still fails after the last attempt throws with the
    # error of the call that failed. Returns the number of lines removed.
    param([string]$Path, [string]$Marker)
    $latin1 = [Text.Encoding]::GetEncoding(28591)
    $rx = [regex]::Escape($Marker)
    $first = $null
    $last = $null
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        try {
            $lines = [regex]::Split($latin1.GetString([IO.File]::ReadAllBytes($Path)), '(?<=\n)')
            $kept = @($lines | Where-Object { $_ -notmatch $rx })
            $removed = $lines.Count - $kept.Count
            if ($removed -gt 0) { [IO.File]::WriteAllBytes($Path, $latin1.GetBytes(-join $kept)) }
            if ($attempt -gt 1) {
                Write-Host ("  NOTE: HOSTS cleanup needed {0} attempts (first error: {1}: {2})" -f $attempt, $first.GetType().Name, $first.Message)
            }
            return $removed
        } catch {
            $last = $_.Exception
            if ($null -eq $first) { $first = $last }
            if ($attempt -lt 5) { Start-Sleep -Milliseconds 400 }
        }
    }
    throw ("HOSTS cleanup failed after 5 attempts (last error: {0}: {1})" -f $last.GetType().Name, $last.Message)
}

if ($SelfTest) {
    # A stray runtime error must fail the self-test, never fall through to
    # the next statement and pass a case by accident.
    $ErrorActionPreference = 'Stop'
    $script:muted = $true
    $script:stFails = 0
    $script:stCount = 0
    function T {
        param([string]$Name, [bool]$Ok, [string]$Detail = '')
        $script:stCount++
        if ($Ok) { Write-Output ('[OK]   ' + $Name) }
        else { $script:stFails++; Write-Output ('[FAIL] ' + $Name + ' -- ' + $Detail) }
    }
    function Show { param($R) if ($R -is [hashtable]) { return ([string]$R.State + ': ' + [string]$R.Why + ' ' + [string]$R.Note) } return ('not an answer: ' + [string]$R) }

    # --- Invoke-Removal, every outcome, with injected checks ----------------
    $script:rmCalls = 0
    $r = Invoke-Removal 'x' { 'absent' } { $script:rmCalls++ }
    T 'a not-found answer is ABSENT, and nothing is removed' ($r.State -ceq 'ABSENT' -and $script:rmCalls -eq 0) (Show $r)
    $r = Invoke-Removal 'x' { throw (New-Object UnauthorizedAccessException 'Access to the registry key is denied.') } { $script:rmCalls++ }
    T 'a plant that cannot be READ is FAILED, never ABSENT (Remove-RegValue said ABSENT until 2026-12-10)' ($r.State -ceq 'FAILED' -and $r.Why -match 'could not tell' -and $r.Why -match 'denied' -and $script:rmCalls -eq 0) (Show $r)
    $r = Invoke-Removal 'x' { } { $script:rmCalls++ }
    T 'a check that answers nothing is FAILED: there is no default answer' ($r.State -ceq 'FAILED' -and $script:rmCalls -eq 0) (Show $r)
    $r = Invoke-Removal 'x' { 'present'; 'absent' } { $script:rmCalls++ }
    T 'a check that answers twice is FAILED' ($r.State -ceq 'FAILED' -and $script:rmCalls -eq 0) (Show $r)
    $r = Invoke-Removal 'x' { 'Absent' } { $script:rmCalls++ }
    T 'an answer is matched letter for letter ("Absent" is not an answer)' ($r.State -ceq 'FAILED') (Show $r)
    $script:there = $true
    $r = Invoke-Removal 'x' { if ($script:there) { 'present' } else { 'absent' } } { $script:there = $false }
    T 'a removal that a check AFTERWARDS finds gone is REMOVED' ($r.State -ceq 'REMOVED') (Show $r)
    $script:there = $true
    $r = Invoke-Removal 'x' { if ($script:there) { 'present' } else { 'absent' } } { }
    T 'a removal that returns without error but leaves the item is FAILED, never REMOVED (Strip-MultiString said REMOVED)' ($r.State -ceq 'FAILED' -and $r.Why -match 'still there') (Show $r)
    $script:there = $true
    $r = Invoke-Removal 'x' { if ($script:there) { 'present' } else { 'absent' } } { throw 'Access is denied' }
    T 'a removal that throws is FAILED with its error, never REMOVED (Remove-RegKey and Remove-Path said REMOVED)' ($r.State -ceq 'FAILED' -and $r.Why -match 'still there' -and $r.Why -match 'Access is denied') (Show $r)
    $script:probes = 0
    $r = Invoke-Removal 'x' { $script:probes++; if ($script:probes -eq 1) { 'present' } else { throw 'the key went away mid-read' } } { throw 'Access is denied' }
    T 'a check that fails AFTER the removal is FAILED, naming both errors' ($r.State -ceq 'FAILED' -and $r.Why -match 'could not check afterwards' -and $r.Why -match 'Access is denied' -and $r.Why -match 'mid-read') (Show $r)
    $r = Invoke-Removal 'x' { 'foreign:this one is not the plant' } { $script:rmCalls++ }
    T 'something at that name that is not the plant is kept and said, and is not an error' ($r.State -ceq 'ABSENT' -and $r.Note -ceq 'this one is not the plant' -and $script:rmCalls -eq 0) (Show $r)
    $r = Invoke-Removal 'x' { 'present' } { } { 'absent' }
    T 'a separate check afterwards, when given, is what decides' ($r.State -ceq 'REMOVED') (Show $r)
    $script:there = $true
    $r = Invoke-Removal 'x' { if ($script:there) { 'present:it may not be ours' } else { 'absent' } } { $script:there = $false }
    T 'the plant, with a note: REMOVED, and the note is kept for the reader' ($r.State -ceq 'REMOVED' -and $r.Note -ceq 'it may not be ours') (Show $r)
    $r = Invoke-Removal 'x' { 'present:still configured' } { }
    T 'the plant with a note that will not go: FAILED, the note kept, the answer not echoed as a strange word' ($r.State -ceq 'FAILED' -and $r.Note -ceq 'still configured' -and $r.Why -notmatch 'answers') (Show $r)
    # Defender: every branch of the judgement, with injected readers.
    $p = 'C:\dz_selftest_excl_dir'
    $no = { throw 'no answer' }
    $none = { @{ Found = $false } }
    $has = { @{ Found = $true } }
    T 'Defender: an exclusion list holding the path is present' ((Get-DefenderExclusionAnswer $p { 'D:\x', 'c:\DZ_SELFTEST_EXCL_DIR' } $no $no $no) -ceq 'present') ''
    T 'Defender: a list without it, or no list at all, is absent' (((Get-DefenderExclusionAnswer $p { 'D:\x' } $no $no $no) -ceq 'absent') -and ((Get-DefenderExclusionAnswer $p { } $no $no $no) -ceq 'absent')) ''
    $t = ''; try { [void](Get-DefenderExclusionAnswer $p { 'N/A: Must be an administrator' } $no $no $no) } catch { $t = Get-ErrText $_ }
    T 'Defender: a masked list (N/A ...) is not an answer' ($t -match 'did not show') $t
    T 'Defender: not installed (1060) is absent, with a note' ((Get-DefenderExclusionAnswer $p $no { 'absent' } $no $no) -cmatch '^absent:.*not installed') ''
    $t = ''; try { [void](Get-DefenderExclusionAnswer $p $no { 'present' } { 'Running' } $no) } catch { $t = Get-ErrText $_ }
    T 'Defender: running but not answering is not an answer (FAILED)' ($t -match 'running but did not answer') $t
    T 'Defender: NOT RUNNING with the exclusion still stored is the plant, never absent' ((Get-DefenderExclusionAnswer $p $no { 'present' } { 'Stopped' } $has) -cmatch '^present:.*stored settings still hold') ''
    T 'Defender: not running, stored settings read and without it, is absent with a note' ((Get-DefenderExclusionAnswer $p $no { 'present' } { 'Stopped' } $none) -cmatch '^absent:.*read directly') ''
    $t = ''; try { [void](Get-DefenderExclusionAnswer $p $no { 'present' } { 'Stopped' } { throw 'Access is denied' }) } catch { $t = Get-ErrText $_ }
    T 'Defender: not running and its stored settings unreadable is not an answer (FAILED)' ($t -match 'denied') $t
    $r = Invoke-Removal 'x' { 'absent:Defender is not installed here' } { $script:rmCalls++ }
    T 'not there, with something to say: ABSENT, the note kept, nothing removed' ($r.State -ceq 'ABSENT' -and $r.Note -ceq 'Defender is not installed here' -and $script:rmCalls -eq 0) (Show $r)
    $script:there = $true
    $r = Invoke-Removal 'x' { if ($script:there) { 'present' } else { 'absent' } } { 'output'; Write-Output 'more output'; $script:there = $false }
    T 'output from a removal command does not leak into the answer' (($r -is [hashtable]) -and $r.State -ceq 'REMOVED') (Show $r)

    # --- counting, and the exit code ----------------------------------------
    $script:errors = @(); $script:removed = 0; $script:absent = 0
    Write-Removal (New-Removal 'a' 'REMOVED')
    Write-Removal (New-Removal 'b' 'ABSENT')
    T 'REMOVED and ABSENT are counted and are not errors; the exit is 0' ($script:removed -eq 1 -and $script:absent -eq 1 -and $script:errors.Count -eq 0 -and (Get-TeardownExit $script:errors) -eq 0) ('removed ' + $script:removed + ', absent ' + $script:absent + ', errors ' + $script:errors.Count)
    Write-Removal (New-Removal 'c' 'FAILED' 'still there after the removal')
    T 'one FAILED item is listed with its reason, counted as neither, and makes the exit 1' ($script:errors.Count -eq 1 -and $script:errors[0] -ceq 'c: still there after the removal' -and $script:removed -eq 1 -and $script:absent -eq 1 -and (Get-TeardownExit $script:errors) -eq 1) ($script:errors -join ' | ')
    Write-Removal $null
    T 'a removal that returned no answer is an error, never a silent omission' ($script:errors.Count -eq 2) ($script:errors -join ' | ')

    # --- the source: only Invoke-Removal decides REMOVED or ABSENT -----------
    # Every inline block used to decide for itself, and that is where it went
    # wrong. So outside Invoke-Removal (and this self-test) no line may build
    # an answer or name the two words, and Report, the old printer, is gone.
    $tk = $null; $pe = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$tk, [ref]$pe)
    T 'this script parses' (@($pe).Count -eq 0) (@($pe) -join '; ')
    $allowed = @($ast.FindAll({ param($a) ($a -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and ($a.Name -ceq 'Invoke-Removal' -or $a.Name -ceq 'Write-Removal') }, $true))
    $allowed += @($ast.FindAll({ param($a) ($a -is [System.Management.Automation.Language.IfStatementAst]) -and $a.Clauses.Count -gt 0 -and $a.Clauses[0].Item1.Extent.Text -ceq '$SelfTest' }, $false))
    function Test-InAny {
        param($Node, [object[]]$Regions)
        foreach ($g in $Regions) { if ($Node.Extent.StartOffset -ge $g.Extent.StartOffset -and $Node.Extent.EndOffset -le $g.Extent.EndOffset) { return $true } }
        return $false
    }
    $deciders = @($ast.FindAll({ param($a) ($a -is [System.Management.Automation.Language.CommandAst]) -and ($a.GetCommandName() -ceq 'New-Removal' -or $a.GetCommandName() -ceq 'Report') }, $true) | Where-Object { -not (Test-InAny $_ $allowed) })
    T 'no line outside Invoke-Removal builds an answer (New-Removal) or calls the old Report' ($deciders.Count -eq 0) (@($deciders | ForEach-Object { 'line ' + $_.Extent.StartLineNumber + ': ' + $_.Extent.Text }) -join '; ')
    $words = @($ast.FindAll({ param($a) ($a -is [System.Management.Automation.Language.StringConstantExpressionAst]) -and ($a.Value -ceq 'REMOVED' -or $a.Value -ceq 'ABSENT') }, $true) | Where-Object { -not (Test-InAny $_ $allowed) })
    T 'no line outside Invoke-Removal names REMOVED or ABSENT as an answer' ($words.Count -eq 0) (@($words | ForEach-Object { 'line ' + $_.Extent.StartLineNumber }) -join ', ')
    $silent = @($ast.FindAll({ param($a) ($a -is [System.Management.Automation.Language.CatchClauseAst]) -and $a.Body.Statements.Count -eq 0 }, $true))
    T 'no catch block in this script swallows an error' ($silent.Count -eq 0) (@($silent | ForEach-Object { 'line ' + $_.Extent.StartLineNumber }) -join ', ')

    # --- Windows: the real removers against keys this account is denied -----
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        $everyone = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
        function Set-SelfTestDeny {
            param([string]$Sub, [System.Security.AccessControl.RegistryRights]$Rights, [bool]$Add)
            $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($Sub, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]'ReadPermissions, ChangePermissions')
            if ($null -eq $k) { return }
            try {
                $sec = $k.GetAccessControl()
                $rule = New-Object System.Security.AccessControl.RegistryAccessRule($everyone, $Rights, [System.Security.AccessControl.AccessControlType]::Deny)
                if ($Add) { $sec.AddAccessRule($rule) } else { $sec.RemoveAccessRuleAll($rule) }
                $k.SetAccessControl($sec)
            } finally { $k.Close() }
        }
        function Remove-SelfTestKey {
            param([string]$Name)
            Set-SelfTestDeny ('Software\' + $Name + '\denydel') 'Delete' $false
            Set-SelfTestDeny ('Software\' + $Name + '\denyread') 'QueryValues' $false
            Remove-Item -LiteralPath ('HKCU:\Software\' + $Name) -Recurse -Force -EA Stop
        }
        $stName = 'dz_cleanup_selftest_' + $PID
        $stRoot = 'HKCU:\Software\' + $stName
        Write-Output ('[INFO] -SelfTest makes HKCU\Software\' + $stName + ' (three inert keys, two of them denied to Everyone) and removes it; nothing else on this machine is touched. An interrupted self-test leaves only that key, and the next -SelfTest removes it.')
        $stale = @()
        try { $stale = @(Get-ChildItem -LiteralPath 'HKCU:\Software' -EA Stop | Where-Object { $_.PSChildName -match '^dz_cleanup_selftest_(\d+)$' }) }
        catch { Write-Output ('[NOTE] could not look for keys an interrupted self-test left under HKCU\Software: ' + (Get-ErrText $_)) }
        foreach ($old in $stale) {
            $oldPid = [int]($old.PSChildName -replace '^dz_cleanup_selftest_', '')
            if ($oldPid -ne $PID -and -not (Get-Process -Id $oldPid -EA SilentlyContinue)) {
                try { Remove-SelfTestKey $old.PSChildName; Write-Output ('[INFO] removed HKCU\Software\' + $old.PSChildName + ', left by an interrupted self-test') }
                catch { T ('a key an interrupted self-test left is removed: HKCU\Software\' + $old.PSChildName) $false (Get-ErrText $_) }
            }
        }
        $tmpFile = Join-Path ([IO.Path]::GetTempPath()) ($stName + '.txt')
        try {
            [void](New-Item -Path ($stRoot + '\plain') -Force -EA Stop)
            [void](New-ItemProperty -LiteralPath ($stRoot + '\plain') -Name 'v' -Value 'x' -EA Stop)
            [void](New-ItemProperty -LiteralPath ($stRoot + '\plain') -Name 'list' -PropertyType MultiString -Value @('keep_a', 'dz_selftest_x', 'keep_b') -EA Stop)
            [void](New-Item -Path ($stRoot + '\denydel') -Force -EA Stop)
            [void](New-Item -Path ($stRoot + '\denyread') -Force -EA Stop)
            [void](New-ItemProperty -LiteralPath ($stRoot + '\denyread') -Name 'v' -Value 'x' -EA Stop)
            Set-SelfTestDeny ('Software\' + $stName + '\denydel') 'Delete' $true
            Set-SelfTestDeny ('Software\' + $stName + '\denyread') 'QueryValues' $true
            $script:errors = @(); $script:results.Clear()

            Remove-RegValue ($stRoot + '\plain') 'v' 'a plain value'
            $r = $script:results[$script:results.Count - 1]
            T 'Windows: a real value is REMOVED, and reading it again finds nothing' ($r.State -ceq 'REMOVED' -and -not (Get-RegValue ($stRoot + '\plain') 'v').Found) (Show $r)
            Remove-RegValue ($stRoot + '\plain') 'v' 'a plain value'
            $r = $script:results[$script:results.Count - 1]
            T 'Windows: a value that is not there is ABSENT -- this engine''s not-found answer is recognised' ($r.State -ceq 'ABSENT') (Show $r)
            Remove-RegValue ($stRoot + '\nokey') 'v' 'a value under a key that does not exist'
            $r = $script:results[$script:results.Count - 1]
            T 'Windows: a value under a key that does not exist is ABSENT' ($r.State -ceq 'ABSENT') (Show $r)
            Strip-MultiString ($stRoot + '\plain') 'list' 'dz_selftest' 'a marker element in a list'
            $r = $script:results[$script:results.Count - 1]
            $left = @((Get-RegValue ($stRoot + '\plain') 'list').Data) -join ','
            T 'Windows: a marker element is stripped from a list and the rest are kept in order' ($r.State -ceq 'REMOVED' -and $left -ceq 'keep_a,keep_b') ((Show $r) + ' left: ' + $left)
            Remove-RegValue ($stRoot + '\denyread') 'v' 'a value in a key this account may not read'
            $r = $script:results[$script:results.Count - 1]
            T 'Windows: a value in a key this account may not read is FAILED, never ABSENT' ($r.State -ceq 'FAILED' -and $r.Why -match 'could not tell') (Show $r)
            Remove-RegKey ($stRoot + '\denydel') 'a key this account may not delete'
            $r = $script:results[$script:results.Count - 1]
            T 'Windows: a key this account may not delete is FAILED, never REMOVED, and is still there' ($r.State -ceq 'FAILED' -and $r.Why -match 'still there' -and (Test-Path -LiteralPath ($stRoot + '\denydel'))) (Show $r)
            T 'Windows: those two failures are listed and make the exit 1' ($script:errors.Count -eq 2 -and (Get-TeardownExit $script:errors) -eq 1) ($script:errors -join ' | ')
            Remove-RegKey ($stRoot + '\plain') 'a plain key'
            $r1 = $script:results[$script:results.Count - 1]
            Remove-RegKey ($stRoot + '\plain') 'a plain key'
            $r2 = $script:results[$script:results.Count - 1]
            T 'Windows: a real key is REMOVED, then ABSENT on the next run' ($r1.State -ceq 'REMOVED' -and $r2.State -ceq 'ABSENT') ((Show $r1) + ' / ' + (Show $r2))
            [IO.File]::WriteAllText($tmpFile, 'x')
            Remove-Path $tmpFile 'a temp file'
            $r1 = $script:results[$script:results.Count - 1]
            Remove-Path $tmpFile 'a temp file'
            $r2 = $script:results[$script:results.Count - 1]
            T 'Windows: a real file is REMOVED, then ABSENT on the next run' ($r1.State -ceq 'REMOVED' -and $r2.State -ceq 'ABSENT') ((Show $r1) + ' / ' + (Show $r2))
            $sa = ''; $sp = ''
            try { $sa = Get-ServiceState ('dz_cleanup_selftest_nosvc_' + $PID) } catch { $sa = 'threw: ' + (Get-ErrText $_) }
            try { $sp = Get-ServiceState 'EventLog' } catch { $sp = 'threw: ' + (Get-ErrText $_) }
            T 'Windows: the service manager''s does-not-exist answer (1060) reads absent, and a real service present' ($sa -ceq 'absent' -and $sp -ceq 'present') ('missing: ' + $sa + ', EventLog: ' + $sp)
            $gs = ''
            try { $gs = Get-GuestState } catch { $gs = 'threw: ' + (Get-ErrText $_) }
            T 'Windows: the Guest account (SID -501) is read by SID and answers present or absent' ($gs -ceq 'present' -or $gs -ceq 'absent') $gs
        } catch {
            T 'Windows: the self-test keys could be made' $false (Get-ErrText $_)
        } finally {
            try { if (Test-Path -LiteralPath $stRoot) { Remove-SelfTestKey $stName } } catch { Write-Output ('[NOTE] ' + (Get-ErrText $_)) }
            T ('Windows: HKCU\Software\' + $stName + ' is gone again') (-not (Test-Path -LiteralPath $stRoot)) 'it is inert; the next -SelfTest removes it'
            try { if (Test-Path -LiteralPath $tmpFile) { Remove-Item -LiteralPath $tmpFile -Force -EA Stop } } catch { Write-Output ('[NOTE] ' + (Get-ErrText $_)) }
        }
    } else {
        Write-Output '[SKIP] the registry, file, service and account cases: Windows only (windows-smoke runs them)'
    }

    if ($script:stFails) { Write-Output ('[FAIL] cleanup_selftest -SelfTest: ' + $script:stFails + ' of ' + $script:stCount + ' case(s) failed.'); exit 1 }
    Write-Output ('[OK] cleanup_selftest -SelfTest: ' + $script:stCount + ' case(s).')
    exit 0
}

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host '[FAIL] This must run in an ELEVATED PowerShell -- removing the planted artifacts needs admin.'
    exit 1
}

Write-Host ''
Write-Host '== Removing planted detection-harness artifacts (by marker) =='
Write-Host ''

# --- Registry values (pure adds) -------------------------------------------
# WDigest UseLogonCredential: the harness plants 1 (Windows keeps passwords
# in memory). 1 is removed whoever set it -- it is the unsafe setting -- and
# the line says it may not be ours. Any other value is someone's own choice
# (0 is the hardened one) and is left as it is.
$wdKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
Write-Removal (Invoke-Removal 'WDigest UseLogonCredential = 1 (plaintext creds in RAM)' {
    $d = Get-RegValue $wdKey 'UseLogonCredential'
    if (-not $d.Found) { return 'absent' }
    if ([string]$d.Data -ceq '1') { return 'present:if the detection harness never ran on this PC, this 1 was not ours -- it is how attackers make Windows keep passwords in memory (T1003.001).' }
    return ('foreign:WDigest UseLogonCredential is ' + [string]$d.Data + ', not the harness''s 1; left as it is.')
} { Remove-ItemProperty -LiteralPath $wdKey -Name 'UseLogonCredential' -Force -EA Stop })
Remove-RegValue 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' $MARK               'Run-key backdoor (encoded PowerShell)'
Remove-RegValue 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' ("PS{0}" -f $MARK)  'Run-key backdoor (PS-prefixed)'
Remove-RegValue 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' ("{0}_benign" -f $MARK) 'Run-key benign autorun'
Remove-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls' $MARK 'AppCert DLL'
Remove-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList' $MARK 'Hidden account (UserList)'
# EnableScriptBlockLogging: the harness turns PowerShell logging ON, which
# leaves the machine better protected, and a 1 there cannot be told from an
# owner's or an organisation's own policy. So it is never removed here: it is
# named, and left. (Until 2026-12-10 it was deleted whatever it held.)
$sblKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
try {
    $sbl = Get-RegValue $sblKey 'EnableScriptBlockLogging'
    if ($sbl.Found) { Write-Host ('  [NOTE   ] EnableScriptBlockLogging is ' + [string]$sbl.Data + ' and was left as it is: ' + $LeftByDesign['EnableScriptBlockLogging'] + '.') }
} catch { $errors += ('could not read the EnableScriptBlockLogging policy: ' + (Get-ErrText $_)) }
# UserInitMprLogonScript: removed only when it points at the plant's file.
$envKey = 'HKCU:\Environment'
Write-Removal (Invoke-Removal 'UserInitMprLogonScript logon script (dz_evil.bat)' {
    $d = Get-RegValue $envKey 'UserInitMprLogonScript'
    if (-not $d.Found) { return 'absent' }
    if ([string]$d.Data -match $markRx) { return 'present' }
    return ('foreign:HKCU\Environment UserInitMprLogonScript = ' + [string]$d.Data + ' is NOT the harness''s plant and was left alone -- a logon script nobody set up is a finding (T1037.001); investigate it.')
} { Remove-ItemProperty -LiteralPath $envKey -Name 'UserInitMprLogonScript' -Force -EA Stop })
Remove-RegValue 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' 'ChromeUpdateHelper_dz_selftest' 'Section 18h benign twin Run value (ChromeUpdateHelper_dz_selftest)'
# The Section 18h plant carries a REAL list name, ChromeUpdate, so it is removed
# only when its data is the plant's (dz_selftest_ioc_absent): a ChromeUpdate
# value that is not ours is a real indicator, and evidence -- it is kept.
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
Write-Removal (Invoke-Removal 'Section 18h Run value ChromeUpdate (dz_selftest_ioc_absent)' {
    $d = Get-RegValue $runKey 'ChromeUpdate'
    if (-not $d.Found) { return 'absent' }
    if (Test-HasText ([string]$d.Data) 'dz_selftest_ioc_absent') { return 'present' }
    return ('foreign:HKCU Run value ChromeUpdate = ' + [string]$d.Data + ' is NOT the harness''s plant and was left alone -- it is on ioc_registry.txt; investigate it.')
} { Remove-ItemProperty -LiteralPath $runKey -Name 'ChromeUpdate' -Force -EA Stop })

# --- Registry keys (pure adds) ---------------------------------------------
Remove-RegKey 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe' 'IFEO hijack (notepad.exe)'
Remove-RegKey 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe'   'IFEO hijack (sethc.exe -- sticky-keys backdoor)'
Remove-RegKey ("HKCU:\Software\Classes\CLSID\{0}" -f $comGuid) 'COM CLSID hijack (HKCU InprocServer32)'
Remove-RegKey ("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{0}" -f $cpGuid) 'Rogue credential provider'
Remove-RegKey ("HKLM:\SOFTWARE\Classes\CLSID\{0}" -f $cpGuid) 'Rogue credential provider CLSID'
Remove-RegKey ("HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\{0}" -f $MARK) 'W32Time time provider'
# The HKLM entry is the plant. The HKCU twin exists only if someone signed in
# while it was planted: Windows then records that it ran the component.
Remove-RegKey ("HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\{{{0}}}" -f $MARK) 'Active Setup component'
Remove-RegKey ("HKCU:\Software\Microsoft\Active Setup\Installed Components\{{{0}}}" -f $MARK) 'Active Setup component (this account''s record of having run it)'
Remove-RegKey ("HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify\{0}" -f $MARK) 'Winlogon Notify package'
Remove-RegKey 'HKLM:\SYSTEM\CurrentControlSet\Services\dz_selftest_np' 'Rogue network provider service'

# --- Multi-value lists: strip the marker element, keep the rest ------------
Strip-MultiString 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'Notification Packages'   'dz_selftest_lsa'     'LSA Notification package (dz_selftest_lsa)'
Strip-MultiString 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'Authentication Packages' 'dz_selftest_authpkg' 'LSA Authentication package (dz_selftest_authpkg)'

# NetworkProvider Order is a REG_SZ comma list, not multi-string.
$npKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order'
Write-Removal (Invoke-Removal 'NetworkProvider Order (dz_selftest_np)' {
    $d = Get-RegValue $npKey 'ProviderOrder'
    if (-not $d.Found) { return 'absent' }
    foreach ($p in @(([string]$d.Data) -split ',')) { if ([string]::Equals($p.Trim(), 'dz_selftest_np', [StringComparison]::OrdinalIgnoreCase)) { return 'present' } }
    return 'absent'
} {
    $parts = @(([string](Get-RegValue $npKey 'ProviderOrder').Data) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $kept  = @($parts | Where-Object { -not [string]::Equals($_, 'dz_selftest_np', [StringComparison]::OrdinalIgnoreCase) })
    Set-ItemProperty -LiteralPath $npKey -Name ProviderOrder -Value ($kept -join ',') -Force -EA Stop
})

# --- Clear ONLY if the current value is the plant (never a real value) -----
# AppInit_DLLs loads into every GUI process; a leftover plant here is the most
# damaging item, and we must never re-register or preserve it.
$aiKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
Write-Removal (Invoke-Removal 'AppInit_DLLs (planted DLL)' {
    $d = Get-RegValue $aiKey 'AppInit_DLLs'
    if (-not $d.Found -or -not ([string]$d.Data).Trim()) { return 'absent' }
    if ([string]$d.Data -match $markRx) { return 'present' }
    return ('foreign:AppInit_DLLs = ' + [string]$d.Data + ' is NOT the harness''s plant and was left alone -- a DLL loaded into every program is a finding (T1546.010); investigate it.')
} { Set-ItemProperty -LiteralPath $aiKey -Name 'AppInit_DLLs' -Value '' -Force -EA Stop })

$deskKey = 'HKCU:\Control Panel\Desktop'
Write-Removal (Invoke-Removal 'Malicious screensaver (SCRNSAVE.EXE)' {
    $d = Get-RegValue $deskKey 'SCRNSAVE.EXE'
    if (-not $d.Found -or -not ([string]$d.Data).Trim()) { return 'absent' }
    if ([string]$d.Data -match $markRx) { return 'present' }
    if ([string]$d.Data -match '\\Users\\Public\\|\\Temp\\|\\Downloads\\') { return ('foreign:SCRNSAVE.EXE = ' + [string]$d.Data + ' is NOT the harness''s plant and was left alone -- a screensaver in a folder anyone can write to is a finding (T1546.002); investigate it.') }
    return 'absent'
} { Remove-ItemProperty -LiteralPath $deskKey -Name 'SCRNSAVE.EXE' -Force -EA Stop })

# --- Services --------------------------------------------------------------
# sc.exe delete of a service that is running only marks it; the check after
# then still finds it, and the line says FAILED -- it goes when it stops, or
# at the next restart.
foreach ($svc in @('dz_selftest_fp_svc', 'dz_selftest_flag_svc', 'dz_selftest_ioc_PSEXESVC', 'dz_selftest_SecurityHealthService')) {
    Write-Removal (Invoke-Removal ("Service {0}" -f $svc) { Get-ServiceState $svc } { Invoke-Native 'sc.exe' @('delete', $svc) })
}

# --- Files / directories ---------------------------------------------------
$startupDir = [Environment]::GetFolderPath('Startup')
Remove-Path (Join-Path $startupDir ("{0}.vbs" -f $MARK))        'Startup script (.vbs)'
Remove-Path (Join-Path $startupDir ("{0}_benign.lnk" -f $MARK)) 'Startup benign shortcut (.lnk)'
Remove-Path ("C:\Users\Public\{0}.sys" -f $MARK)               'Fake kernel driver (Public\*.sys)'
Remove-Path 'C:\Users\Public\dz_selftest_evil_com.dll'          'COM hijack DLL (Public)'
Remove-Path 'C:\Users\Public\dz_selftest_flag_svc.exe'          'Flag-service binary (Public)'
# The masquerading plant is a RUNNING copy of ping.exe named svchost.exe;
# stop it by PATH (never by name -- the real svchost instances stay) before
# the directory can be removed. A process that will not stop leaves its
# directory behind, and the line after says FAILED.
Get-Process -Name 'svchost' -EA SilentlyContinue |
    Where-Object { $_.Path -and $_.Path.StartsWith('C:\Users\Public\dz_selftest_masq', [StringComparison]::OrdinalIgnoreCase) } |
    Stop-Process -Force -EA SilentlyContinue
Remove-Path 'C:\Users\Public\dz_selftest_masq'                 'Masquerading svchost.exe directory (Public\dz_selftest_masq)'
# The masquerading-by-parent plants: two more RUNNING copies of ping.exe named
# svchost.exe, and one named wininit.exe (one of each), stopped by PATH --
# never by name: the real wininit.exe is critical, and stopping it stops
# Windows -- before their directories go.
Get-Process -EA SilentlyContinue |
    Where-Object { $_.Path -and ($_.Path.StartsWith('C:\Users\Public\dz_selftest_parent_live\', [StringComparison]::OrdinalIgnoreCase) -or $_.Path.StartsWith('C:\Users\Public\dz_selftest_parent_gone\', [StringComparison]::OrdinalIgnoreCase) -or $_.Path.StartsWith('C:\Users\Public\dz_selftest_onlyone\', [StringComparison]::OrdinalIgnoreCase)) } |
    Stop-Process -Force -EA SilentlyContinue
Remove-Path 'C:\Users\Public\dz_selftest_parent_live'         'Masquerading-by-parent svchost.exe, living parent (Public\dz_selftest_parent_live)'
Remove-Path 'C:\Users\Public\dz_selftest_parent_gone'         'Masquerading-by-parent svchost.exe, exited parent (Public\dz_selftest_parent_gone)'
Remove-Path 'C:\Users\Public\dz_selftest_onlyone'             'Second wininit.exe, one of each (Public\dz_selftest_onlyone)'
# The fake LSASS dump file: removed by name, never the whole folder -- Windows'
# own silent-process-exit dumps would live there, and a real one is evidence.
$lsassFake = Join-Path $env:TEMP 'Silent Process Exit\lsass_dz_selftest.dmp'
Remove-Path $lsassFake                                        'Fake LSASS memory dump, detection self-test (lsass_dz_selftest.dmp)'
# The Section 18a plants are RUNNING copies of ping.exe named after an IOC
# entry and its benign twin; stopped by PATH before their directories go.
Get-Process -EA SilentlyContinue |
    Where-Object { $_.Path -and ($_.Path.StartsWith('C:\dz_selftest_ioc\', [StringComparison]::OrdinalIgnoreCase) -or $_.Path.StartsWith('C:\dz_selftest_ioc_benign\', [StringComparison]::OrdinalIgnoreCase)) } |
    Stop-Process -Force -EA SilentlyContinue
if (Test-Path -LiteralPath 'C:\dz_selftest_ioc' -PathType Container) { Start-Sleep -Milliseconds 500 }
Remove-Path 'C:\dz_selftest_ioc'                                'IOC-named process directory (dz_selftest_ioc)'
Remove-Path 'C:\dz_selftest_ioc_benign'                         'Benign twin process directory (dz_selftest_ioc_benign)'
Remove-Path (Join-Path $env:TEMP 'dz_selftest_ioc_twin')        'Section 18d benign twin folder (%TEMP%\dz_selftest_ioc_twin)'
# Section 14's archive-staging plants: inert bytes shaped like a RAR volume
# set, and a plain zip, in their own folder under Public. Removed by folder.
Remove-Path 'C:\Users\Public\dz_selftest_arch'                  'Archive-staging plant folder (dz_selftest_arch)'
# The Section 18d plant sits at a REAL listed staging path, %TEMP%\beacon.bin,
# so it is removed only when it holds the marker: a beacon.bin that is not ours
# is a real indicator, and evidence -- it is kept. One that cannot be read is
# FAILED: whether it is ours cannot be told.
$beacon = Join-Path $env:TEMP 'beacon.bin'
Write-Removal (Invoke-Removal 'Section 18d staging plant (%TEMP%\beacon.bin)' {
    Get-MarkedFileState $beacon $MARK ($beacon + ' is NOT the harness''s plant and was left alone -- it is on ioc_file_paths.txt; investigate it.')
} { Remove-Item -LiteralPath $beacon -Force -EA Stop })
Remove-Path 'C:\Program Files\dz selftest fp'                   'FP-service directory'
Remove-Path 'C:\dz_selftest_excl_dir'                           'Defender exclusion directory'
Remove-Path (Join-Path $OutDir 'baseline.snapshot')            'Seeded baseline snapshot'
# A harness run BEFORE the -selftest quarantine seeded its baseline into the
# real output dir. That snapshot is captured pre-plant, so it carries no marker
# and is indistinguishable from a user's own -baseline capture -- deleting it
# could destroy real data, so it is reported, never removed.
$stray = 'C:\SecurityAudit\baseline.snapshot'
if (Test-Path -LiteralPath $stray) {
    Write-Host ("  [NOTE   ] {0} exists. If you never ran the audit with -baseline yourself, a pre-quarantine harness run seeded it and your next real run would diff against test state: delete it, or re-run with -baseline to recapture." -f $stray)
}

# --- HOSTS: drop only the marker lines -------------------------------------
# A missing HOSTS file is ABSENT. A cleanup that FAILED is an error (exit 1):
# the recovery script must not report a plant it could not remove as gone.
$hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
Write-Removal (Invoke-Removal 'HOSTS entries (DNS hijack line; the 18f IOC domain and its twin)' {
    if ([string]::Equals((Get-ItemState $hostsPath), 'absent', [StringComparison]::Ordinal)) { return 'absent' }
    if (Test-HasText ([IO.File]::ReadAllText($hostsPath)) $MARK) { return 'present' }
    return 'absent'
} { [void](Remove-HostsMarkerLines -Path $hostsPath -Marker $MARK) })

# --- PowerShell profile: delete ONLY if it is the planted download cradle ---
$psProfile = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'WindowsPowerShell\Microsoft.PowerShell_profile.ps1'
Write-Removal (Invoke-Removal 'PowerShell profile (planted download cradle)' {
    Get-MarkedFileState $psProfile $MARK ('the PowerShell profile ' + $psProfile + ' is a real one (it does not carry the marker) and was left untouched.')
} { Remove-Item -LiteralPath $psProfile -Force -EA Stop })

# --- Reset-to-safe-default settings (exact known plant targets) ------------
# Guest account: the harness enables it (net user guest /active:yes); the
# default on modern Windows is disabled. Read and named by its SID, so this
# also works where the account is called something else.
Write-Removal (Invoke-Removal 'Guest account (SID -501) enabled: net user guest /active:no' { Get-GuestState } { Invoke-Native 'net.exe' @('user', (Get-GuestName), '/active:no') })

# Firewall Private profile: the harness disables it; re-enable.
Write-Removal (Invoke-Removal 'Firewall Private profile turned off (re-enable)' {
    $fw = Get-NetFirewallProfile -Profile Private -EA Stop
    if ([string]::Equals([string]$fw.Enabled, 'False', [StringComparison]::OrdinalIgnoreCase)) { return 'present' }
    return 'absent'
} { Set-NetFirewallProfile -Profile Private -Enabled True -EA Stop })

# Defender exclusion path.
# Judged by Get-DefenderExclusionAnswer (above, with its reasons).
Write-Removal (Invoke-Removal 'Defender exclusion (C:\dz_selftest_excl_dir)' {
    Get-DefenderExclusionAnswer 'C:\dz_selftest_excl_dir' {
        if (-not (Get-Command -Name 'Get-MpPreference' -EA SilentlyContinue)) { throw 'Defender''s PowerShell module is not available' }
        (Get-MpPreference -EA Stop).ExclusionPath
    } { Get-ServiceState 'WinDefend' } { [string](Get-Service -Name 'WinDefend' -EA Stop).Status } {
        Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths' 'C:\dz_selftest_excl_dir'
    }
} { Remove-MpPreference -ExclusionPath 'C:\dz_selftest_excl_dir' -EA Stop })

# netsh portproxy tunnel (Volt Typhoon IOC shape). Read where Windows stores
# the rule (value name = listen address/port), not netsh's printed table; the
# harness removes it with: netsh interface portproxy delete v4tov4
# listenport=53219 listenaddress=127.0.0.1
$ppKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\PortProxy\v4tov4\tcp'
Write-Removal (Invoke-Removal 'netsh portproxy tunnel (127.0.0.1 port 53219)' { Get-RegValueState $ppKey '127.0.0.1/53219' } {
    Invoke-Native 'netsh.exe' @('interface', 'portproxy', 'delete', 'v4tov4', 'listenport=53219', 'listenaddress=127.0.0.1')
})

# Section 5 reads a signed-out account from a COPY of its registry mounted as
# HKU\dz_sec_<pid>_<n>. An interrupted run can leave such a mount (harmless:
# it is a copy) and its temp folder; unload and delete both.
$mounted = @()
try { $mounted = @([Microsoft.Win32.Registry]::Users.GetSubKeyNames() | Where-Object { $_ -match '^dz_sec_\d+_\d+$' }) }
catch { $errors += ('could not list HKU to look for a mounted registry copy: ' + (Get-ErrText $_)) }
foreach ($m in $mounted) {
    Write-Removal (Invoke-Removal ('mounted registry copy HKU\' + $m) {
        if (@([Microsoft.Win32.Registry]::Users.GetSubKeyNames()) -contains $m) { return 'present' }
        return 'absent'
    } { Invoke-Native 'reg.exe' @('unload', ('HKU\' + $m)) })
}
$hiveDirs = @()
try { $hiveDirs = @(Get-ChildItem -LiteralPath ([IO.Path]::GetTempPath()) -Force -Filter 'dz_hive_*' -EA Stop) }
catch { $errors += ('could not list the temp folder to look for registry copy folders: ' + (Get-ErrText $_)) }
foreach ($d in $hiveDirs) {
    # Never follow a link: a junction named dz_hive_* would aim this recursive
    # delete elsewhere. A folder that cannot be looked through completely is
    # refused too: a link could be in the part that was not seen.
    if ([int]$d.Attributes -band 0x400) { $errors += ('refused ' + $d.FullName + ': it is a link, not a folder the audit made'); continue }
    $links = $null
    try { $links = @(Get-ChildItem -LiteralPath $d.FullName -Recurse -Force -EA Stop | Where-Object { [int]$_.Attributes -band 0x400 }) }
    catch { $errors += ('refused ' + $d.FullName + ': could not look through it for links (' + (Get-ErrText $_) + ')'); continue }
    if ($links.Count) { $errors += ('refused ' + $d.FullName + ': it holds a link, not a folder the audit made'); continue }
    $dPath = $d.FullName
    Write-Removal (Invoke-Removal ('registry copy folder ' + $d.Name) { Get-ItemState $dPath } {
        try { Remove-Item -LiteralPath $dPath -Recurse -Force -EA Stop }
        catch { throw ((Get-ErrText $_) + ' -- a copy may still be mounted from it; restart, then re-run this') }
    })
}

Write-Host ''
Write-Host ("== Teardown complete: {0} removed, {1} already absent, {2} failed ==" -f $removed, $absent, $errors.Count)
if ($errors.Count) {
    Write-Host ''
    Write-Host ("[WARNING] {0} item(s) could not be removed, or could not be checked -- review:" -f $errors.Count)
    $errors | ForEach-Object { Write-Host ("  - " + $_) }
}
elseif ($removed -eq 0) {
    Write-Host 'Nothing planted was found -- the machine is clean of detection-harness artifacts.'
}
exit (Get-TeardownExit $errors)
