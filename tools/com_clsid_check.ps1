# com_clsid_check.ps1 -- HKCU COM CLSID InprocServer32 overrides (T1546.015).
# Invoked from Section 18.
#
# A per-user CLSID whose InprocServer32 points at a DLL outside System32 is
# userland COM hijacking: the next process to instantiate that class loads the
# attacker's DLL, with no file dropped in a startup folder and no registry Run
# key. This check enumerates them and grades each one.
#
# EXTRACTED FROM THE BATS (was 33 echo lines into %PSRUN% in each). CLAUDE.md's
# rule -- a block with if/elseif nesting belongs in a tools/*.ps1 -- applies
# sharply here: the admin copy left `)` bare while the noAdmin copy escaped
# every one as `^)`, so the same logic had to be hand-maintained twice with
# different escaping, around a `$why =` assignment containing a nested
# if/elseif chain. Here there is no cmd escaping and the whole rule is
# self-testable.
#
# WHAT CHANGED, AND WHY -- "the file is missing" is not "you are compromised".
#
# A field report (2026-09-06) raised
#   [WARNING][T1546.015] Suspicious COM CLSID overrides (3):
#     {06B74C04-...} -> ...\AppData\Local\BraveSoftware\Update\1.3.361.151\psuser_64.dll   [no-file]
# on a clean machine. Brave's updater (Omaha, as used by Chrome and Edge too)
# registers these CLSIDs and leaves the registration behind when it rolls to a
# new version directory. The DLL is gone; the key is not.
#
# The check already had a vendor tier -- the same report shows
# "[INFO][T1546.015] Vendor-registered user CLSID overrides (1, expected)" for
# an Adobe DLL -- and Brave is in the $trusted signer list. But that list is
# consulted only on the Authenticode SIGNER, and a file that does not exist has
# no signer, so the vendor tier was unreachable for exactly the entries that
# needed it. Absence of evidence was read as evidence.
#
# So a registration whose file is genuinely missing now goes to its own bucket:
#
#   missing file, path under \Temp\ \Downloads\ \Users\Public\   WARNING (unchanged)
#   missing file, anywhere else                                  INFO, itemised
#
# That asymmetry is the same one proc_path_grade uses, and it is what keeps the
# detection harness honest: its plant is C:\Users\Public\dz_selftest_evil_com.dll,
# which the plant deliberately never creates -- so it is graded through this
# very branch and MUST stay WARNING because \Users\Public\ is a staging path.
#
# The INFO line still says what it means. A dangling registration cannot load
# anything as it stands, but it would become live the moment a file appeared at
# that path, and a reader deserves to know it is there.
#
# ALSO FIXED: "[no-file]" used to mean only "Get-AuthenticodeSignature threw",
# which is equally true of a quoted value, an unexpanded %SystemRoot%, an NT
# \??\ prefix, or a bare module name. logon_persistence.ps1 and
# service_signature_check.ps1 (retired 2026-12-20) both carried header comments recording that exact
# false alarm in sibling checks. The path is now normalised the same way and
# existence is tested explicitly, so "no-file" means what it says.
#
# MARKER: severity word to $MarkerDir\dz_com.txt; caller raises via
# :dz_finding. Vendor and stale entries write no marker.
#
# A KEY THAT COULD NOT BE READ IS NOT A CLEAN ONE (2026-11-23). The walk used
# Test-Path on the root, Get-ChildItem -EA SilentlyContinue and a silenced
# InprocServer32 read, so a CLSID tree, or entries in it, that could not be
# read printed "[OK] No user-level COM CLSID overrides." Now a missing root or
# a CLSID with no InprocServer32 is the ordinary answer; anything that could
# not be read is counted and named in "[WARNING] ... NOT performed in full",
# writes dz_com_gap.txt (its own row), and no [OK] is printed over it.
# dz_com_done.txt is written last.
#
# Windows PowerShell 5.1 compatible. Read-only. Executed by helpers-ps51.

[CmdletBinding()]
param(
    [string]$MarkerDir = $env:TEMP,
    [int]$MaxReport = 15,
    # Only CI changes this: a throwaway key standing in for the user's CLSID
    # tree, so a key that cannot be read runs through the real walker.
    [string]$Root = 'HKCU:\Software\Classes\CLSID',
    [switch]$SelfTest
)

$ErrorActionPreference = 'Continue'

function Write-Marker {
    param([string]$Sev, [string]$Name = 'com')
    if ($Sev -eq 'OK') { return }
    # The marker IS the route to the findings ledger: a failed write here turns
    # a real finding into a CLEAN section. Create the directory rather than
    # assume it -- an -EA SilentlyContinue on this write cost a field test its
    # finding.
    if (-not (Test-Path -LiteralPath $MarkerDir)) {
        New-Item -ItemType Directory -Path $MarkerDir -Force -EA SilentlyContinue | Out-Null
    }
    Set-Content -LiteralPath (Join-Path $MarkerDir ("dz_{0}.txt" -f $Name)) -Value $Sev -Encoding ASCII
}

# PURE. Whether a failed Get-Item said "this key does not exist".
function Test-KeyMissing {
    param($Err)
    if ($null -eq $Err) { return $false }
    $x = $Err.Exception
    $d = 0
    while ($null -ne $x -and $d -lt 6) { if ($x -is [System.Management.Automation.ItemNotFoundException]) { return $true }; $x = $x.InnerException; $d++ }
    return ([string]$Err.FullyQualifiedErrorId -like 'PathNotFound*')
}

# PURE. A named property of a Get-ItemProperty result, or $null (a key with
# no values gives back nothing at all).
function Get-PropValue {
    param($Obj, [string]$Name)
    if ($null -eq $Obj) { return $null }
    $pp = $Obj.PSObject.Properties[$Name]
    if ($null -eq $pp) { return $null }
    return $pp.Value
}

# PURE. The closing line(s): [OK] only when nothing was flagged, stale or
# vendor AND every key was read; otherwise a gap line that names what was not.
function Get-ClsidSummary {
    param([int]$Flagged, [int]$Stale, [int]$Vendor, [string[]]$Unread)
    $u = @($Unread | Where-Object { $_ })
    $out = @()
    if ($u.Count -gt 0) {
        $names = (@($u | Select-Object -First 3) -join '; ') + $(if ($u.Count -gt 3) { '; and ' + ($u.Count - 3) + ' more' } else { '' })
        $out += ('[WARNING] COM CLSID override check NOT performed in full -- ' + $u.Count + ' key(s) could not be read (' + $names + '), so a COM hijack registered there would go unseen (T1546.015).')
    } elseif ($Flagged -eq 0 -and $Stale -eq 0 -and $Vendor -eq 0) {
        $out += '[OK] No user-level COM CLSID overrides.'
    }
    return @{ Lines = $out; Gap = ($u.Count -gt 0) }
}

# Ported verbatim from the bat block.
$script:Trusted = '\bMicrosoft\b|\bAdobe\b|\bBrave\b|\bGoogle\b|\bMozilla\b|\bWinSCP\b|\bCisco\b|\bCitrix\b|\bLogitech\b|\bVMware\b|\bDropbox\b|\bZoom\b|\bApple\b|\bNVIDIA\b|\bIntel\b|\bRealtek\b|\bLenovo\b|\bHP Inc\b|\bDell\b'
$script:BadPathRx = '\\Temp\\|\\Downloads\\|\\Users\\Public\\'
$script:SkipPathRx = 'Microsoft|Windows|System32'

# Script-scope so the self-test can set it: GetFolderPath('System') is empty on
# a non-Windows host, which would make the bare-module-name case untestable
# anywhere but Windows.
$script:System32 = [Environment]::GetFolderPath('System')
if (-not $script:System32 -and $env:SystemRoot) { $script:System32 = $env:SystemRoot.TrimEnd('\') + '\System32' }

function Resolve-DllPath {
    # Normalise before judging. Without this, a perfectly good quoted or
    # env-var path reads as "no-file".
    param([string]$Raw)
    if (-not $Raw) { return '' }
    $p = [Environment]::ExpandEnvironmentVariables($Raw.Trim().Trim('"'))
    if ($p -match '^\\\?\?\\') { $p = $p.Substring(4) }
    if ($p -match '^\\SystemRoot\\' -and $env:SystemRoot) { $p = $env:SystemRoot.TrimEnd('\') + '\' + $p.Substring(12) }
    # A bare module name is resolved by the loader against System32, not
    # against the audit's working directory. Resolving it against the working
    # directory is what made a legitimate signed handler read as "not found" in
    # a sibling check (logon_persistence.ps1).
    if ($p -and $p -notmatch '[\\/]' -and $script:System32) {
        $p = $script:System32.TrimEnd('\') + '\' + $p
    }
    return $p
}

# Injectable so the self-test needs no registry, no files and no certificates.
$script:ExistsProbe = { param($p) Test-Path -LiteralPath $p -PathType Leaf }
$script:SigProbe    = { param($p) $s = $null; try { $s = Get-AuthenticodeSignature -LiteralPath $p -EA Stop } catch {}; return $s }
$script:CertProbe   = { param($c) try { return [bool](Test-Certificate -Cert $c -EA Stop) } catch { return $true } }

# Where a path from data points: 'local' (a plain drive-letter path on a
# drive that is on this PC -- the only kind that may be opened), 'remote'
# (a network or device path -- anything that begins \\ and is not a plain
# \\?\C:\ form -- or a drive letter Windows reports as a network drive),
# 'absent' (a drive letter that is not there for THIS token -- a USB stick
# gone, or a user's mapped drive an elevated audit does not see: nothing
# can be opened), or 'odd' (relative, a stream, a wildcard,
# a drive of unknown type). The path came from data
# somebody else can write (a registry value, a task, a process's own report
# of itself, an event). Opening \\host\share\x -- or a path on a mapped
# drive -- makes this audit connect to that computer and offer it the
# signed-in account's credentials, from an elevated process, and breaks
# -readonly's "no network connections". The drive's type is read from the
# table Windows keeps of its drives: no file is opened and nothing is sent.
# Not closed: a link on a local drive that leads to a server. A self-test
# names the drive type in $script:DriveKindProbe (letter -> type word);
# live, Windows is asked.
function Get-PathLocality {
    param([string]$Path)
    $p = [string]$Path
    if ($p -cmatch '\A\\\\\?\\[A-Za-z]:\\') {
        if ($p.Contains('/') -or $p -cmatch '\\\.\.(\\|\z)') { return 'odd' }
        $p = $p.Substring(4)
    }
    $p = $p.Replace('/', '\')
    if ($p -cmatch '\A\\\\' -or $p -cmatch '\A\\\?\?\\UNC\\') { return 'remote' }
    if ($p.Length -lt 3 -or $p.Length -gt 32000) { return 'odd' }
    if ($p -cnotmatch '\A[A-Za-z]:\\') { return 'odd' }
    if ($p.Substring(2) -cmatch '[*?"<>|:\x00-\x1F]') { return 'odd' }
    $k = ''
    try {
        if ($script:DriveKindProbe) { $k = [string](& $script:DriveKindProbe $p.Substring(0, 1)) }
        else { $k = [string]([IO.DriveInfo]$p.Substring(0, 1)).DriveType }
    } catch { $k = '' }
    if ($k -ceq 'Fixed' -or $k -ceq 'Removable' -or $k -ceq 'Ram' -or $k -ceq 'CDRom') { return 'local' }
    if ($k -ceq 'Network') { return 'remote' }
    if ($k -ceq 'NoRootDirectory') { return 'absent' }
    return 'odd'
}

# May this path be opened? Only a 'local' one (Get-PathLocality). A caller
# that opens a \\?\C:\... form opens the same file, on the same drive
# (written with backslashes and no .. in it, which Windows takes as a
# literal name; \\.\C:\ and //?/C:/ are not accepted, because there a ..
# is resolved and can lead off the drive).
function Test-LocalFilePath {
    param([string]$Path)
    return ((Get-PathLocality $Path) -ceq 'local')
}

function Get-ClsidVerdict {
    # Returns @{ Bucket = 'vendor'|'stale'|'flagged'; Label = <string> }.
    param([string]$Guid, [string]$RawPath)
    $path = Resolve-DllPath -Raw $RawPath
    $bad  = ($path -match $script:BadPathRx) -or ($RawPath -match $script:BadPathRx)

    # A registration that names a network path is a finding by itself, and
    # asking whether the file is there would connect to that computer.
    # A drive letter that is not there, or a relative value, cannot load
    # either and is not opened: it is the dangling registration below.
    $loc = Get-PathLocality $path
    # The value as written too: \??\UNC\host\... loses its prefix above.
    $rawLoc = Get-PathLocality ([Environment]::ExpandEnvironmentVariables(([string]$RawPath).Trim().Trim('"')))
    if ($loc -ceq 'remote' -or $rawLoc -ceq 'remote') { return @{ Bucket = 'flagged'; Label = 'not-on-a-local-drive not-opened' } }
    # A form that is neither: rooted with no drive (\x.dll loads from the
    # process's current drive), C:x.dll, a stream, a \\?\ form with .. in
    # it. It was not opened, and "cannot load" would be a guess.
    if ($loc -ceq 'odd' -and ($path -cmatch '\A[\\/]' -or $path -cmatch ':')) { return @{ Bucket = 'flagged'; Label = 'path-form-not-opened' } }
    if ($loc -cne 'local' -or -not (& $script:ExistsProbe $path)) {
        # THE BRAVE CASE. A registration pointing at a file that is not there
        # cannot load anything -- unless the path is somewhere an attacker
        # stages payloads, in which case a dangling registration is exactly
        # what pre-staging looks like and it keeps its WARNING.
        if ($bad) { return @{ Bucket = 'flagged'; Label = 'no-file bad-path' } }
        return @{ Bucket = 'stale'; Label = 'no-file' }
    }

    $sig = & $script:SigProbe $path
    $certIssue = ''
    if ($sig -and $sig.SignerCertificate) {
        if (-not (& $script:CertProbe $sig.SignerCertificate)) { $certIssue = 'cert-invalid' }
        if ($certIssue -eq '' -and $sig.SignerCertificate.NotAfter -lt (Get-Date) -and -not $sig.TimeStamperCertificate) {
            $certIssue = 'cert-expired'
        }
    }
    $valid   = ($sig -and $sig.Status -eq 'Valid')
    $trusted = ($valid -and $sig.SignerCertificate.Subject -match $script:Trusted)

    if ($valid -and $trusted -and -not $bad -and $certIssue -eq '') {
        $cn = (($sig.SignerCertificate.Subject -split ',')[0]) -replace '^CN=', ''
        return @{ Bucket = 'vendor'; Label = ('signed: ' + $cn) }
    }
    $why = ''
    if ($certIssue) { $why = if ($trusted) { 'trusted-but-' + $certIssue } else { $certIssue } }
    elseif ($valid) { $why = if ($trusted) { 'trusted-signer' } else { 'unexpected-signer' } }
    elseif ($sig -and $sig.Status -eq 'NotSigned') { $why = 'unsigned' }
    elseif ($sig) { $why = [string]$sig.Status }
    else { $why = 'unreadable' }
    if ($bad) { $why = $why + ' bad-path' }
    return @{ Bucket = 'flagged'; Label = $why }
}

function Get-ClsidOverrides {
    # Emits @{ Guid; Raw } for each HKCU CLSID carrying an InprocServer32
    # default value outside the Windows/System32 tree. Written straight to the
    # pipeline: `return $out` on an empty array yields $null and the caller's
    # @($null) is a one-element array holding null (see hosts_check.ps1 and
    # module_inspect.ps1 #201 for what that costs).
    # Every key that could not be read is added to $script:ClsidUnread, named.
    param([string]$Root = 'HKCU:\Software\Classes\CLSID')
    $script:ClsidUnread = New-Object System.Collections.ArrayList
    $oneLine = { param($e) $m = ([string]$e.Exception.Message -replace '[\r\n\t]+', ' ').Trim(); if (-not $m) { $m = 'no message' }; if ($m.Length -gt 120) { $m = $m.Substring(0, 120) + '...' }; $m }
    try { $null = Get-Item -LiteralPath $Root -ErrorAction Stop }
    catch {
        if (-not (Test-KeyMissing $_)) { [void]$script:ClsidUnread.Add(('the CLSID tree: ' + (& $oneLine $_))) }
        return
    }
    $errs = $null
    $kids = @(Get-ChildItem -LiteralPath $Root -ErrorAction SilentlyContinue -ErrorVariable errs)
    foreach ($e in @($errs)) {
        if ($null -eq $e) { continue }
        # An error record with no target still names SOMETHING unread: never
        # let a Split-Path on an empty string drop it.
        $tgt = [string]$e.TargetObject
        $nm = $(if ($tgt) { Split-Path -Leaf $tgt } else { 'an entry of the CLSID tree' })
        [void]$script:ClsidUnread.Add(($nm + ': ' + (& $oneLine $e)))
    }
    foreach ($k in $kids) {
        $ipath = "$($k.PSPath)\InprocServer32"
        # A CLSID with no InprocServer32 is not an in-process override at all;
        # one whose InprocServer32 could not be read is named, not passed.
        try { $null = Get-Item -LiteralPath $ipath -ErrorAction Stop }
        catch {
            if (-not (Test-KeyMissing $_)) { [void]$script:ClsidUnread.Add(($k.PSChildName + ': ' + (& $oneLine $_))) }
            continue
        }
        $sv = $null
        try { $sv = Get-ItemProperty -LiteralPath $ipath -ErrorAction Stop }
        catch { [void]$script:ClsidUnread.Add(($k.PSChildName + ': ' + (& $oneLine $_))); continue }
        $dll = [string](Get-PropValue $sv '(default)')
        if (-not $dll) { continue }
        if ($dll -match $script:SkipPathRx) { continue }
        New-Object PSObject -Property @{ Guid = $k.PSChildName; Raw = $dll }
    }
}

# ---------------------------------------------------------------------------
if ($SelfTest) {
    $fails = 0
    function T { param([string]$Name, [bool]$Ok, [string]$Got)
        if ($Ok) { Write-Output "[OK]   $Name" } else { Write-Output "[FAIL] $Name$(if($Got){": $Got"})"; $script:fails++ }
    }
    function FakeSig {
        param([string]$Status, [string]$Subject, [datetime]$NotAfter = ([datetime]'2099-01-01'), $Stamp = $null)
        $cert = New-Object PSObject -Property @{ Subject = $Subject; NotAfter = $NotAfter }
        return (New-Object PSObject -Property @{ Status = $Status; SignerCertificate = $cert; TimeStamperCertificate = $Stamp })
    }
    $script:CertProbe = { param($c) $true }
    # The pretend PC: every drive is a local disk but Z:, which is mapped.
    $script:DriveKindProbe = { param($l) if ($l -eq 'Z') { 'Network' } else { 'Fixed' } }

    # --- a path that is not on this PC is never opened ----------------------
    foreach ($np in @('\\198.51.100.7\share\x.dll', '\\host@SSL\DavWWWRoot\x.dll', '\??\UNC\host\share\x.dll', '\\?\UNC\host\share\x.dll', '\\.\pipe\x', 'Z:\tools\x.dll', '//host/share/x.dll')) {
        $script:touched = 0
        $script:ExistsProbe = { param($p) $script:touched++; $true }
        $script:SigProbe    = { param($p) $script:touched++; FakeSig -Status 'Valid' -Subject 'CN=Microsoft Corporation' }
        $v = Get-ClsidVerdict -Guid '{n}' -RawPath $np
        T ('a registration naming ' + $np + ' is a finding and nothing is opened') `
          ($v.Bucket -eq 'flagged' -and $v.Label -eq 'not-on-a-local-drive not-opened' -and $script:touched -eq 0) "$($v.Bucket)/$($v.Label) touched=$($script:touched)"
    }

    $script:DriveKindProbe = { param($l) if ($l -eq 'Z') { 'Network' } elseif ($l -eq 'Q') { 'NoRootDirectory' } else { 'Fixed' } }
    foreach ($ap in @('\ProgramData\evil.dll', 'C:evil.dll', 'C:\a\x.dll:s', '\\?\C:\a\..\x.dll')) {
        $script:touched = 0
        $script:ExistsProbe = { param($p) $script:touched++; $true }
        $v = Get-ClsidVerdict -Guid '{a}' -RawPath $ap
        T ('a registration naming ' + $ap + ' is flagged as a form that was not opened') ($v.Bucket -eq 'flagged' -and $v.Label -eq 'path-form-not-opened' -and $script:touched -eq 0) "$($v.Bucket)/$($v.Label) touched=$($script:touched)"
    }
    foreach ($ap in @('//?/C:/a/../x.dll', '\\.\C:\a\x.dll', '\\.\C:\..\pipe\x', '\\?\GLOBALROOT\Device\Mup\h\s\x.dll')) {
        $script:touched = 0
        $script:ExistsProbe = { param($p) $script:touched++; $true }
        $v = Get-ClsidVerdict -Guid '{a}' -RawPath $ap
        T ('a registration naming ' + $ap + ' is a device form: a finding, and nothing is opened') ($v.Bucket -eq 'flagged' -and $v.Label -eq 'not-on-a-local-drive not-opened' -and $script:touched -eq 0) "$($v.Bucket)/$($v.Label) touched=$($script:touched)"
    }
    $script:touched = 0
    $script:ExistsProbe = { param($p) $script:touched++; $false }
    $v = Get-ClsidVerdict -Guid '{a}' -RawPath '\\?\C:\a\x.dll'
    T 'a \\?\C:\ form with backslashes and no .. is asked for like the drive path it is' ($script:touched -eq 1 -and $v.Label -eq 'no-file') "$($v.Bucket)/$($v.Label) touched=$($script:touched)"
    foreach ($ap in @('Q:\PortableApps\x.dll', 'sub\x.dll')) {
        $script:touched = 0
        $script:ExistsProbe = { param($p) $script:touched++; $true }
        $v = Get-ClsidVerdict -Guid '{a}' -RawPath $ap
        T ('a registration naming ' + $ap + ' (a drive that is not there, or no drive at all) is the dangling kind, and nothing is opened') ($v.Bucket -eq 'stale' -and $script:touched -eq 0) "$($v.Bucket)/$($v.Label) touched=$($script:touched)"
    }

    # --- THE FIELD FALSE POSITIVE -----------------------------------------
    $script:ExistsProbe = { param($p) $false }
    $script:SigProbe    = { param($p) $null }
    $v = Get-ClsidVerdict -Guid '{06B74C04}' -RawPath 'C:\Users\alice\AppData\Local\BraveSoftware\Update\1.3.361.151\psuser_64.dll'
    T "Brave's stale updater CLSID is context, not a finding" `
      ($v.Bucket -eq 'stale' -and $v.Label -eq 'no-file') "$($v.Bucket)/$($v.Label)"

    # --- ...and the harness plant, which must NOT be downgraded with it ----
    $v = Get-ClsidVerdict -Guid '{dead1111}' -RawPath 'C:\Users\Public\dz_selftest_evil_com.dll'
    T 'the harness plant under \Users\Public\ stays a WARNING' `
      ($v.Bucket -eq 'flagged' -and $v.Label -eq 'no-file bad-path') "$($v.Bucket)/$($v.Label)"
    foreach ($p in @('C:\Windows\Temp\x.dll', 'C:\Users\u\Downloads\x.dll')) {
        $v = Get-ClsidVerdict -Guid '{g}' -RawPath $p
        T "a missing DLL under $(Split-Path -Parent $p) stays a WARNING" ($v.Bucket -eq 'flagged') "$($v.Bucket)/$($v.Label)"
    }

    # --- present files keep every existing verdict -------------------------
    $script:ExistsProbe = { param($p) $true }
    $script:SigProbe = { param($p) FakeSig -Status 'Valid' -Subject 'CN=Adobe Inc., O=Adobe' }
    $v = Get-ClsidVerdict -Guid '{a}' -RawPath 'C:\Program Files (x86)\Adobe\x.dll'
    T 'a present, validly-signed trusted vendor DLL is the INFO vendor tier' `
      ($v.Bucket -eq 'vendor' -and $v.Label -eq 'signed: Adobe Inc.') "$($v.Bucket)/$($v.Label)"

    $script:SigProbe = { param($p) FakeSig -Status 'NotSigned' -Subject '' }
    $v = Get-ClsidVerdict -Guid '{b}' -RawPath 'C:\ProgramData\app\x.dll'
    T 'a present unsigned DLL is still flagged' ($v.Bucket -eq 'flagged' -and $v.Label -eq 'unsigned') "$($v.Bucket)/$($v.Label)"

    $script:SigProbe = { param($p) FakeSig -Status 'Valid' -Subject 'CN=Totally Legit Ltd' }
    $v = Get-ClsidVerdict -Guid '{c}' -RawPath 'C:\ProgramData\app\x.dll'
    T 'a present DLL signed by an untrusted signer is flagged' `
      ($v.Bucket -eq 'flagged' -and $v.Label -eq 'unexpected-signer') "$($v.Bucket)/$($v.Label)"

    $script:SigProbe = { param($p) FakeSig -Status 'Valid' -Subject 'CN=Adobe Inc.' }
    $v = Get-ClsidVerdict -Guid '{d}' -RawPath 'C:\Users\Public\x.dll'
    T 'a trusted signer in a staging path is still flagged' `
      ($v.Bucket -eq 'flagged' -and $v.Label -eq 'trusted-signer bad-path') "$($v.Bucket)/$($v.Label)"

    $script:SigProbe = { param($p) FakeSig -Status 'Valid' -Subject 'CN=Adobe Inc.' -NotAfter ([datetime]'2001-01-01') }
    $v = Get-ClsidVerdict -Guid '{e}' -RawPath 'C:\ProgramData\app\x.dll'
    T 'an expired certificate with no timestamp is flagged, label preserved' `
      ($v.Bucket -eq 'flagged' -and $v.Label -eq 'trusted-but-cert-expired') "$($v.Bucket)/$($v.Label)"

    $script:SigProbe  = { param($p) FakeSig -Status 'Valid' -Subject 'CN=Adobe Inc.' }
    $script:CertProbe = { param($c) $false }
    $v = Get-ClsidVerdict -Guid '{f}' -RawPath 'C:\ProgramData\app\x.dll'
    T 'a revoked certificate is flagged, label preserved' `
      ($v.Bucket -eq 'flagged' -and $v.Label -eq 'trusted-but-cert-invalid') "$($v.Bucket)/$($v.Label)"
    $script:CertProbe = { param($c) $true }

    # --- path normalisation: these must NOT read as no-file ----------------
    $seen = @()
    $script:ExistsProbe = { param($p) $script:probed = $p; $true }
    $script:SigProbe    = { param($p) FakeSig -Status 'Valid' -Subject 'CN=Adobe Inc.' }
    $null = Get-ClsidVerdict -Guid '{g}' -RawPath '"C:\Program Files\App\x.dll"'
    T 'a quoted registry value is unquoted before it is tested' `
      ($script:probed -eq 'C:\Program Files\App\x.dll') "probed=$($script:probed)"
    $null = Get-ClsidVerdict -Guid '{h}' -RawPath '\??\C:\App\x.dll'
    T 'an NT \??\ prefix is stripped' ($script:probed -eq 'C:\App\x.dll') "probed=$($script:probed)"
    $script:System32 = 'C:\Windows\System32'
    $null = Get-ClsidVerdict -Guid '{i}' -RawPath 'somemodule.dll'
    T 'a bare module name resolves against System32, not the working directory' `
      ($script:probed -eq 'C:\Windows\System32\somemodule.dll') "probed=$($script:probed)"

    # --- a staging path must be caught even before normalisation -----------
    # The raw (pre-expansion) text is checked as well as the expanded path, so
    # a staging directory spelled out around an env var is caught even where
    # the variable does not expand. The fixture names \Users\Public\ in full:
    # the old fixture '%PUBLIC%\..\Public\' only passed because the bare
    # '\\Public\\' regex matched ANY directory called public -- the regex a
    # field run showed flagging Adobe's node_modules\...\public\ as CRITICAL.
    $script:ExistsProbe = { param($p) $false }
    $v = Get-ClsidVerdict -Guid '{j}' -RawPath '%SystemDrive%\Users\Public\evil.dll'
    T 'a staging path spelled around an env var is flagged from the raw text' ($v.Bucket -eq 'flagged') "$($v.Bucket)/$($v.Label)"
    # ...and %PUBLIC% itself, the way a registration would really write it,
    # is caught after expansion. The variable is pinned so the case means the
    # same thing on a runner without it.
    $savedPublic = $env:PUBLIC
    $env:PUBLIC = 'C:\Users\Public'
    try {
        $v = Get-ClsidVerdict -Guid '{j2}' -RawPath '%PUBLIC%\evil.dll'
        T 'a %PUBLIC%-relative path is flagged once expanded' ($v.Bucket -eq 'flagged') "$($v.Bucket)/$($v.Label)"
    } finally { $env:PUBLIC = $savedPublic }
    $v = Get-ClsidVerdict -Guid '{j3}' -RawPath 'C:\Program Files\Vendor\public\helper.dll'
    T 'a vendor directory named public under Program Files is NOT a staging path' ($v.Bucket -ne 'flagged') "$($v.Bucket)/$($v.Label)"

    # --- enumeration must not invent an entry from an empty registry -------
    T 'an absent CLSID root yields zero entries under @()' `
      (@(Get-ClsidOverrides -Root 'HKCU:\Software\Classes\NoSuchKeyForSelfTest').Count -eq 0) ''

    # --- a key that could not be read is a raised gap, never the [OK] -------
    $c = Get-ClsidSummary -Flagged 0 -Stale 0 -Vendor 0 -Unread @('the CLSID tree: Requested registry access is not allowed.')
    T 'a CLSID tree that could not be read is a raised gap, never "[OK] No user-level COM CLSID overrides"' `
      ($c.Gap -and ($c.Lines -join ' ') -match '^\[WARNING\] COM CLSID override check NOT performed in full -- 1 key' -and ($c.Lines -join ' ') -notmatch '\[OK\]') ($c.Lines -join ' | ')
    $c = Get-ClsidSummary -Flagged 1 -Stale 0 -Vendor 0 -Unread @('{x}: denied')
    T 'a flagged override AND an unreadable entry: the gap is still said beside the finding' ($c.Gap -and ($c.Lines -join ' ') -match 'NOT performed in full') ($c.Lines -join ' | ')
    $c = Get-ClsidSummary -Flagged 0 -Stale 0 -Vendor 0 -Unread @()
    T 'every key read and nothing there: the [OK]' ((-not $c.Gap) -and ($c.Lines -join ' ') -eq '[OK] No user-level COM CLSID overrides.') ($c.Lines -join ' | ')
    $c = Get-ClsidSummary -Flagged 0 -Stale 2 -Vendor 0 -Unread @()
    T 'stale entries listed and every key read: no closing [OK] (the listing says what was found)' ((-not $c.Gap) -and @($c.Lines).Count -eq 0) ($c.Lines -join ' | ')

    if ($fails) { Write-Output "[FAIL] $fails com_clsid_check self-test expectation(s) unmet"; exit 1 }
    Write-Output '[OK] com_clsid_check self-test: a dangling vendor registration is context, a dangling one in a staging path is not, and every present-file verdict is unchanged.'
    exit 0
}

# ---------------------------------------------------------------------------
$vendor  = @()
$stale   = @()
$flagged = @()

foreach ($e in @(Get-ClsidOverrides -Root $Root)) {
    if ($null -eq $e) { continue }
    $entry = $e.Guid + ' -> ' + $e.Raw
    $v = Get-ClsidVerdict -Guid $e.Guid -RawPath $e.Raw
    $line = $entry + '   [' + $v.Label + ']'
    switch ($v.Bucket) {
        'vendor'  { $vendor  += $line }
        'stale'   { $stale   += $line }
        default   { $flagged += $line }
    }
}

$sev = 'OK'
if ($flagged.Count -gt 0) {
    $sev = 'WARNING'
    "[WARNING][T1546.015] Suspicious COM CLSID overrides ($($flagged.Count)):"
    $flagged | Select-Object -First $MaxReport | ForEach-Object { '  ' + $_ }
    if ($flagged.Count -gt $MaxReport) { "  ...and $($flagged.Count - $MaxReport) more not listed (report cap $MaxReport)." }
}
if ($stale.Count -gt 0) {
    "[INFO][T1546.015] $($stale.Count) user CLSID override(s) point at a file that is not present -- they cannot load as-is. Common when an updater (Brave, Chrome, Edge and other Omaha-based updaters) rolls to a new version directory and leaves the registration behind. Would become live if a file appeared at that path:"
    $stale | Select-Object -First $MaxReport | ForEach-Object { '  ' + $_ }
    if ($stale.Count -gt $MaxReport) { "  ...and $($stale.Count - $MaxReport) more not listed (report cap $MaxReport)." }
}
if ($vendor.Count -gt 0) {
    "[INFO][T1546.015] Vendor-registered user CLSID overrides ($($vendor.Count), expected):"
    $vendor | Select-Object -First $MaxReport | ForEach-Object { '  ' + $_ }
    if ($vendor.Count -gt $MaxReport) { "  ...and $($vendor.Count - $MaxReport) more not listed (report cap $MaxReport)." }
}
$cs = Get-ClsidSummary -Flagged $flagged.Count -Stale $stale.Count -Vendor $vendor.Count -Unread @($script:ClsidUnread)
foreach ($l in $cs.Lines) { $l }

Write-Marker -Sev $sev
if ($cs.Gap) { Write-Marker -Name 'com_gap' -Sev 'WARNING' }
# Written last: the caller raises "produced no verdict" when it is absent.
Write-Marker -Name 'com_done' -Sev 'done'
