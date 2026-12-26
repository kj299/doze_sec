# startup_eval.ps1 -- evaluate AppCert DLLs (T1546.009). Invoked from
# Section 5 of doze_sec.bat / doze_sec_noAdmin.bat. (Its Startup-folder check
# moved to boot_activesetup_check.ps1 -Part Startup, 2026-12-12.)
#
# WHY: Section 5 raw-dumped both the per-user and common Startup folders with
# `dir` and never evaluated them -- a dropped .lnk/.exe/.bat/.vbs scrolled past
# with no verdict. That is the SAME dump-without-verdict gap class as the
# Run-key/IFEO/Guest gaps (issue #138); this closes it for the other classic
# T1547.001 autorun location. AppCert_DLLs is added alongside because it is
# the uncovered sibling of AppInit_DLLs (already evaluated in Section 5): every
# DLL listed loads into any process that calls CreateProcess* -- broader and
# stealthier than AppInit, and unlike AppInit it is not disabled by Secure Boot.
#
# STARTUP FOLDERS -- MOVED (2026-12-12). This account's and the all-users
# Startup folders are graded by tools\boot_activesetup_check.ps1 -Part Startup,
# with the judgement Active Setup and the Run keys use: a shortcut as the
# command it starts (target AND arguments), a program placed directly in the
# folder and an Internet shortcut named. This tool judged only a shortcut's
# target, read [OK] for any Microsoft-signed one (so a shortcut to
# powershell.exe -File C:\Users\Public\x.ps1 was clean), and opened whatever
# path a shortcut named. It now reads AppCert DLLs only.
#
# APPCERT DLLS (T1546.009)
#   HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls -- empty
#   on a stock Windows install. Any value is noteworthy; the listed DLL is put
#   through the same Authenticode gate used for Credential Provider DLLs, so a
#   legitimately-signed enterprise agent degrades to WARNING rather than
#   crying CRITICAL.
#
# MARKERS: writes the severity word (CRITICAL/WARNING) to
# $env:TEMP\dz_appcert.txt (and dz_appcert_gap.txt for a key that could not be
# read); the caller reads each and raises via :dz_finding. No marker is written
# when clean. dz_startup_done.txt is written last.
#
# Windows PowerShell 5.1 compatible. Read-only (filesystem + registry reads,
# plus marker writes under TEMP). Executed by the helpers-ps51 CI job.

[CmdletBinding()]
param(
    [string]$MarkerDir = $env:TEMP,
    # CI-only: a planted AppCertDlls key. Prefixed Ci so no name collides,
    # case-insensitively, with a variable of the script.
    [string]$CiAppCertKey = '',
    [switch]$SelfTest
)

$ErrorActionPreference = 'Continue'


# Registry key last-write time. PowerShell's registry provider does NOT expose
# it -- Get-Item on a key returns a RegistryKey with no LastWriteTime -- so it
# has to come from RegQueryInfoKey. The type is defined once per process and
# every failure path degrades to $null, which simply omits the registry half of
# the "when:" line rather than inventing a date.
function Get-RegKeyLastWrite {
    param([string]$KeyPath)
    if (-not $KeyPath) { return $null }
    try {
        if (-not ([System.Management.Automation.PSTypeName]'DozeSec.RegTime').Type) {
            Add-Type -ErrorAction Stop -Namespace DozeSec -Name RegTime -MemberDefinition @'
[DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern int RegQueryInfoKey(IntPtr hKey, System.Text.StringBuilder lpClass,
    IntPtr lpcchClass, IntPtr lpReserved, IntPtr lpcSubKeys, IntPtr lpcbMaxSubKeyLen,
    IntPtr lpcbMaxClassLen, IntPtr lpcValues, IntPtr lpcbMaxValueNameLen,
    IntPtr lpcbMaxValueLen, IntPtr lpcbSecurityDescriptor, out long lpftLastWriteTime);
'@
        }
    } catch { return $null }
    $key = $null
    try {
        # Accept both provider paths (HKLM:\...) and PSPath forms.
        $p = $KeyPath -replace '^Microsoft\.PowerShell\.Core\\Registry::', ''
        $p = $p -replace '^HKEY_LOCAL_MACHINE\\', 'HKLM:\' -replace '^HKEY_CURRENT_USER\\', 'HKCU:\'
        $key = Get-Item -LiteralPath $p -EA Stop
        $ft = [long]0
        $rc = [DozeSec.RegTime]::RegQueryInfoKey($key.Handle.DangerousGetHandle(),
            $null, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero,
            [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero,
            [IntPtr]::Zero, [ref]$ft)
        if ($rc -ne 0 -or $ft -le 0) { return $null }
        return [datetime]::FromFileTime($ft)
    } catch { return $null }
}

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

# Timestamps on a persistence finding: WHEN did this appear? For someone working
# out whether an implant predates a relationship, a job, or a break-in, that is
# the question the finding itself never answered. Both halves are optional --
# whichever is unavailable is simply omitted.
#
# TWO LIMITS, STATED IN THE REPORT TOO, because a timestamp presented without
# them is worse than none:
#   * Registry last-write is per KEY, not per value. Changing ANY value in a Run
#     key updates the whole key, so this is an upper bound on when THIS entry
#     appeared, not a precise date for it.
#   * File times are trivially forged (timestomping, T1070.006). An attacker who
#     cares sets them to whatever they like.
function Get-WhenLine {
    param([string]$KeyPath = '', [string]$FilePath = '')
    $parts = @()
    if ($KeyPath) {
        $lw = Get-RegKeyLastWrite $KeyPath
        if ($null -ne $lw) { $parts += ("registry key last modified {0}" -f $lw.ToString('yyyy-MM-dd HH:mm:ss')) }
    }
    # A file's times are read only from a local drive (Test-LocalFilePath).
    if ($FilePath -and (Test-LocalFilePath $FilePath)) {
        try {
            $f = Get-Item -LiteralPath $FilePath -EA Stop
            $parts += ("file written {0}" -f $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))
            # Creation AFTER last-write is the classic timestomp tell, so show
            # creation whenever the two disagree in either direction.
            if ($f.CreationTime -and $f.CreationTime -ne $f.LastWriteTime) {
                $parts += ("created {0}" -f $f.CreationTime.ToString('yyyy-MM-dd HH:mm:ss'))
            }
        } catch {}
    }
    if ($parts.Count -eq 0) { return $null }
    return ("  when: {0}" -f ($parts -join '  |  '))
}

# Emitted once, immediately before the first timestamped finding in this tool's
# output, so the numbers are never read as more precise than they are.
$script:whenCaveatShown = $false
function Write-WhenCaveat {
    if ($script:whenCaveatShown) { return }
    $script:whenCaveatShown = $true
    '  note: registry times are per KEY (any value change updates them) and file times can be forged (timestomping, T1070.006) -- treat them as leads, not proof.'
}

# PowerShell adds these note-properties to every Get-ItemProperty result; they
# are not registry values. Matched by EXACT name -- a '^PS' prefix match would
# also swallow real values whose names start with "PS".
$psNoteProps = @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')

$trusted   = '\bMicrosoft\b|\bWindows\b'
$badPathRx = '\\Temp\\|\\Downloads\\|\\Users\\Public\\|\\ProgramData\\update'
function Get-MaxSev {
    param([string]$A, [string]$B)
    if ($A -eq 'CRITICAL' -or $B -eq 'CRITICAL') { return 'CRITICAL' }
    if ($A -eq 'WARNING'  -or $B -eq 'WARNING')  { return 'WARNING' }
    return 'OK'
}

function Write-Marker {
    param([string]$Name, [string]$Sev)
    if ($Sev -eq 'OK') { return }
    # The marker IS the route to the findings ledger: a failed write here turns
    # a real finding into a CLEAN section. Create the directory rather than
    # assume it, and let a genuine write failure print instead of vanishing --
    # an -EA SilentlyContinue on this write cost a field test its finding.
    if (-not (Test-Path -LiteralPath $MarkerDir)) {
        New-Item -ItemType Directory -Path $MarkerDir -Force -EA SilentlyContinue | Out-Null
    }
    Set-Content -LiteralPath (Join-Path $MarkerDir ("dz_{0}.txt" -f $Name)) -Value $Sev -Encoding ASCII
}

# Authenticode gate for the AppCert check (same tiering as the Credential
# Provider DLL gate in logon_persistence.ps1).
function Get-FileVerdict {
    param([string]$Path)
    if (-not $Path) { return @{ Sev = 'CRITICAL'; Why = 'no target path' } }
    $p = [Environment]::ExpandEnvironmentVariables($Path.Trim().Trim('"'))
    if ($p -match '^\\\?\?\\') { $p = $p.Substring(4) }
    if ($p -match $badPathRx) { return @{ Sev = 'CRITICAL'; Why = "staging path: $p" } }
    if ($p -match '[\\/:]') {
        $loc = Get-PathLocality $p
        if ($loc -ceq 'remote') { return @{ Sev = 'CRITICAL'; Why = "target names a network or device path, or a mapped drive, so it was not opened: $p" } }
        if ($loc -cne 'local') { return @{ Sev = 'CRITICAL'; Why = "target not found: $p" } }
    }
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return @{ Sev = 'CRITICAL'; Why = "target not found: $p" } }
    $sig = $null
    try { $sig = Get-AuthenticodeSignature -LiteralPath $p -EA Stop } catch {}
    if (-not $sig -or $sig.Status -ne 'Valid') { return @{ Sev = 'WARNING'; Why = "unsigned/invalid signature: $p" } }
    if ($sig.SignerCertificate.Subject -notmatch $trusted) { return @{ Sev = 'OK'; Why = "signed by $(($sig.SignerCertificate.Subject -split ',')[0])" } }
    return @{ Sev = 'OK'; Why = "Microsoft-signed: $p" }
}

if ($SelfTest) {
    $fails = 0
    function T { param([string]$N, [bool]$Ok, [string]$Got)
        if ($Ok) { Write-Output "[OK]   $N" } else { Write-Output "[FAIL] $N$(if ($Got) { ": $Got" })"; $script:fails++ }
    }
    # The AppCert verdict's two rules that need no disk: a DLL path in a
    # staging folder is CRITICAL, and an empty value is CRITICAL.
    T 'an AppCert DLL in C:\Users\Public is CRITICAL (a staging path), before anything is opened' ((Get-FileVerdict -Path 'C:\Users\Public\x.dll').Sev -eq 'CRITICAL') ''
    T 'an AppCert value with no path is CRITICAL' ((Get-FileVerdict -Path '').Sev -eq 'CRITICAL') ''
    # A path that is not on this PC is never opened (a pretend PC: Z: is a
    # mapped drive). The answer names that, where a path that had been asked
    # for would read "not found".
    $script:DriveKindProbe = { param($l) if ($l -eq 'Z') { 'Network' } else { 'Fixed' } }
    $notLocalPaths = @('\\198.51.100.7\share\x.dll', '\\host@SSL\DavWWWRoot\x.dll', '\\?\UNC\host\share\x.dll', 'Z:\tools\x.dll', '//host/share/x.dll')
    foreach ($np in $notLocalPaths) { $v = Get-FileVerdict -Path $np; T ('an AppCert value naming ' + $np + ' is CRITICAL and is not opened') ($v.Sev -eq 'CRITICAL' -and $v.Why -match 'or a mapped drive, so it was not opened') ([string]$v.Why) }
    $script:DriveKindProbe = $null
    if ($fails) { Write-Output "[FAIL] $fails startup_eval self-test expectation(s) unmet"; exit 1 }
    Write-Output '[OK] startup_eval self-test: an AppCert DLL in a staging path, or with no path, is CRITICAL before anything is opened.'
    exit 0
}

# ---- AppCert DLLs (T1546.009) ----------------------------------------------
'--- [T1546.009] AppCert DLLs (load into every CreateProcess caller) ---'
$appcertSev = 'OK'
$appcertGap = 'OK'
$acKey = if ($CiAppCertKey) { $CiAppCertKey } else { 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls' }
$acOk = $true
$acProps = $null
# Absent IS stock Windows for this key; only a key that is there and could
# not be read is the gap. Test-Path read both as absent (2026-11-25, I4a).
try {
    $null = Get-Item -LiteralPath $acKey -ErrorAction Stop
    $acProps = Get-ItemProperty -LiteralPath $acKey -EA Stop
} catch [System.Management.Automation.ItemNotFoundException] { $acProps = $null }
catch { $acOk = $false }
if (-not $acOk) {
    '[WARNING] AppCertDlls key could not be read -- check NOT performed.'
    $appcertGap = 'WARNING'
} elseif (-not $acProps) {
    '[OK] AppCertDlls not present or empty (stock Windows).'
} else {
    $any = $false
    foreach ($p in $acProps.PSObject.Properties) {
        # Exact-name skip, not a '^PS' prefix match -- see persistence_eval.ps1.
        # A prefix match also hid any real value named e.g. "PSHelper".
        if ($psNoteProps -contains $p.Name) { continue }
        $val = [string]$p.Value
        if (-not $val) { continue }
        $any = $true
        $v = Get-FileVerdict -Path $val
        # Any AppCert DLL is noteworthy: a validly-signed one is still a
        # process-wide injection point, so OK degrades to WARNING here.
        $sev = if ($v.Sev -eq 'OK') { 'WARNING' } else { $v.Sev }
        "[$sev] AppCert DLL '$($p.Name)' => $val -- $($v.Why)"
        Write-WhenCaveat
        $w = Get-WhenLine -KeyPath $acKey -FilePath $val
        if ($w) { $w }
        $appcertSev = Get-MaxSev $appcertSev $sev
    }
    if (-not $any) { '[OK] AppCertDlls not present or empty (stock Windows).' }
}
Write-Marker -Name 'appcert' -Sev $appcertSev
if ($appcertGap -ne 'OK') { Write-Marker -Name 'appcert_gap' -Sev $appcertGap }
# Written last: the caller raises "produced no verdict" when it is absent.
Write-Marker -Name 'startup_done' -Sev 'done'
