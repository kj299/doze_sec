# file_walk_check.ps1 -- twelve checks that walk a folder tree and used to
# read a folder they could not open as a folder with nothing in it:
#   -Check TempAds     Section 14: alternate data streams on files under TEMP
#                      (T1564.004).
#   -Check TempHtml    Section 17: HTML/HTA files over 200 KB under TEMP
#                      (HTML smuggling staging, T1027.006).
#   -Check OutlookMsg  Section 17: .msg/.oft files written in the last 90 days
#                      under the user's Outlook data folder (T1566.001).
#   -Check RansomExt   Section 18: files with known ransomware extensions in
#                      the user's folders, Public and TEMP (T1486).
#   -Check TokenCache  Section 18: the cloud token-cache listing.
#   -Check CredStores  Section 18: the browser credential-store listing.
#   -Check DownloadsHtml  Section 14: HTML/HTA files over 200 KB in the
#                      user's Downloads folder (where Windows says it is, so a
#                      redirected one is read). A LISTING: a saved web page is
#                      ordinary there, so a hit is [INFO], never a row. A
#                      missing Downloads folder is said; an unreadable one is
#                      a raised gap (T1027.006).
#   -Check DownloadsExe  Section 14: programs, scripts, installers and disk
#                      images in the same Downloads folder (T1204.002).
#                      Both Downloads checks also read the profile's own
#                      Downloads folder when Windows names another one.
#   -Check AppDataExe  Section 14: programs and libraries under the roaming
#                      AppData folder (T1105), as Windows names it and as
#                      this window names it when the two differ. Both are
#                      LISTINGS: programs are ordinary in either place. The
#                      bats' piped "dir" lines printed them before: those
#                      opened whatever %APPDATA% named, hid every folder they
#                      could not read, and matched ".js" inside ".json".
#   -Check TempExe     Section 14: programs, scripts, installers and disk
#                      images under the user's TEMP (T1105).
#   -Check SysTempExe  Section 14: the same under the temporary folders of
#                      the SYSTEM account: C:\Windows\Temp, and
#                      C:\Windows\SystemTemp where Windows has it (T1105).
#   -Check Sys32New    Section 14: programs directly in System32 with a
#                      written or created date in the last 14 days (T1036).
#                      A move keeps both dates, and a copy over an existing
#                      file keeps that file's created date and brings its
#                      own written one: such a swap can be missed, and the
#                      line says so.
#                      These three were "forfiles /d -7" and "/d -14" lines
#                      under the headings "Last 7 Days" and "Last 14 Days".
#                      Microsoft documents "/d -N" as last modified N days ago
#                      OR EARLIER: they listed only files with an OLD written
#                      date, never one written this week. A folder they could not read was
#                      an ERROR line that raised nothing. The two TEMP
#                      listings now show every such file, newest first, so an
#                      old date on a file does not hide it.
#
# Each of the first ones was an inline line built on
#   Get-ChildItem -Recurse ... -EA SilentlyContinue
# (and, for the stream read, an empty catch{}). A folder or file the walk
# could not read was dropped without a word, and the line then printed
# "[OK] No suspicious ADS in Temp." / "[OK] No oversized HTML/HTA files" /
# "[OK] No recent Outlook .msg/.oft artefacts (Outlook profile may be
# absent)" -- the last one whether or not it had looked.
#
# THE RULE (pure, in Get-WalkVerdict, pinned by -SelfTest): grade what is
# readable, and NAME and COUNT what is not.
#   * a hit is the finding, wording kept, whatever else could not be read;
#     what could not be read is raised BESIDE it (hit and gap are
#     independent facts);
#   * no hit, but folders or files could not be read, or the time budget ran
#     out -> "[WARNING] ... NOT performed in full" with its own gap marker.
#     NEVER a deferral: all but the two system checks read the user's OWN
#     folders (doze_sec_noAdmin.bat defers SysTempExe itself), so a denial
#     there is not explained by a standard-user token (a deny ACE on a
#     staging folder is exactly what it would look like);
#   * the root folder: TEMP missing or unreadable is a gap (it always
#     exists); a missing Outlook data folder is a real answer -- "[OK] No
#     Outlook data folder for this user" -- and says so;
#   * nothing unreadable and no hit -> [OK], with how many files were
#     examined and how long it took;
#   * a file that vanished between the listing and the read is TEMP churn,
#     counted in the [INFO] line, never a gap;
#   * junctions and symbolic links are not followed: a link can loop, or lead
#     to a whole drive. Each one skipped is COUNTED AND NAMED in an [INFO]
#     line -- the old inline walk followed them, so this is said, not
#     silent. A cloud-synced folder is a reparse point but not a link, and
#     is walked;
#   * a folder path too long for the ordinary form is asked for again in the
#     \\?\ form before it is called unreadable;
#   * the time budget is per check: 180 s for the stream read (one call per
#     file), 120 s for RansomExt, 30 s for CredStores, 120 s
#     for AppDataExe, 60 s for the others (each folder, for the two
#     Downloads checks and SysTempExe).
# Markers: dz_ads_hit / dz_ads_gap, dz_htmltemp_hit / _gap,
# dz_outlookmsg_hit / _gap, dz_ransom_hit / _gap, dz_tokencache_gap,
# dz_credstore_gap, dz_htmldl_gap, dz_exedl_gap, dz_exeappdata_gap,
# dz_exetemp_gap, dz_exesystemp_gap, dz_sys32new_gap; and
# dz_<name>_done, written last on every run -- the bat raises a
# "produced no verdict" row when it is absent.
#
# Usage:
#   powershell -File tools\file_walk_check.ps1 -Check <TempAds|TempHtml|OutlookMsg|RansomExt|TokenCache|CredStores|DownloadsHtml|DownloadsExe|AppDataExe|TempExe|SysTempExe|Sys32New> [-MarkerDir <dir>] [-Elevated 0|1] [-BudgetSeconds <n>]
#   powershell -File tools\file_walk_check.ps1 -SelfTest   (walks nothing)
#
# Windows PowerShell 5.1 compatible; pure ASCII. Read-only.

[CmdletBinding()]
param(
    [ValidateSet('TempAds', 'TempHtml', 'OutlookMsg', 'RansomExt', 'TokenCache', 'CredStores', 'DownloadsHtml', 'DownloadsExe', 'AppDataExe', 'TempExe', 'SysTempExe', 'Sys32New')]
    [string]$Check,
    [string]$MarkerDir = $env:TEMP,
    [int]$Elevated = -1,
    # Only CI changes these: a scratch root, so every state runs through the
    # real walker, and a budget of 0 to drive the out-of-time path.
    [string]$Root,
    # CI only: several scratch folders in place of a multi-folder check's
    # real ones, so the merge of several walks runs through the real walker.
    [string[]]$RootList,
    # -1 = this check's own default (see $script:Checks).
    [int]$BudgetSeconds = -1,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Continue'
if (-not $MarkerDir) { $MarkerDir = [IO.Path]::GetTempPath() }
$script:MaxListed = 25
$script:HtmlBytes = 200000
$script:MsgDays = 90
$script:Sys32Days = 14

function Write-Marker {
    param([string]$Name, [string]$Sev)
    # An empty value is no verdict, never a marker.
    if (-not $Sev) { return }
    if (-not (Test-Path -LiteralPath $MarkerDir)) {
        New-Item -ItemType Directory -Path $MarkerDir -Force -EA SilentlyContinue | Out-Null
    }
    Set-Content -LiteralPath (Join-Path $MarkerDir ("dz_{0}.txt" -f $Name)) -Value $Sev -Encoding ASCII
}

function Get-ShortRefusal {
    # Get-RootRefusal's sentence repeats the value and explains at length;
    # here the path is printed beside it, and the line is capped. The short
    # form keeps the kind and the words 'so it was not opened' whole.
    param([string]$Why)
    # By how the sentence STARTS: the rest of it holds the path, whose own
    # words must not choose the kind.
    if ($Why.StartsWith('is set to a network or device location or a mapped drive', [StringComparison]::Ordinal)) { return 'it is a network or device location or a mapped drive, so it was not opened' }
    if ($Why.StartsWith('is on a drive letter this run cannot see', [StringComparison]::Ordinal)) { return 'it is on a drive letter this run cannot see, so it was not opened' }
    return 'it is not a full folder path on a drive of this PC, so it was not opened'
}

function ConvertTo-PrintablePath {
    # A file name goes into the report as text: no control characters (a
    # name can hold a line break), and capped.
    param([string]$s)
    # ...and no direction overrides: a right-to-left override in a name makes
    # 'gpj.exe' print as 'exe.jpg'.
    $t = (([string]$s) -replace '[\x00-\x1F\x7F\u202A-\u202E\u2066-\u2069]', '?')
    if ($t.StartsWith('\\?\')) { $t = $t.Substring(4) }
    # Too long: keep the START and the END. Cutting the tail dropped the file
    # name from a finding under a deep path, the one part the reader needs.
    if ($t.Length -gt 260) { $t = $t.Substring(0, 110) + ' ... ' + $t.Substring($t.Length - 140) }
    return $t
}

$script:Checks = @{
    TempAds    = @{ What = 'Alternate-data-stream check'; Where = 'TEMP'; Tech = 'T1564.004'; Budget = 180; Miss = 'content hidden in a stream there would go unseen'; Ok = '[OK] No suspicious ADS in Temp.' }
    TempHtml   = @{ What = 'Oversized HTML/HTA check'; Where = 'TEMP'; Tech = 'T1027.006'; Budget = 60; Miss = 'an HTML-smuggling payload staged there would go unseen'; Ok = '[OK] No oversized HTML/HTA files in user TEMP.' }
    OutlookMsg = @{ What = 'Outlook .msg/.oft check'; Where = 'the Outlook data folder'; Tech = 'T1566.001'; Budget = 60; Miss = 'a recent message file there would go unseen'; Ok = '[OK] No recent Outlook .msg/.oft artefacts.' }
    # Three folders, three levels deep, as the inline block searched them --
    # and, unlike it, hidden folders too (AppData): the old Get-ChildItem had
    # no -Force, so it never looked inside the profile's AppData.
    RansomExt  = @{ What = 'Ransomware-extension check'; Where = 'the user profile, Users\Public and TEMP'; Tech = 'T1486'; Budget = 120; Depth = 3; Miss = 'files encrypted by ransomware there would go unseen'; Ok = '[OK] No files with known ransomware extensions in user directories.'; Header = '[CRITICAL][T1486] Files with ransomware-associated extensions found:' }
    # Listings, not findings: a hit is [INFO] for the reader to correlate.
    TokenCache = @{ What = 'Token cache activity check'; Where = 'the AAD token and credential caches'; Tech = 'T1557.001'; Budget = 60; Miss = 'recent token-cache activity is not shown'; Ok = '[OK] No unusual recent token cache modifications.'; Header = '[INFO] Recent AAD/token cache activity (correlate with login events):'; InfoOnly = $true }
    CredStores = @{ What = 'Browser credential store check'; Where = 'the Chrome, Edge and Firefox credential stores'; Tech = 'T1555.003'; Budget = 30; Miss = 'recent access to a browser credential store is not shown'; Ok = '[OK] No unusual recent access to browser credential stores.'; Header = '[INFO] Browser credential stores accessed in last 24h (may be normal browser activity):'; InfoOnly = $true }
    DownloadsHtml = @{ What = 'Downloads HTML/HTA listing'; Where = 'Downloads'; Tech = 'T1027.006'; Budget = 60; Miss = 'an HTML-smuggling page or HTA saved there would not be listed'; Ok = '[OK] No HTML/HTA files over 200 KB in Downloads.'; Header = '[INFO] HTML/HTA files over 200 KB in Downloads (a saved web page is ordinary; an .hta, or a page you did not save, is the HTML-smuggling shape, T1027.006):'; InfoOnly = $true }
    # Max: how many are listed. The dir lines these replace had no limit.
    DownloadsExe = @{ What = 'Downloads program listing'; Where = 'Downloads'; Tech = 'T1204.002'; Budget = 60; Max = 2000; Miss = 'a program or script saved there would not be listed'; Ok = '[OK] No programs, scripts, installers or disk images in Downloads (by file extension).'; Header = '[INFO] Programs, scripts, installers and disk images in Downloads (ordinary for one you downloaded yourself; look for one you did not, T1204.002); the date is the later of written and created:'; InfoOnly = $true }
    AppDataExe = @{ What = 'AppData program listing'; Where = 'the roaming AppData folder'; Tech = 'T1105'; Budget = 120; Max = 2000; Miss = 'a program placed there would not be listed'; Ok = '[OK] No programs or libraries in the roaming AppData folder.'; Header = '[INFO] Programs and libraries in the roaming AppData folder (many programs install themselves there; look for a name or folder you do not know, T1105); the date is the later of written and created:'; InfoOnly = $true }
    TempExe    = @{ What = 'User TEMP program listing'; Where = 'TEMP'; Tech = 'T1105'; Budget = 60; Max = 2000; Miss = 'a program or script staged there would not be listed'; Ok = '[OK] No programs, scripts, installers or disk images in user TEMP (by file extension).'; Header = '[INFO] Programs, scripts, installers and disk images in user TEMP, newest first (installers and updaters leave them there, and this audit keeps its own AuditPS_*.ps1 there while it runs; look for a recent one you cannot explain, T1105); the date is the later of written and created:'; InfoOnly = $true }
    SysTempExe = @{ What = 'System TEMP program listing'; Where = 'the temporary folders of the SYSTEM account'; Tech = 'T1105'; Budget = 60; Max = 2000; Miss = 'a program or script staged there would not be listed'; Ok = '[OK] No programs, scripts, installers or disk images in the system temporary folders (by file extension).'; Header = '[INFO] Programs, scripts, installers and disk images in the system temporary folders, newest first (Windows and driver installers leave them there; look for a recent one you cannot explain, T1105); the date is the later of written and created:'; InfoOnly = $true }
    Sys32New   = @{ What = 'System32 recent-program listing'; Where = 'System32'; Tech = 'T1036'; Budget = 60; Max = 2000; TopOnly = $true; Miss = 'a program dated in the last 14 days there would not be listed'; Ok = '[OK] No .exe, .com, .scr or .cpl file directly in System32 has a written or created date in the last 14 days.'; Header = '[INFO] Programs (.exe, .com, .scr, .cpl) directly in System32 with a written or created date in the last 14 days, newest first (a Windows update replaces many at once; look for one that stands alone or whose name you do not know, T1036); the date is the later of written and created:'; InfoOnly = $true }
}
$script:DownloadExts = @('.exe', '.dll', '.ps1', '.bat', '.cmd', '.com', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.scr', '.pif', '.cpl', '.jar', '.chm', '.lnk', '.psm1', '.msi', '.msp', '.msix', '.msixbundle', '.appx', '.appxbundle', '.appinstaller', '.iso', '.img', '.vhd', '.vhdx')
$script:AppDataExts = @('.exe', '.dll')
$script:Sys32Exts = @('.exe', '.com', '.scr', '.cpl')

# PURE. How deep a check walks: 0 is the folder itself, -1 is no limit.
function Get-CheckDepth {
    param([string]$Check)
    $c = $script:Checks[$Check]
    if ($c.TopOnly) { return 0 }
    if ($c.Depth) { return [int]$c.Depth }
    return -1
}

# PURE. $Listed is Get-ListedDate's text. Later than the cut, or on it, is
# recent; a date in the future is too (a wrong clock, or a forged date).
function Test-RecentDate {
    param([string]$Listed, [datetime]$Now, [int]$Days)
    $cut = $Now.AddDays(-$Days).ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)
    return ([string]::CompareOrdinal($Listed, $cut) -ge 0)
}

# PURE. The Downloads folders to read: the one Windows names, and the
# profile's own when that is a different one (moving Downloads leaves the old
# folder behind, often with its files). The second is optional: not there is
# an answer. With no value from Windows, the profile's own is the only one.
function Get-DownloadRoots {
    param([string]$Shell, [string]$ProfileDir)
    $own = ''
    if ($ProfileDir) { $own = $ProfileDir.TrimEnd('\') + '\Downloads' }
    if (-not $Shell) { return @{ Roots = @($own); Optional = @() } }
    if (-not $own -or [string]::Equals($own, $Shell.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)) { return @{ Roots = @($Shell); Optional = @() } }
    return @{ Roots = @($Shell, $own); Optional = @($own) }
}

# PURE. The date a program listing shows and sorts by: the later of written
# and created. Archives and installers keep an old written date on a file
# placed today. (Either date can be forged; this is an order, not a proof.)
function Get-ListedDate {
    param([datetime]$Written, [datetime]$Created)
    $d = $Written; if ($Created -gt $d) { $d = $Created }
    return $d.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)
}

# PURE. The extension Windows goes by: trailing dots and spaces dropped, the
# way the ordinary path form drops them ('a.exe.' made through \\?\ is a.exe).
function Get-NameExt {
    param([string]$Name)
    $t = $Name.TrimEnd('.', ' ')
    $i = $t.LastIndexOf('.')
    if ($i -lt 0) { return '' }
    return $t.Substring($i).ToLowerInvariant()
}

# The extensions the inline block searched for, unchanged.
$script:RansomExts = @('.encrypted', '.locked', '.crypt', '.locky', '.cerber', '.zepto', '.thor', '.aesir', '.zzzzz', '.wncry', '.wcry', '.rdmk', '.play', '.black', '.basta', '.royal', '.akira', '.lockbit', '.clop')

# PURE. $Scan: @{ RootState = ok|missing|unreadable; RootDenied; RootError;
# RootPath; Hits = @(strings, already formatted for the list); Examined;
# Unreadable = @( @{ Path; Denied; Why (optional) } ); Vanished; OutOfTime; Seconds; Budget }.
# Returns @{ Lines; Hit; Gap; Deferred }.
function Get-WalkVerdict {
    param([string]$Check, $Scan, [bool]$IsElevated = $true)
    $c = $script:Checks[$Check]
    $out = New-Object System.Collections.ArrayList
    $root = ConvertTo-PrintablePath ([string]$Scan.RootPath)
    if ([string]$Scan.RootState -eq 'missing') {
        if ($Check -eq 'OutlookMsg') {
            [void]$out.Add(('[OK] No Outlook data folder for this user (' + $root + ' does not exist), so there are no .msg/.oft files to check.'))
            return @{ Lines = @($out.ToArray()); Hit = $false; Gap = $false; Deferred = 0 }
        }
        if ($Check -eq 'DownloadsHtml' -or $Check -eq 'DownloadsExe') {
            [void]$out.Add(('[OK] No Downloads folder for this user (' + $root + ' does not exist), so there is nothing there to list.'))
            return @{ Lines = @($out.ToArray()); Hit = $false; Gap = $false; Deferred = 0 }
        }
        [void]$out.Add(('[WARNING] ' + $c.What + ' NOT performed -- the folder ' + $root + ' was not found, so ' + $c.Miss + ' (' + $c.Tech + ').'))
        return @{ Lines = @($out.ToArray()); Hit = $false; Gap = $true; Deferred = 0 }
    }
    if ([string]$Scan.RootState -ne 'ok') {
        $why = ConvertTo-PrintablePath ([string]$Scan.RootError)
        [void]$out.Add(('[WARNING] ' + $c.What + ' NOT performed -- the folder ' + $root + ' could not be read (' + $why + '), so ' + $c.Miss + ' (' + $c.Tech + ').'))
        return @{ Lines = @($out.ToArray()); Hit = $false; Gap = $true; Deferred = 0 }
    }
    $hits = @($Scan.Hits | Where-Object { [string]$_ })
    $max = $script:MaxListed; if ($c.Max) { $max = [int]$c.Max }
    # A listing with its own limit shows the newest first (each line ends in
    # its date, year first: Get-ListedDate), so a large old folder does not
    # push a newer file past the limit.
    if ($c.Max -and $hits.Count -gt 1) { $hits = @($hits | Sort-Object -Descending -Property @{ Expression = { $x = [string]$_; if ($x.Length -ge 16) { $x.Substring($x.Length - 16) } else { '' } } }) }
    $unread = @($Scan.Unreadable)
    $names = (@($unread | Select-Object -First 3 | ForEach-Object { (ConvertTo-PrintablePath ([string]$_.Path)) + $(if ([string]$_.Why) { ' (' + (ConvertTo-PrintablePath ([string]$_.Why)) + ')' } else { '' }) }) -join '; ') + $(if ($unread.Count -gt 3) { ('; and ' + ($unread.Count - 3) + ' more') } else { '' })
    $partial = New-Object System.Collections.ArrayList
    if ($unread.Count -gt 0) { [void]$partial.Add(([string]$unread.Count + ' folder(s) or file(s) could not be read (' + $names + ')')) }
    $timed = @($Scan.TimedOut | Where-Object { [string]$_ } | ForEach-Object { ConvertTo-PrintablePath ([string]$_) })
    if ($timed.Count -gt 0) { [void]$partial.Add(('the time budget ran out in ' + ($timed -join ' and in '))) }
    elseif ($Scan.OutOfTime) { [void]$partial.Add(('the ' + [string]$Scan.Budget + 's time budget ran out after ' + [string]$Scan.Examined + ' file(s)')) }
    $links = @($Scan.Links | Where-Object { [string]$_ })
    $linkLine = ''
    if ($links.Count -gt 0) { $linkLine = ('[INFO] ' + [string]$links.Count + ' link(s) to another folder (junction or symbolic link) were NOT followed, so what they point at was not checked here: ' + (@($links | Select-Object -First 3 | ForEach-Object { ConvertTo-PrintablePath ([string]$_) }) -join '; ') + $(if ($links.Count -gt 3) { ('; and ' + ($links.Count - 3) + ' more') } else { '' }) + '.') }
    $scope = ([string]$Scan.Examined + ' file(s) examined under ' + $root + $(if ($c.Depth) { (' (' + [string]$c.Depth + ' folder levels deep; deeper files were not examined)') } elseif ($c.TopOnly) { ' (that folder only; its subfolders were not examined; a file moved in, or copied over an existing one, can keep older dates and is then not shown)' } else { '' }) + ' in ' + [string]$Scan.Seconds + ' s' + $(if ([int]$Scan.Vanished -gt 0) { ('; ' + [string]$Scan.Vanished + ' vanished while being read (ordinary churn)') } else { '' }))
    if ($hits.Count -gt 0) {
        if ($Check -eq 'TempAds') {
            foreach ($h in @($hits | Select-Object -First $max)) { [void]$out.Add(('[WARNING] Alternate data stream (T1564.004): ' + (ConvertTo-PrintablePath $h))) }
        } else {
            [void]$out.Add($(if ($c.Header) { [string]$c.Header } elseif ($Check -eq 'TempHtml') { '[WARNING] Large HTML/HTA files in Temp:' } else { '[WARNING] Recent Outlook .msg/.oft artefacts (review for CVE-2023-23397 NTLM relay):' }))
            foreach ($h in @($hits | Select-Object -First $max)) { [void]$out.Add(('    ' + (ConvertTo-PrintablePath $h))) }
        }
        if ($hits.Count -gt $max) { [void]$out.Add(('[INFO] ' + ($hits.Count - $max) + ' more not listed (' + $hits.Count + ' in all' + $(if ($c.Max) { '; the newest are listed' } else { '' }) + ').')) }
        # A hit does not make the walk complete: the incompleteness is its own
        # raised line and row, or one benign hit would hide that most of the
        # tree was never examined.
        if ($partial.Count -gt 0) { [void]$out.Add(('[WARNING] ' + $c.What + ' NOT performed in full -- ' + ($partial.ToArray() -join '; ') + ', so there may be more than is listed (' + $c.Tech + ').')) }
        [void]$out.Add(('[INFO] ' + $scope + '.'))
        if ($linkLine) { [void]$out.Add($linkLine) }
        # A listing's hit is context for the reader, never a counted finding.
        return @{ Lines = @($out.ToArray()); Hit = (-not $c.InfoOnly); Gap = ($partial.Count -gt 0); Deferred = 0 }
    }
    if ($partial.Count -gt 0) {
        [void]$out.Add(('[WARNING] ' + $c.What + ' NOT performed in full -- ' + ($partial.ToArray() -join '; ') + ', so ' + $c.Miss + ' (' + $c.Tech + ').'))
        [void]$out.Add(('[INFO] Nothing was found in what could be read: ' + $scope + '.'))
        if ($linkLine) { [void]$out.Add($linkLine) }
        return @{ Lines = @($out.ToArray()); Hit = $false; Gap = $true; Deferred = 0 }
    }
    [void]$out.Add($c.Ok)
    [void]$out.Add(('[INFO] ' + $scope + '.'))
    if ($linkLine) { [void]$out.Add($linkLine) }
    return @{ Lines = @($out.ToArray()); Hit = $false; Gap = $false; Deferred = 0 }
}

function Test-Denied {
    # Access denied anywhere in the exception chain.
    param($Err)
    $x = $Err.Exception
    while ($x) {
        if ($x -is [System.UnauthorizedAccessException]) { return $true }
        if ($x -is [System.Security.SecurityException]) { return $true }
        if ($x.HResult -eq -2147024891) { return $true }
        # Get-Item -Stream reports a file it may not open as a bare
        # Win32Exception: the Win32 code is the only place 'denied' is said.
        if ($x -is [System.ComponentModel.Win32Exception] -and $x.NativeErrorCode -eq 5) { return $true }
        $x = $x.InnerException
    }
    return $false
}
function Test-StillListed {
    # A name the parent folder still lists did not vanish: Windows refused to
    # open it by that name (a trailing dot or space made through the \\?\
    # form is the classic way to hide a folder). Unknown counts as listed.
    param([string]$Path)
    try {
        $parent = [IO.Path]::GetDirectoryName($Path); $leaf = [IO.Path]::GetFileName($Path)
        if (-not $parent -or -not $leaf) { return $true }
        foreach ($n in [IO.Directory]::GetFileSystemEntries($parent)) { if ([IO.Path]::GetFileName($n) -eq $leaf -or $n -eq $Path) { return $true } }
        return $false
    } catch { return $true }
}
function Test-AbsentForSure {
    # A path is absent only when its parent ANSWERS without it, or the parent
    # itself does not exist (a browser that is not installed). A parent that
    # refuses to list is not an answer.
    param([string]$Path)
    $parent = [IO.Path]::GetDirectoryName($Path); $leaf = [IO.Path]::GetFileName($Path)
    if (-not $parent -or -not $leaf) { return $false }
    try { $names = @([IO.Directory]::GetFileSystemEntries($parent)) }
    catch [System.IO.DirectoryNotFoundException] { return $true }
    catch { return $false }
    foreach ($n in $names) { if ([IO.Path]::GetFileName($n) -eq $leaf) { return $false } }
    return $true
}
function Test-TooLong {
    param($Err)
    $x = $Err.Exception
    while ($x) {
        if ($x -is [System.IO.PathTooLongException]) { return $true }
        $x = $x.InnerException
    }
    return $false
}
function Test-Vanished {
    param($Err)
    $x = $Err.Exception
    while ($x) {
        if ($x -is [System.Management.Automation.ItemNotFoundException] -or $x -is [System.IO.FileNotFoundException] -or $x -is [System.IO.DirectoryNotFoundException]) { return $true }
        # 2 = file not found, 3 = path not found.
        if ($x -is [System.ComponentModel.Win32Exception] -and ($x.NativeErrorCode -eq 2 -or $x.NativeErrorCode -eq 3)) { return $true }
        $x = $x.InnerException
    }
    return $false
}

# PURE. Whether a folder the listing returned is walked, or named as a link
# and not followed. Every user profile holds about 19 compatibility junctions
# (Start Menu, SendTo, Templates, My Documents, Application Data...) that
# Windows gives a deny-List ACE for Everyone; Windows PowerShell 5.1 could not
# tell their LinkType, so they were walked, denied, and counted as unreadable
# -- a false gap on every machine. When LinkType is empty for a reparse point
# the reparse TAG decides (read from the parent's listing, which never opens
# the junction). A tag that cannot be read is 'unknown': a named gap, never
# silence. Only LINKS are skipped: a cloud-synced folder is a reparse point too.
function Get-DirKind {
    param([bool]$IsReparse, [string]$LinkType, $Tag)
    if ($LinkType -eq 'Junction' -or $LinkType -eq 'SymbolicLink') { return 'link' }
    if (-not $IsReparse) { return 'walk' }
    if ($null -eq $Tag) { return 'unknown' }
    $t = [uint32]$Tag
    if ($t -eq [uint32]2684354563 -or $t -eq [uint32]2684354572) { return 'link' }   # 0xA0000003 mount point / junction, 0xA000000C symlink
    return 'walk'
}

# Live. The reparse tag of one directory entry, from FindFirstFileW on the
# entry itself: the tag comes back in dwReserved0 of the PARENT's listing, so
# the junction's own ACL is never consulted. $null when it cannot be read.
function Get-ReparseTag {
    param([string]$Path)
    try {
        if (-not ('DozeSec.ReparseTag' -as [type])) {
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace DozeSec {
    public static class ReparseTag {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WIN32_FIND_DATAW {
            public uint dwFileAttributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME c, a, w;
            public uint nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string cFileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string cAlternateFileName;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr FindFirstFileW(string name, out WIN32_FIND_DATAW data);
        [DllImport("kernel32.dll")]
        static extern bool FindClose(IntPtr h);
        public static long Get(string path) {
            WIN32_FIND_DATAW d;
            IntPtr h = FindFirstFileW(path, out d);
            if (h == new IntPtr(-1)) { return -1; }
            FindClose(h);
            if ((d.dwFileAttributes & 0x400) == 0) { return 0; }
            return (long)d.dwReserved0;
        }
    }
}
'@
        }
        $p = $Path
        if ($p.Length -ge 248 -and -not $p.StartsWith('\\')) { $p = '\\?\' + $p }
        $r = [DozeSec.ReparseTag]::Get($p)
        if ($r -lt 0) { return $null }
        return [uint32]$r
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

# Why a folder named by the environment or by a per-user setting is not
# opened by this check: '' when it may be (a plain path on a drive of this
# PC), otherwise the words for the NOT-performed line. A drive letter this
# run cannot see has its own words: it is not a network location. Such a
# value is the account's own setting, and on a work PC a folder kept on a
# server is ordinary: this is a gap in the check, never a finding.
function Get-RootRefusal {
    param([string]$Path)
    # No value at all is the caller's to say; it names no place to open.
    if (-not $Path) { return '' }
    $loc = Get-PathLocality $Path
    if ($loc -ceq 'local') { return '' }
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in ([string]$Path).ToCharArray()) {
        $n = [int]$ch
        if ($n -ge 32 -and $n -le 126) { [void]$sb.Append($ch) } else { [void]$sb.Append('?') }
    }
    $shown = $sb.ToString()
    if ($shown.Length -gt 160) { $shown = $shown.Substring(0, 160) + '...' }
    if ($loc -ceq 'remote') { return ('is set to a network or device location or a mapped drive (' + $shown + '), so it was not opened: opening it would make this audit connect there and offer it this account''s sign-in. On a work PC a folder kept on a server is ordinary; on a home PC nothing sets this by itself') }
    if ($loc -ceq 'absent') { return ('is on a drive letter this run cannot see (' + $shown + '), so it was not opened: a drive that is not plugged in, or one connected only for the signed-in account') }
    return ('is not set to a full folder path on a drive of this PC (' + $shown + '), so it was not opened')
}

# Live. Walks $RootPath one folder at a time so each failure is caught and
# named, never silenced; $Select decides, per file, whether it is a hit and
# returns the text to list (or $null). Returns the $Scan shape above.
function Invoke-Walk {
    param([string]$RootPath, [scriptblock]$Select, [int]$Budget, [int]$MaxDepth = -1)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $scan = @{ RootState = 'ok'; RootDenied = $false; RootError = ''; RootPath = $RootPath; Hits = (New-Object System.Collections.ArrayList); Examined = 0; Unreadable = (New-Object System.Collections.ArrayList); Vanished = 0; OutOfTime = $false; Seconds = 0; Budget = $Budget; Links = (New-Object System.Collections.ArrayList) }
    # No path at all is not 'the folder is absent': nothing was looked at.
    if (-not $RootPath) { $scan.RootState = 'unreadable'; $scan.RootError = 'Windows did not say where this folder is'; return $scan }
    if ($script:NotLocalRoots -and $script:NotLocalRoots.ContainsKey($RootPath)) { $scan.RootState = 'unreadable'; $scan.RootError = (Get-ShortRefusal ([string]$script:NotLocalRoots[$RootPath])); return $scan }
    try { $rootItem = Get-Item -LiteralPath $RootPath -Force -ErrorAction Stop }
    catch {
        if (Test-Vanished $_) { $scan.RootState = 'missing' } else { $scan.RootState = 'unreadable'; $scan.RootDenied = (Test-Denied $_); $scan.RootError = ($_.Exception.GetType().Name + ': ' + $_.Exception.Message) }
        return $scan
    }
    # A setting that names a file names no folder to walk: Windows would list
    # that one file, and the check would read clean having looked at nothing.
    if (-not $rootItem.PSIsContainer) { $scan.RootState = 'unreadable'; $scan.RootError = 'it is a file, not a folder'; return $scan }
    $stack = New-Object System.Collections.Stack
    $stack.Push(@($rootItem.FullName, 0))
    $first = $true
    while ($stack.Count -gt 0) {
        if ($clock.Elapsed.TotalSeconds -ge $Budget) { $scan.OutOfTime = $true; break }
        $entry = $stack.Pop(); $dir = [string]$entry[0]; $depth = [int]$entry[1]
        $items = $null
        $err = $null
        try { $items = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop) } catch { $err = $_ }
        if ($err -and (Test-TooLong $err) -and -not $dir.StartsWith('\\')) {
            # A deep tree (installers and package caches make them in TEMP) is
            # not unreadable, only long: ask again in the form Windows takes
            # at any length.
            $err = $null
            try { $items = @(Get-ChildItem -LiteralPath ('\\?\' + $dir) -Force -ErrorAction Stop) } catch { $err = $_ }
        }
        if ($err) {
            if ($first) { $scan.RootState = 'unreadable'; $scan.RootDenied = (Test-Denied $err); $scan.RootError = ($err.Exception.GetType().Name + ': ' + $err.Exception.Message); break }
            if ((Test-Vanished $err) -and -not (Test-StillListed $dir)) { $scan.Vanished++ } else { [void]$scan.Unreadable.Add(@{ Path = $dir; Denied = (Test-Denied $err) }) }
            continue
        }
        $first = $false
        foreach ($it in $items) {
            if ($it.PSIsContainer) {
                # Not through links: a junction can loop, or lead out of the
                # folder to a whole drive. Counted and named, never silent.
                # Only LINKS: a cloud-synced folder is a reparse point too.
                $lt = ''; try { $lt = [string]$it.LinkType } catch {}
                $rp = [bool]([int]$it.Attributes -band 0x400)
                $tag = $null
                if ($rp -and $lt -ne 'Junction' -and $lt -ne 'SymbolicLink') { $tag = Get-ReparseTag $it.FullName }
                $kind = Get-DirKind -IsReparse $rp -LinkType $lt -Tag $tag
                if ($kind -eq 'link') { if ($MaxDepth -ne 0) { [void]$scan.Links.Add($it.FullName) } }
                elseif (-not ($MaxDepth -lt 0 -or $depth + 1 -le $MaxDepth)) { }
                elseif ($kind -eq 'unknown') { [void]$scan.Unreadable.Add(@{ Path = ($it.FullName + ' (a reparse point Windows would not say the kind of)'); Denied = $false }) }
                else { $stack.Push(@($it.FullName, ($depth + 1))) }
                continue
            }
            if ($clock.Elapsed.TotalSeconds -ge $Budget) { $scan.OutOfTime = $true; break }
            $scan.Examined++
            try {
                $h = & $Select $it
                if ($h) { [void]$scan.Hits.Add([string]$h) }
            } catch {
                if ((Test-Vanished $_) -and -not (Test-StillListed $it.FullName)) { $scan.Vanished++ } else { [void]$scan.Unreadable.Add(@{ Path = $it.FullName; Denied = (Test-Denied $_) }) }
            }
        }
        if ($scan.OutOfTime) { break }
    }
    $scan.Seconds = [math]::Round($clock.Elapsed.TotalSeconds, 1)
    return $scan
}

# PURE. Several roots, one verdict: each root is walked on its own, and a root
# that is missing or could not be read becomes a named unread entry -- never a
# reason to drop the others, never an all-clear. $Optional roots may be absent.
function Merge-WalkScans {
    param($Scans, [string[]]$Optional = @())
    $m = @{ RootState = 'ok'; RootDenied = $false; RootError = ''; RootPath = ''; Hits = (New-Object System.Collections.ArrayList); Examined = 0; Unreadable = (New-Object System.Collections.ArrayList); Vanished = 0; OutOfTime = $false; Seconds = 0; Budget = 0; Links = (New-Object System.Collections.ArrayList); TimedOut = (New-Object System.Collections.ArrayList) }
    $paths = New-Object System.Collections.ArrayList
    $answered = 0
    foreach ($x in @($Scans)) {
        if ($null -eq $x) { continue }
        [void]$paths.Add([string]$x.RootPath)
        $m.Budget = [int]$m.Budget + [int]$x.Budget
        $m.Seconds = [math]::Round([double]$m.Seconds + [double]$x.Seconds, 1)
        if ([string]$x.RootState -eq 'missing') {
            if ($Optional -notcontains [string]$x.RootPath) { [void]$m.Unreadable.Add(@{ Path = ([string]$x.RootPath + ' (not found)'); Denied = $false }) }
            continue
        }
        if ([string]$x.RootState -ne 'ok') { [void]$m.Unreadable.Add(@{ Path = [string]$x.RootPath; Why = [string]$x.RootError; Denied = [bool]$x.RootDenied }); continue }
        $answered++
        # TEMP sits under the profile: a file both walks reach is listed once.
        foreach ($h in @($x.Hits)) { if (-not $m.Hits.Contains($h)) { [void]$m.Hits.Add($h) } }
        foreach ($u in @($x.Unreadable)) { [void]$m.Unreadable.Add($u) }
        foreach ($l in @($x.Links)) { [void]$m.Links.Add($l) }
        $m.Examined += [int]$x.Examined; $m.Vanished += [int]$x.Vanished
        # Each folder is walked on its own budget: name the one cut short.
        if ($x.OutOfTime) { $m.OutOfTime = $true; [void]$m.TimedOut.Add(([string]$x.RootPath + ' (' + [string]$x.Budget + 's, after ' + [string]$x.Examined + ' file(s))')) }
    }
    $m.RootPath = (@($paths.ToArray()) -join ', ')
    return $m
}

if ($SelfTest) {
    $fails = 0
    function T { param([string]$Name, [bool]$Ok, [string]$Got)
        if ($Ok) { Write-Output "[OK]   $Name" } else { Write-Output "[FAIL] $Name$(if ($Got) { ": $Got" })"; $script:fails++ }
    }
    # The gate for a folder named by the environment or a per-user setting.
    $script:DriveKindProbe = { param($dl) if ($dl -eq 'Z') { 'Network' } elseif ($dl -eq 'Q') { 'NoRootDirectory' } elseif ($dl -eq 'U') { 'Unknown' } else { 'Fixed' } }
    T 'root gate: a plain folder on a drive of this PC may be opened' ((Get-RootRefusal 'C:\Users\alice\AppData\Roaming') -ceq '') ''
    T 'root gate: no value names no place (the caller says so itself)' ((Get-RootRefusal '') -ceq '') ''
    $rgWhy = Get-RootRefusal 'Q:\x'
    T 'root gate: a drive letter that is not there is not opened, has its own reason, and is NOT called a network location' ($rgWhy -cmatch 'on a drive letter this run cannot see \(Q:\\x\), so it was not opened' -and $rgWhy -cnotmatch 'network') $rgWhy
    foreach ($rgBad in @('\\fs01\profiles\alice\AppData', '\\host@SSL\DavWWWRoot\a', '\\?\UNC\h\s\a', '\\.\C:\Users\a', 'Z:\redirected\AppData')) {
        $rgWhy = Get-RootRefusal $rgBad
        T ("root gate: $rgBad is not opened, and is called a network or device location or a mapped drive") ($rgWhy -cmatch 'network or device location or a mapped drive' -and $rgWhy -cmatch 'so it was not opened' -and $rgWhy.Contains($rgBad)) $rgWhy
    }
    foreach ($rgBad in @('AppData\Roaming', 'C:Roaming', '\Users\a', 'U:\x', 'C:\a\b:stream')) {
        $rgWhy = Get-RootRefusal $rgBad
        T ("root gate: $rgBad is not opened, and is NOT called a network location") ($rgWhy -cmatch 'not set to a full folder path on a drive of this PC' -and $rgWhy -cnotmatch 'network') $rgWhy
    }
    $rgWhy = Get-RootRefusal ('\\h\s\' + [char]7 + [char]0x202E + 'x')
    # The path is printed beside the reason and the line is capped: a long
    # path must not push 'so it was not opened' or the kind out of the line.
    $rgLong = '\\fileserver01\home$\firstname.lastname\AppData\Local\Microsoft\TokenBroker\Cache\a.very.long.folder.name.that.goes.on.and.on.and.on.and.on.and.on.for.a.while.longer.still\more\and.more\and.yet.more.of.it'
    T 'root gate: words inside the path do not choose the kind' ((Get-ShortRefusal (Get-RootRefusal 'Q:\network or device location or a mapped drive\x')) -ceq 'it is on a drive letter this run cannot see, so it was not opened') ''
    T 'root gate: the short reason for a drive that is not there names it, and no network' ((Get-ShortRefusal (Get-RootRefusal 'Q:\x')) -ceq 'it is on a drive letter this run cannot see, so it was not opened') ''
    T 'root gate: the short reason for any other value says neither' ((Get-ShortRefusal (Get-RootRefusal 'U:\x')) -ceq 'it is not a full folder path on a drive of this PC, so it was not opened') ''
    T 'root gate: what is printed holds only plain printable characters' ($rgWhy -cnotmatch '[^\x20-\x7E]' -and $rgWhy.Contains('\\h\s\??x')) $rgWhy
    $script:DriveKindProbe = $null
    function S { param([hashtable]$Over = @{})
        $b = @{ RootState = 'ok'; RootDenied = $false; RootError = ''; RootPath = 'C:\Users\alice\AppData\Local\Temp'; Hits = @(); Examined = 120; Unreadable = @(); Vanished = 0; OutOfTime = $false; Seconds = 0.4; Budget = 60; Links = @() }
        foreach ($k in $Over.Keys) { $b[$k] = $Over[$k] }
        return $b
    }
    $w5 = New-Object System.Management.Automation.ErrorRecord((New-Object System.ComponentModel.Win32Exception(5)), 'x', 'NotSpecified', $null)
    $w2 = New-Object System.Management.Automation.ErrorRecord((New-Object System.ComponentModel.Win32Exception(2)), 'x', 'NotSpecified', $null)
    $w32 = New-Object System.Management.Automation.ErrorRecord((New-Object System.ComponentModel.Win32Exception(32)), 'x', 'NotSpecified', $null)
    T 'a folder PowerShell names a Junction is a link, not walked' ((Get-DirKind -IsReparse $true -LinkType 'Junction' -Tag $null) -eq 'link') ''
    T 'a profile junction whose LinkType PowerShell could not tell (Start Menu, deny-List ACE) is a link by its tag 0xA0000003, never an unreadable folder' ((Get-DirKind -IsReparse $true -LinkType '' -Tag ([uint32]2684354563)) -eq 'link') ''
    T 'a symbolic link known only by its tag 0xA000000C is a link' ((Get-DirKind -IsReparse $true -LinkType '' -Tag ([uint32]2684354572)) -eq 'link') ''
    T 'a OneDrive cloud folder (tag 0x9000601A) is walked: only links are skipped' ((Get-DirKind -IsReparse $true -LinkType '' -Tag ([uint32]2415944730)) -eq 'walk') ''
    T 'a reparse point whose tag could not be read is unknown (a named gap), never quietly skipped or walked' ((Get-DirKind -IsReparse $true -LinkType '' -Tag $null) -eq 'unknown') ''
    T 'an ordinary folder is walked' ((Get-DirKind -IsReparse $false -LinkType '' -Tag $null) -eq 'walk') ''
    T 'a stream read refused with Win32 error 5 is access denied (Get-Item -Stream says it no other way)' ((Test-Denied $w5) -and -not (Test-Vanished $w5)) ''
    T 'a file gone between the listing and the stream read (Win32 error 2) is churn, never an unreadable file' ((Test-Vanished $w2) -and -not (Test-Denied $w2)) ''
    T 'a sharing violation (Win32 error 32) is neither: it stays an unreadable file, and a gap' ((-not (Test-Denied $w32)) -and -not (Test-Vanished $w32)) ''
    $v = Get-WalkVerdict -Check 'TempHtml' -Scan (S @{ Links = @('C:\Users\alice\AppData\Local\Temp\x') }); $t = $v.Lines -join "`n"
    T 'a junction that was not followed is said and named beside the [OK], never silent' ($t -match '(?m)^\[INFO\] 1 link\(s\) to another folder .* NOT followed.*Temp\\x' -and -not $v.Gap) $t
    $v = Get-WalkVerdict -Check 'OutlookMsg' -Scan (Invoke-Walk -RootPath '' -Select { $null } -Budget 5); $t = $v.Lines -join "`n"
    T 'no path for the Outlook folder at all is a gap, never "No Outlook data folder"' ($v.Gap -and $t -notmatch '\[OK\]') $t
    T 'a right-to-left override in a file name cannot disguise it in the report' ((ConvertTo-PrintablePath ('a' + [char]0x202E + 'gpj.exe')) -eq 'a?gpj.exe') ''
    $long = 'C:\Users\alice\AppData\Local\Temp\' + (('d' * 40 + '\') * 7) + 'deep.html'; $p = ConvertTo-PrintablePath $long
    T 'a path too long to print whole keeps its drive AND its file name' ($long.Length -gt 300 -and $p.Length -le 260 -and $p.StartsWith('C:\Users\alice') -and $p.EndsWith('deep.html')) $p
    T 'a name its parent still lists did not vanish (unknown counts as listed, never as churn)' ((Test-StillListed $PSCommandPath) -and (Test-StillListed 'Z:\dz_no_such_parent\x') -and -not (Test-StillListed (Join-Path $PSScriptRoot 'dz_no_such_file_here.tmp'))) ''
    $v = Get-WalkVerdict -Check 'RansomExt' -Scan (S @{ Hits = @('C:\Users\alice\Documents\budget.xlsx.lockbit  2026-11-13 09:00') }); $t = $v.Lines -join "`n"
    T 'ransomware extension found: the CRITICAL wording the bats always printed, the file listed, and a hit' ($v.Hit -and $t -match '(?m)^\[CRITICAL\]\[T1486\] Files with ransomware-associated extensions found:$' -and $t -match 'budget\.xlsx\.lockbit') $t
    $v = Get-WalkVerdict -Check 'RansomExt' -Scan (S); $t = $v.Lines -join "`n"
    T 'ransomware walk, nothing found: the [OK] wording kept, with how much was examined' ((-not ($v.Hit -or $v.Gap)) -and $t -match '(?m)^\[OK\] No files with known ransomware extensions in user directories\.$') $t
    $m = Merge-WalkScans -Scans @((S @{ RootPath = 'C:\Users\alice' }), (S @{ RootPath = 'C:\Users\Public'; RootState = 'unreadable'; RootError = 'UnauthorizedAccessException: denied'; RootDenied = $true }), (S @{ RootPath = 'C:\T'; RootState = 'missing' }))
    $v = Get-WalkVerdict -Check 'RansomExt' -Scan $m; $t = $v.Lines -join "`n"
    T 'one of the three folders unreadable and one missing: a raised gap that names both, never "[OK] No files with known ransomware extensions" (the old block printed [OK])' ($v.Gap -and $t -match 'C:\\Users\\Public \(UnauthorizedAccessException' -and $t -match 'C:\\T \(not found\)' -and $t -notmatch 'No files with known ransomware') $t
    $m = Merge-WalkScans -Scans @((S @{ RootPath = 'C:\U'; Hits = @('C:\U\AppData\Local\Temp\x.akira  t') }), (S @{ RootPath = 'C:\U\AppData\Local\Temp'; Hits = @('C:\U\AppData\Local\Temp\x.akira  t') }))
    T 'a file both the profile walk and the TEMP walk reach is listed once' (@($m.Hits).Count -eq 1) ''
    $m = Merge-WalkScans -Scans @((S @{ RootPath = 'C:\a'; Hits = @('C:\a\x.akira') }), (S @{ RootPath = 'C:\b'; RootState = 'unreadable'; RootError = 'IOException: x' }))
    $v = Get-WalkVerdict -Check 'RansomExt' -Scan $m
    T 'a hit in one folder and another folder unreadable: both raised' ($v.Hit -and $v.Gap) ($v.Lines -join ' | ')
    $m = Merge-WalkScans -Scans @((S @{ RootPath = 'C:\t1'; RootState = 'missing' }), (S @{ RootPath = 'C:\t2'; RootState = 'missing' })) -Optional @('C:\t1', 'C:\t2')
    $v = Get-WalkVerdict -Check 'TokenCache' -Scan $m; $t = $v.Lines -join "`n"
    T 'token caches that do not exist on this PC are an answer, not a gap' ((-not $v.Gap) -and $t -match '(?m)^\[OK\] No unusual recent token cache modifications\.$') $t
    $v = Get-WalkVerdict -Check 'TokenCache' -Scan (S @{ Hits = @('C:\x\cache.dat  modified 2026-11-13 09:00') }); $t = $v.Lines -join "`n"
    T 'recent token-cache activity is an [INFO] listing to correlate, never a counted finding' ((-not $v.Hit) -and $t -match '(?m)^\[INFO\] Recent AAD/token cache activity' -and $t -notmatch '\[WARNING\]|\[CRITICAL\]') $t
    # The same through the merge of several roots, which is where the reason
    # was once glued onto the path.
    $rgM = Merge-WalkScans -Scans @((S @{ RootState = 'unreadable'; RootPath = $rgLong; RootError = (Get-ShortRefusal (Get-RootRefusal $rgLong)) }), (S @{}))
    $rgV = Get-WalkVerdict -Check 'RansomExt' -Scan $rgM; $rgT = $rgV.Lines -join "`n"
    T 'root gate: a long network root among several keeps its reason whole after the merge' ($rgV.Gap -and $rgT.Contains('(it is a network or device location or a mapped drive, so it was not opened)')) $rgT
    $rgV = Get-WalkVerdict -Check 'RansomExt' -Scan (S @{ Unreadable = @(@{ Path = $rgLong; Why = (Get-ShortRefusal (Get-RootRefusal $rgLong)); Denied = $false }) }); $rgT = $rgV.Lines -join "`n"
    T 'root gate: a long network root keeps its kind and "so it was not opened" in the printed line, and is a gap' ($rgV.Gap -and $rgT -cmatch 'NOT performed' -and $rgT.Contains('(it is a network or device location or a mapped drive, so it was not opened)')) $rgT
    $v = Get-WalkVerdict -Check 'CredStores' -Scan (S @{ Unreadable = @(@{ Path = 'C:\x\Login Data'; Denied = $true }) }); $t = $v.Lines -join "`n"
    T 'a browser credential store that is there and cannot be read: a raised gap, never "[OK] No unusual recent access"' ($v.Gap -and $t -match '(?m)^\[WARNING\] Browser credential store check NOT performed in full' -and $t -notmatch 'No unusual recent access') $t
    $tmpA = Join-Path ([IO.Path]::GetTempPath()) ('dz_fwc_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    T 'a store whose whole folder does not exist is absent (no browser installed), never a gap' (Test-AbsentForSure (Join-Path $tmpA 'Google\Chrome\User Data\Default\Login Data')) ''
    $null = New-Item -ItemType Directory -Path $tmpA -Force
    try {
        T 'a store its parent lists without it is absent' (Test-AbsentForSure (Join-Path $tmpA 'Login Data')) ''
        Set-Content -LiteralPath (Join-Path $tmpA 'Login Data') -Value 'x'
        T 'a store its parent DOES list is not absent, so a failed read of it is a gap' (-not (Test-AbsentForSure (Join-Path $tmpA 'Login Data'))) ''
    } finally { Remove-Item -LiteralPath $tmpA -Recurse -Force -EA SilentlyContinue }
    $den = @{ Path = 'C:\Users\alice\AppData\Local\Temp\locked'; Denied = $true }
    $io = @{ Path = 'C:\Users\alice\AppData\Local\Temp\broken'; Denied = $false }

    $v = Get-WalkVerdict -Check 'TempAds' -Scan (S); $t = $v.Lines -join "`n"
    T 'ADS, a clean walk: the [OK] wording the bats always printed, plus how much was examined' ((-not ($v.Hit -or $v.Gap)) -and $v.Deferred -eq 0 -and $t -match '(?m)^\[OK\] No suspicious ADS in Temp\.$' -and $t -match '\[INFO\] 120 file\(s\) examined under C:\\Users\\alice\\AppData\\Local\\Temp in 0\.4 s\.') $t
    $v = Get-WalkVerdict -Check 'TempAds' -Scan (S @{ Hits = @('C:\T\a.txt :: payload') }); $t = $v.Lines -join "`n"
    T 'ADS, one hit: the WARNING wording the bats always printed' ($v.Hit -and (-not $v.Gap) -and $t -match '(?m)^\[WARNING\] Alternate data stream \(T1564\.004\): C:\\T\\a\.txt :: payload$') $t
    $v = Get-WalkVerdict -Check 'TempAds' -Scan (S @{ Unreadable = @($den, $io) }) -IsElevated $true; $t = $v.Lines -join "`n"
    T 'ADS, folders that could not be read and no hit: a raised gap that names them, never "[OK] No suspicious ADS"' ($v.Gap -and (-not $v.Hit) -and $t -match '(?m)^\[WARNING\] Alternate-data-stream check NOT performed in full -- 2 folder\(s\) or file\(s\) could not be read \(C:\\Users\\alice\\AppData\\Local\\Temp\\locked; ' -and $t -notmatch 'No suspicious ADS' -and $t -match 'Nothing was found in what could be read') $t
    $v = Get-WalkVerdict -Check 'TempAds' -Scan (S @{ Unreadable = @($den) }) -IsElevated $false; $t = $v.Lines -join "`n"
    T 'ADS, standard-user token, every failure access denied: a RAISED gap -- this is the user''s own folder, the token does not explain a denial there' ($v.Gap -and $t -match '(?m)^\[WARNING\] Alternate-data-stream check NOT performed in full' -and $t -notmatch '\[OK\]' -and $t -notmatch 'DEFERRED') $t
    $v = Get-WalkVerdict -Check 'TempAds' -Scan (S @{ Unreadable = @($den, $io) }) -IsElevated $false
    T 'ADS, standard-user token, one failure NOT access denied: a raised gap, the token does not explain it' ($v.Gap -and $v.Deferred -eq 0) ($v.Lines -join ' | ')
    $v = Get-WalkVerdict -Check 'TempAds' -Scan (S @{ Unreadable = @($den) }) -IsElevated $true
    T 'ADS, administrator token, access denied: a raised gap, not a deferral' ($v.Gap -and $v.Deferred -eq 0) ($v.Lines -join ' | ')
    $v = Get-WalkVerdict -Check 'TempAds' -Scan (S @{ Hits = @('C:\T\a.txt :: x'); Unreadable = @($den) }); $t = $v.Lines -join "`n"
    T 'ADS, a hit AND an unreadable folder: BOTH the finding and the gap -- one hit cannot hide an incomplete walk' ($v.Hit -and $v.Gap -and $t -match '(?m)^\[WARNING\] Alternate-data-stream check NOT performed in full -- 1 folder\(s\) or file\(s\) could not be read') $t
    $v = Get-WalkVerdict -Check 'TempAds' -Scan (S @{ OutOfTime = $true; Examined = 9000; Budget = 60 }) -IsElevated $false; $t = $v.Lines -join "`n"
    T 'the time budget ran out: a raised gap on any token (time is not the token), never [OK]' ($v.Gap -and $v.Deferred -eq 0 -and $t -match 'the 60s time budget ran out after 9000 file\(s\)' -and $t -notmatch '\[OK\]') $t
    $v = Get-WalkVerdict -Check 'TempAds' -Scan (S @{ RootState = 'missing' }); $t = $v.Lines -join "`n"
    T 'TEMP itself not found: a raised gap, not the old unraised [SKIPPED]' ($v.Gap -and $t -match '(?m)^\[WARNING\] Alternate-data-stream check NOT performed -- the folder .* was not found' -and $t -notmatch '\[SKIPPED\]') $t
    $v = Get-WalkVerdict -Check 'TempAds' -Scan (S @{ RootState = 'unreadable'; RootDenied = $true; RootError = 'UnauthorizedAccessException: denied' }) -IsElevated $false
    T 'TEMP unreadable on a standard-user token (denied): a raised gap, never a deferral' ($v.Gap -and ($v.Lines -join ' ') -notmatch 'DEFERRED') ($v.Lines -join ' | ')
    $v = Get-WalkVerdict -Check 'TempAds' -Scan (S @{ RootState = 'unreadable'; RootDenied = $false; RootError = 'IOException: device not ready' }) -IsElevated $false
    T 'TEMP unreadable for a reason that is not access denied: a raised gap' ($v.Gap -and ($v.Lines -join "`n") -match 'device not ready') ($v.Lines -join ' | ')
    $v = Get-WalkVerdict -Check 'TempAds' -Scan (S @{ Vanished = 3 })
    T 'files that vanished mid-walk are churn: still [OK], counted in the INFO line' ((-not $v.Gap) -and ($v.Lines -join "`n") -match '3 vanished while being read \(ordinary churn\)') ($v.Lines -join ' | ')
    $many = @(1..30 | ForEach-Object { "C:\T\f$_.txt :: s" })
    $v = Get-WalkVerdict -Check 'TempAds' -Scan (S @{ Hits = $many }); $t = $v.Lines -join "`n"
    T 'thirty hits: twenty-five listed, the rest counted' (@($v.Lines | Where-Object { $_ -match '^\[WARNING\] Alternate data stream' }).Count -eq 25 -and $t -match '\[INFO\] 5 more not listed \(30 in all\)') $t
    $v = Get-WalkVerdict -Check 'TempAds' -Scan (S @{ Hits = @(('C:\T\a' + [char]10 + '[OK] No suspicious ADS in Temp.txt :: s')) })
    T 'a line break in a file name cannot forge an [OK] line' (@($v.Lines | Where-Object { $_ -match '^\[OK\]' }).Count -eq 0) ($v.Lines -join ' | ')

    $v = Get-WalkVerdict -Check 'TempHtml' -Scan (S); $t = $v.Lines -join "`n"
    T 'HTML, a clean walk: the [OK] wording the bats always printed' ($t -match '(?m)^\[OK\] No oversized HTML/HTA files in user TEMP\.$') $t
    $v = Get-WalkVerdict -Check 'TempHtml' -Scan (S @{ Hits = @('C:\T\big.html  312.5 KB  2026-11-01 10:00') }); $t = $v.Lines -join "`n"
    T 'HTML, one hit: the WARNING header the bats always printed, the file listed beneath it untagged' ($v.Hit -and $t -match '(?m)^\[WARNING\] Large HTML/HTA files in Temp:$' -and $t -match '(?m)^    C:\\T\\big\.html  312\.5 KB' -and @($v.Lines | Where-Object { $_ -match '^\[WARNING\]' }).Count -eq 1) $t
    $v = Get-WalkVerdict -Check 'TempHtml' -Scan (S @{ Unreadable = @($io) })
    T 'HTML, an unreadable folder and no hit: a raised gap, never "[OK] No oversized"' ($v.Gap -and ($v.Lines -join "`n") -notmatch 'No oversized' -and ($v.Lines -join "`n") -match 'Oversized HTML/HTA check NOT performed in full') ($v.Lines -join ' | ')

    $v = Get-WalkVerdict -Check 'OutlookMsg' -Scan (S @{ RootState = 'missing'; RootPath = 'C:\Users\alice\AppData\Local\Microsoft\Outlook' }); $t = $v.Lines -join "`n"
    T 'Outlook, no data folder: [OK] that SAYS the folder does not exist -- an answer, not a guess' ((-not $v.Gap) -and $v.Deferred -eq 0 -and $t -match '(?m)^\[OK\] No Outlook data folder for this user \(C:\\Users\\alice\\AppData\\Local\\Microsoft\\Outlook does not exist\)') $t
    $v = Get-WalkVerdict -Check 'OutlookMsg' -Scan (S); $t = $v.Lines -join "`n"
    T 'Outlook, a clean walk: [OK], and no "may be absent" hedge -- it looked' ($t -match '(?m)^\[OK\] No recent Outlook \.msg/\.oft artefacts\.$' -and $t -notmatch 'may be absent') $t
    $v = Get-WalkVerdict -Check 'OutlookMsg' -Scan (S @{ Hits = @('C:\O\x.msg  2026-11-09 08:00') }); $t = $v.Lines -join "`n"
    T 'Outlook, one hit: the WARNING header the bats always printed' ($v.Hit -and $t -match '(?m)^\[WARNING\] Recent Outlook \.msg/\.oft artefacts \(review for CVE-2023-23397 NTLM relay\):$') $t
    $v = Get-WalkVerdict -Check 'OutlookMsg' -Scan (S @{ RootState = 'unreadable'; RootError = 'IOException: x' })
    T 'Outlook, the folder exists but could not be read: a raised gap, never the old [OK]' ($v.Gap -and ($v.Lines -join "`n") -notmatch '\[OK\]') ($v.Lines -join ' | ')
    $v = Get-WalkVerdict -Check 'DownloadsHtml' -Scan (S @{ Hits = @('C:\D\invoice.hta  410.0 KB  2026-11-20 09:00') }); $t = $v.Lines -join "`n"
    T 'Downloads, one hit: a LISTING under an [INFO] header, the file named, never a counted finding' ((-not $v.Hit) -and (-not $v.Gap) -and $t -match '(?m)^\[INFO\] HTML/HTA files over 200 KB in Downloads' -and $t -match '(?m)^    C:\\D\\invoice\.hta' -and $t -notmatch '\[(WARNING|CRITICAL)\]') $t
    $v = Get-WalkVerdict -Check 'DownloadsHtml' -Scan (S @{ RootState = 'missing'; RootPath = 'C:\Users\alice\Downloads' }); $t = $v.Lines -join "`n"
    T 'Downloads, no folder: [OK] that SAYS the folder does not exist' ((-not $v.Gap) -and $t -match '(?m)^\[OK\] No Downloads folder for this user \(C:\\Users\\alice\\Downloads does not exist\)') $t
    $v = Get-WalkVerdict -Check 'DownloadsHtml' -Scan (S @{ Unreadable = @($io) }); $t = $v.Lines -join "`n"
    T 'Downloads, a folder that could not be read: a raised gap, never "[OK] No HTML/HTA files"' ($v.Gap -and $t -match 'Downloads HTML/HTA listing NOT performed in full' -and $t -notmatch '\[OK\] No HTML') $t
    $v = Get-WalkVerdict -Check 'DownloadsHtml' -Scan (S @{ RootState = 'unreadable'; RootError = 'UnauthorizedAccessException: denied' })
    T 'Downloads, the folder itself refused: a raised gap on either token (it is the user''s own folder)' ($v.Gap -and $v.Deferred -eq 0) ($v.Lines -join ' | ')
    foreach ($pr in @(@('DownloadsExe', 'C:\D\setup.exe', 'Programs, scripts, installers and disk images in Downloads', 'Downloads program listing', 'No programs, scripts'), @('AppDataExe', 'C:\R\x\a.dll', 'Programs and libraries in the roaming AppData folder', 'AppData program listing', 'No programs or libraries'))) {
        $v = Get-WalkVerdict -Check $pr[0] -Scan (S @{ Hits = @($pr[1] + '  12.0 KB  2026-11-20 09:00') }); $t = $v.Lines -join "`n"
        T "$($pr[0]), one hit: listed under an [INFO] header, never a counted finding" ((-not $v.Hit) -and (-not $v.Gap) -and $t.Contains('[INFO] ' + $pr[2]) -and $t.Contains('    ' + $pr[1]) -and $t -notmatch '\[(WARNING|CRITICAL)\]') $t
        $v = Get-WalkVerdict -Check $pr[0] -Scan (S @{ Unreadable = @($io) }); $t = $v.Lines -join "`n"
        T "$($pr[0]), a folder that could not be read: a raised gap, never the all-clear" ($v.Gap -and $t.Contains($pr[3] + ' NOT performed in full') -and -not $t.Contains($pr[4])) $t
        $v = Get-WalkVerdict -Check $pr[0] -Scan (S @{ RootState = 'unreadable'; RootError = 'it is a network or device location or a mapped drive, so it was not opened' }); $t = $v.Lines -join "`n"
        T "$($pr[0]), a folder on another computer: NOT performed, raised, and says it was not opened" ($v.Gap -and $t -match 'NOT performed -- ' -and $t -match 'so it was not opened' -and $t -notmatch '\[OK\]') $t
        $many = @(1..2003 | ForEach-Object { 'C:\D\f' + $_ + '.exe  1.0 KB  ' + $(if ($_ -eq 2003) { '2026-12-01 09:00' } else { '2020-01-01 09:00' }) })
        $v = Get-WalkVerdict -Check $pr[0] -Scan (S @{ Hits = $many }); $t = $v.Lines -join "`n"
        T "$($pr[0]), more than it lists: the newest are listed first and the rest is counted" ([string]$v.Lines[1] -ceq '    C:\D\f2003.exe  1.0 KB  2026-12-01 09:00' -and @($v.Lines | Where-Object { ([string]$_).StartsWith('    ') }).Count -eq 2000 -and $t.Contains('3 more not listed (2003 in all; the newest are listed)')) ([string]$v.Lines[1])
    }
    $v = Get-WalkVerdict -Check 'DownloadsExe' -Scan (S @{ RootState = 'missing'; RootPath = 'C:\Users\alice\Downloads' })
    T 'DownloadsExe, no folder: [OK] that SAYS the folder does not exist' ((-not $v.Gap) -and ($v.Lines -join ' ') -match '^\[OK\] No Downloads folder for this user') ($v.Lines -join ' | ')
    $v = Get-WalkVerdict -Check 'AppDataExe' -Scan (S @{ RootState = 'missing'; RootPath = 'C:\Users\alice\AppData\Roaming' })
    T 'AppDataExe, no folder: a raised gap (every account has one)' ($v.Gap -and ($v.Lines -join ' ') -notmatch '\[OK\]') ($v.Lines -join ' | ')
    $v = Get-WalkVerdict -Check 'DownloadsExe' -Scan (Merge-WalkScans -Scans @((S @{ RootPath = 'D:\Downloads'; OutOfTime = $true; Budget = 60; Examined = 9000 }), (S @{ RootPath = 'C:\Users\alice\Downloads'; Budget = 60; Examined = 3 }))); $t = $v.Lines -join "`n"
    T 'two folders, one cut short: the line names that folder and its own budget' ($v.Gap -and $t.Contains('the time budget ran out in D:\Downloads (60s, after 9000 file(s)), so ') -and -not $t.Contains('120s')) $t
    $g = Get-DownloadRoots -Shell 'D:\Downloads' -ProfileDir 'C:\Users\alice'
    T 'Downloads moved: both folders are read, the profile''s own as the optional one' ((@($g.Roots) -join '|') -ceq 'D:\Downloads|C:\Users\alice\Downloads' -and (@($g.Optional) -join '|') -ceq 'C:\Users\alice\Downloads') (@($g.Roots) -join '|')
    foreach ($pr in @('C:\Users\alice\Downloads', 'c:\users\ALICE\downloads\')) {
        $g = Get-DownloadRoots -Shell $pr -ProfileDir 'C:\Users\alice\'
        T "Downloads where it always is ($pr): one folder, not optional" (@($g.Roots).Count -eq 1 -and @($g.Optional).Count -eq 0 -and [string]@($g.Roots)[0] -ceq $pr) (@($g.Roots) -join '|')
    }
    $g = Get-DownloadRoots -Shell '' -ProfileDir 'C:\Users\alice'
    T 'Downloads, no value from Windows: the profile''s own folder, not optional' ((@($g.Roots) -join '|') -ceq 'C:\Users\alice\Downloads' -and @($g.Optional).Count -eq 0) (@($g.Roots) -join '|')
    $g = Get-DownloadRoots -Shell '' -ProfileDir ''
    T 'Downloads, neither value: one empty root, which the walk reports as a gap' (@($g.Roots).Count -eq 1 -and [string]@($g.Roots)[0] -ceq '' -and (Invoke-Walk -RootPath ([string]@($g.Roots)[0]) -Select { } -Budget 5).RootState -ceq 'unreadable') ''
    $g = Get-DownloadRoots -Shell '\\srv\home\dl' -ProfileDir 'C:\Users\alice'
    T 'Downloads on a server: the profile''s own folder is still read' (@($g.Roots).Count -eq 2 -and [string]@($g.Roots)[1] -ceq 'C:\Users\alice\Downloads') (@($g.Roots) -join '|')
    T 'a file placed today with an old written date sorts as today' ((Get-ListedDate ([datetime]'2019-01-02 03:04') ([datetime]'2026-12-27 10:00')) -ceq '2026-12-27 10:00') ''
    T 'a file written after it was made sorts by the writing' ((Get-ListedDate ([datetime]'2026-12-27 10:00') ([datetime]'2019-01-02 03:04')) -ceq '2026-12-27 10:00') ''
    foreach ($pr in @('.exe', '.dll', '.ps1', '.bat', '.vbs', '.js', '.hta', '.scr', '.msi', '.msix', '.msixbundle', '.appinstaller', '.iso', '.lnk')) { T "the Downloads listing looks for $pr" ($script:DownloadExts -ccontains $pr) '' }
    foreach ($pr in @(@('a.EXE', '.exe'), @('a.exe.', '.exe'), @('a.exe . ', '.exe'), @('invoice.pdf.js', '.js'), @('data.json', '.json'), @('app.exe.config', '.config'), @('noext', ''))) {
        T "the extension of '$($pr[0])' is '$($pr[1])'" ((Get-NameExt $pr[0]) -ceq $pr[1]) (Get-NameExt $pr[0])
    }
    foreach ($pr in @(@('TempExe', 'User TEMP program listing'), @('SysTempExe', 'System TEMP program listing'), @('Sys32New', 'System32 recent-program listing'))) {
        $v = Get-WalkVerdict -Check $pr[0] -Scan (S @{ Hits = @('C:\X\dz_new.exe  1 KB  2026-12-26 09:00') }); $t = $v.Lines -join "`n"
        T "$($pr[0]), a program: listed as [INFO], nothing raised" (-not $v.Hit -and -not $v.Gap -and $t.StartsWith('[INFO] Programs') -and $t.Contains('    C:\X\dz_new.exe') -and $t -notmatch '\[(WARNING|CRITICAL|OK)\]') $t
        $v = Get-WalkVerdict -Check $pr[0] -Scan (S @{ Unreadable = @(@{ Path = 'C:\X\locked'; Denied = $true }) }); $t = $v.Lines -join "`n"
        T "$($pr[0]), a folder that could not be read: a raised gap that names it, never [OK]" ($v.Gap -and $t.Contains($pr[1] + ' NOT performed in full') -and $t.Contains('C:\X\locked') -and $t -notmatch '\[OK\]') $t
        $v = Get-WalkVerdict -Check $pr[0] -Scan (S @{ RootState = 'missing'; RootPath = 'C:\X' }); $t = $v.Lines -join "`n"
        T "$($pr[0]), no folder: a raised gap" ($v.Gap -and $t -notmatch '\[OK\]') $t
    }
    # Both directions of the date: "forfiles /d -14" had them the wrong way round.
    $now = [datetime]'2026-12-27 12:00'
    foreach ($pr in @(@('2026-12-27 11:00', $true, 'an hour ago'), @('2026-12-13 12:00', $true, 'on the cut'), @('2026-12-13 11:59', $false, 'a minute before the cut'), @('2019-01-02 03:04', $false, 'years ago'), @('2027-01-01 00:00', $true, 'in the future'))) {
        T "a program dated $($pr[2]) is recent: $($pr[1])" ((Test-RecentDate -Listed $pr[0] -Now $now -Days 14) -eq $pr[1]) ''
    }
    T 'depth: System32 is read by itself, TEMP to the bottom, RansomExt three levels' ((Get-CheckDepth 'Sys32New') -eq 0 -and (Get-CheckDepth 'TempExe') -eq -1 -and (Get-CheckDepth 'SysTempExe') -eq -1 -and (Get-CheckDepth 'RansomExt') -eq 3) ''
    $v = Get-WalkVerdict -Check 'Sys32New' -Scan (S @{})
    T 'System32: the line says its subfolders were not examined and which files the dates miss' (($v.Lines -join "`n").Contains('its subfolders were not examined; a file moved in, or copied over an existing one, can keep older dates') -and ($v.Lines -join "`n") -notmatch 'placed or changed') ($v.Lines -join ' | ')
    if ($fails) { Write-Output "[FAIL] $fails file_walk_check self-test expectation(s) unmet"; exit 1 }
    Write-Output '[OK] file_walk_check self-test: a hit keeps its wording; folders or files that could not be read, or a walk that ran out of time, are a raised gap (on either token: a denial there is never a deferral); a missing Outlook folder is said; and a clean walk says how much it examined.'
    exit 0
}

# --- live ---------------------------------------------------------------------
if (-not $Check) { 'file_walk_check: -Check is required (TempAds, TempHtml, OutlookMsg, RansomExt, TokenCache, CredStores, DownloadsHtml, DownloadsExe, AppDataExe, TempExe, SysTempExe or Sys32New).'; exit 1 }
if ($Elevated -lt 0) {
    $Elevated = 0
    try { if ((New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { $Elevated = 1 } } catch {}
}
$rootPath = $Root
if (-not $rootPath) {
    if ($Check -eq 'OutlookMsg') {
        $lad = [Environment]::GetFolderPath('LocalApplicationData', 'DoNotVerify')
        # Joined as text: Join-Path asks for the drive, and writes an error and
        # returns nothing for a drive letter that is not there.
        if ($lad) { $rootPath = (([string]$lad).TrimEnd('\') + '\Microsoft\Outlook') }
    } elseif ($Check -eq 'DownloadsHtml' -or $Check -eq 'DownloadsExe') {
        # Where Windows says Downloads is (User Shell Folders), so a folder
        # moved to another drive is the one read; the profile's own folder
        # when that value is absent or cannot be read.
        $dl = ''
        try { $dl = [string](Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name '{374DE290-123F-4565-9164-39C4925E467B}' -ErrorAction Stop).'{374DE290-123F-4565-9164-39C4925E467B}' } catch {}
        if ($dl) { $dl = [Environment]::ExpandEnvironmentVariables($dl) }
        $dlRoots = Get-DownloadRoots -Shell $dl -ProfileDir ([string]$env:USERPROFILE)
        $rootPath = [string]$dlRoots.Roots[0]
        # The value is one this account can set: a network path there is
        # not walked, and the check says it was not performed.
    } elseif ($Check -eq 'SysTempExe' -or $Check -eq 'Sys32New') {
        # Asked of Windows, not of this window's variables. A 32-bit process
        # that opens System32 is given SysWOW64; Sysnative is the real one.
        $winDir = ([string][Environment]::GetFolderPath('Windows')).TrimEnd('\')
        if ($winDir) { $rootPath = $winDir + $(if ($Check -eq 'Sys32New') { $(if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { '\Sysnative' } else { '\System32' }) } else { '\Temp' }) }
    } else { $rootPath = $env:TEMP }
    # Each of these is a value this account can set (the environment, a
    # shell-folder setting): one that is not on this PC is not walked, and
    # the check says it was not performed. -Root (CI) names its own folder.
    if ($rootPath) { $rootWhy = Get-RootRefusal ([string]$rootPath); if ($rootWhy) { $script:NotLocalRoots = @{ ([string]$rootPath) = $rootWhy } } }
}
$select = $null
if ($Check -eq 'TempAds') {
    $select = {
        param($f)
        $s = @(Get-Item -LiteralPath $f.FullName -Stream * -ErrorAction Stop | Where-Object { $_.Stream -ne ':$DATA' -and $_.Stream -ne 'Zone.Identifier' })
        if ($s.Count -gt 0) { return ($f.FullName + ' :: ' + (@($s | ForEach-Object { [string]$_.Stream }) -join ', ')) }
        return $null
    }
} elseif ($Check -eq 'TempHtml' -or $Check -eq 'DownloadsHtml') {
    $select = {
        param($f)
        if (@('.html', '.htm', '.hta') -contains ([string]$f.Extension).ToLowerInvariant() -and $f.Length -gt $script:HtmlBytes) {
            return ($f.FullName + '  ' + [math]::Round($f.Length / 1024, 1).ToString([Globalization.CultureInfo]::InvariantCulture) + ' KB  ' + $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture))
        }
        return $null
    }
} elseif (@('DownloadsExe', 'AppDataExe', 'TempExe', 'SysTempExe') -contains $Check) {
    $listExts = $(if ($Check -eq 'AppDataExe') { $script:AppDataExts } else { $script:DownloadExts })
    $select = {
        param($f)
        if ($listExts -contains (Get-NameExt ([string]$f.Name))) {
            return ($f.FullName + '  ' + [math]::Round($f.Length / 1024, 1).ToString([Globalization.CultureInfo]::InvariantCulture) + ' KB  ' + (Get-ListedDate $f.LastWriteTime $f.CreationTime))
        }
        return $null
    }
} elseif ($Check -eq 'Sys32New') {
    $walkNow = Get-Date
    $select = {
        param($f)
        if ($script:Sys32Exts -notcontains (Get-NameExt ([string]$f.Name))) { return $null }
        $when = Get-ListedDate $f.LastWriteTime $f.CreationTime
        if (-not (Test-RecentDate -Listed $when -Now $walkNow -Days $script:Sys32Days)) { return $null }
        return ($f.FullName + '  ' + [math]::Round($f.Length / 1024, 1).ToString([Globalization.CultureInfo]::InvariantCulture) + ' KB  ' + $when)
    }
} elseif ($Check -eq 'RansomExt') {
    $select = {
        param($f)
        if ($script:RansomExts -contains ([string]$f.Extension).ToLowerInvariant()) {
            return ($f.FullName + '  ' + $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture))
        }
        return $null
    }
} elseif ($Check -eq 'TokenCache') {
    $tcut = (Get-Date).AddHours(-2)
    $select = {
        param($f)
        if ($f.LastWriteTime -gt $tcut) { return ($f.FullName + '  modified ' + $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)) }
        return $null
    }
} elseif ($Check -eq 'OutlookMsg') {
    $cut = (Get-Date).AddDays(-$script:MsgDays)
    $select = {
        param($f)
        if (@('.msg', '.oft') -contains ([string]$f.Extension).ToLowerInvariant() -and $f.LastWriteTime -gt $cut) {
            return ($f.FullName + '  ' + $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture))
        }
        return $null
    }
}
if ($BudgetSeconds -lt 0) { $BudgetSeconds = [int]$script:Checks[$Check].Budget }
# Several roots for the checks that read more than one folder. -Root (CI)
# replaces all of them with one scratch folder.
$roots = @($rootPath); $optional = @()
if ($RootList -and $RootList.Count -gt 0) { $roots = @($RootList) }
elseif (-not $Root) {
    $lad = [Environment]::GetFolderPath('LocalApplicationData', 'DoNotVerify'); $rad = [Environment]::GetFolderPath('ApplicationData', 'DoNotVerify')
    if ($Check -eq 'RansomExt') { $roots = @($env:USERPROFILE, (([string]$env:SystemDrive).TrimEnd('\') + '\Users\Public'), $env:TEMP) }
    elseif ($Check -eq 'DownloadsHtml' -or $Check -eq 'DownloadsExe') {
        $roots = @($dlRoots.Roots); $optional = @($dlRoots.Optional)
        # The second folder is left out, of the walk and of the line that says
        # what was read, only when its parent answers without it.
        if ($roots.Count -gt 1 -and -not (Get-RootRefusal ([string]$roots[1])) -and (Test-AbsentForSure ([string]$roots[1]))) { $roots = @($roots[0]); $optional = @() }
    }
    elseif ($Check -eq 'SysTempExe' -and $winDir) {
        # Newer builds give SYSTEM a folder of its own; older ones have none,
        # and it is then left out of the line that says what was read.
        $st2 = $winDir + '\SystemTemp'
        if (-not (Test-AbsentForSure $st2)) { $roots = @([string]$rootPath, $st2); $optional = @($st2) }
    }
    elseif ($Check -eq 'AppDataExe') {
        # Where Windows says the folder is, and where this window's variable
        # says it is: a program goes by one or the other.
        $roots = @([string]$rad)
        $ead = [string]$env:APPDATA
        if ($ead -and -not [string]::Equals($ead.TrimEnd('\'), ([string]$rad).TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)) { $roots += $ead }
        $rootPath = $roots[0]
    }
    elseif ($Check -eq 'TokenCache') {
        # Not every PC has each cache: absent is an answer, not a gap.
        $roots = @('', ''); if ($lad) { $roots = @((([string]$lad).TrimEnd('\') + '\Microsoft\TokenBroker\Cache'), (([string]$lad).TrimEnd('\') + '\Microsoft\Credentials'), (([string]$lad).TrimEnd('\') + '\.IdentityService')) }; $optional = $roots
    } elseif ($Check -eq 'CredStores') {
        $roots = @(); if (-not $lad) { $roots += '' }; if (-not $rad) { $roots += '' }; if ($lad) { $roots += (([string]$lad).TrimEnd('\') + '\Google\Chrome\User Data\Default\Login Data'); $roots += (([string]$lad).TrimEnd('\') + '\Microsoft\Edge\User Data\Default\Login Data') }; if ($rad) { $roots += (([string]$rad).TrimEnd('\') + '\Mozilla\Firefox\Profiles') }; $optional = $roots
    }
}
if (-not $Root -and -not ($RootList -and $RootList.Count -gt 0)) {
    foreach ($r in @($roots)) {
        if (-not $r) { continue }
        $rootWhy = Get-RootRefusal ([string]$r)
        if ($rootWhy) { if (-not $script:NotLocalRoots) { $script:NotLocalRoots = @{} }; $script:NotLocalRoots[[string]$r] = $rootWhy }
    }
}
$v = $null
try {
    if ($Check -eq 'CredStores') {
        # Not a walk: three named stores, each read by itself. A store that
        # is not there is a browser that is not installed; one that is there
        # and cannot be read is said, never passed as quiet.
        $acut = (Get-Date).AddHours(-24)
        $scan = @{ RootState = 'ok'; RootDenied = $false; RootError = ''; RootPath = (@($roots) -join ', '); Hits = (New-Object System.Collections.ArrayList); Examined = 0; Unreadable = (New-Object System.Collections.ArrayList); Vanished = 0; OutOfTime = $false; Seconds = 0; Budget = $BudgetSeconds; Links = @() }
        foreach ($p in $roots) {
            # No folder named is not 'no browser installed': nothing was looked at.
            if (-not $p) { [void]$scan.Unreadable.Add(@{ Path = 'a store'; Why = 'Windows did not say where its folder is'; Denied = $false }); continue }
            if ($script:NotLocalRoots -and $script:NotLocalRoots.ContainsKey([string]$p)) { [void]$scan.Unreadable.Add(@{ Path = [string]$p; Why = (Get-ShortRefusal ([string]$script:NotLocalRoots[[string]$p])); Denied = $false }); continue }
            # Asked directly: File.Exists and Directory.Exists answer "no"
            # for a path this account may not read, so they cannot tell a
            # browser that is not installed from a store that refused us.
            try {
                $it = Get-Item -LiteralPath $p -Force -ErrorAction Stop
                $scan.Examined++
                if ($it.LastAccessTime -gt $acut) { [void]$scan.Hits.Add(($p + ' accessed ' + $it.LastAccessTime.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture))) }
            } catch {
                if ((Test-Vanished $_) -and (Test-AbsentForSure $p)) { continue }
                [void]$scan.Unreadable.Add(@{ Path = $p; Denied = (Test-Denied $_) })
            }
        }
        $v = Get-WalkVerdict -Check $Check -Scan $scan -IsElevated ($Elevated -eq 1)
    } elseif ($roots.Count -gt 1) {
        $each = [math]::Max(1, [int][math]::Floor($BudgetSeconds / $roots.Count))
        # These keep the whole budget for the first folder; the second has its own.
        if (@('DownloadsHtml', 'DownloadsExe', 'SysTempExe') -contains $Check) { $each = $BudgetSeconds }
        $scans = @(); foreach ($r in $roots) { $scans += (Invoke-Walk -RootPath $r -Select $select -Budget $each -MaxDepth (Get-CheckDepth $Check)) }
        $v = Get-WalkVerdict -Check $Check -Scan (Merge-WalkScans -Scans $scans -Optional $optional) -IsElevated ($Elevated -eq 1)
    } else {
        $v = Get-WalkVerdict -Check $Check -Scan (Invoke-Walk -RootPath $rootPath -Select $select -Budget $BudgetSeconds -MaxDepth (Get-CheckDepth $Check)) -IsElevated ($Elevated -eq 1)
    }
} catch { $v = $null }
if ($null -eq $v -or @($v.Lines).Count -eq 0) {
    # No verdict is never a verdict: say so and raise it as this check's gap.
    ('[WARNING] ' + $script:Checks[$Check].What + ' NOT performed -- the walk failed before it produced a verdict (' + $script:Checks[$Check].Tech + ').')
    $v = @{ Lines = @(); Hit = $false; Gap = $true; Deferred = 0 }
}
# Sysnative exists only for a 32-bit process: the report names the folder a
# reader can open.
foreach ($l in $v.Lines) { if ($Check -eq 'Sys32New' -and $winDir) { ([string]$l).Replace($winDir + '\Sysnative', $winDir + '\System32') } else { $l } }
# The bat raises a row when this is absent: a helper that never got this far
# printed no verdict, and no marker must not read as nothing found.
Write-Marker -Name (@{ TempAds = 'ads'; TempHtml = 'htmltemp'; OutlookMsg = 'outlookmsg'; RansomExt = 'ransom'; TokenCache = 'tokencache'; CredStores = 'credstore'; DownloadsHtml = 'htmldl'; DownloadsExe = 'exedl'; AppDataExe = 'exeappdata'; TempExe = 'exetemp'; SysTempExe = 'exesystemp'; Sys32New = 'sys32new' }[$Check] + '_done') -Sev 'done'
# Marker names are written out, not built: lint_unraised_findings reads them.
if ($Check -eq 'TempAds') {
    if ($v.Hit) { Write-Marker -Name 'ads_hit' -Sev 'hit' }
    if ($v.Gap) { Write-Marker -Name 'ads_gap' -Sev 'WARNING' }
} elseif ($Check -eq 'TempHtml') {
    if ($v.Hit) { Write-Marker -Name 'htmltemp_hit' -Sev 'hit' }
    if ($v.Gap) { Write-Marker -Name 'htmltemp_gap' -Sev 'WARNING' }
} elseif ($Check -eq 'OutlookMsg') {
    if ($v.Hit) { Write-Marker -Name 'outlookmsg_hit' -Sev 'hit' }
    if ($v.Gap) { Write-Marker -Name 'outlookmsg_gap' -Sev 'WARNING' }
} elseif ($Check -eq 'RansomExt') {
    if ($v.Hit) { Write-Marker -Name 'ransom_hit' -Sev 'CRITICAL' }
    if ($v.Gap) { Write-Marker -Name 'ransom_gap' -Sev 'WARNING' }
} elseif ($Check -eq 'TokenCache') {
    if ($v.Gap) { Write-Marker -Name 'tokencache_gap' -Sev 'WARNING' }
} elseif ($Check -eq 'DownloadsHtml') {
    if ($v.Gap) { Write-Marker -Name 'htmldl_gap' -Sev 'WARNING' }
} elseif ($Check -eq 'DownloadsExe') {
    if ($v.Gap) { Write-Marker -Name 'exedl_gap' -Sev 'WARNING' }
} elseif ($Check -eq 'AppDataExe') {
    if ($v.Gap) { Write-Marker -Name 'exeappdata_gap' -Sev 'WARNING' }
} elseif ($Check -eq 'TempExe') {
    if ($v.Gap) { Write-Marker -Name 'exetemp_gap' -Sev 'WARNING' }
} elseif ($Check -eq 'SysTempExe') {
    if ($v.Gap) { Write-Marker -Name 'exesystemp_gap' -Sev 'WARNING' }
} elseif ($Check -eq 'Sys32New') {
    if ($v.Gap) { Write-Marker -Name 'sys32new_gap' -Sev 'WARNING' }
} else {
    if ($v.Gap) { Write-Marker -Name 'credstore_gap' -Sev 'WARNING' }
}
exit 0
