# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It builds a scratch folder under RUNNER_TEMP, plants files in it and puts a
# deny ACL on one subfolder; do not run it on a machine you use. It lives in
# .github/ so it never reaches a USB stick (make_usb_stick.ps1 excludes the
# directory), and outside the workflow file because GitHub refuses to run a
# workflow file over its size limit -- silently: the jobs simply never appear.
# A terminating error ends this body with exit 1. A statement-terminating
# error inside `try { } finally { $ErrorActionPreference = 'Continue' }`
# otherwise resumes AFTER the finally, and the body runs its own exit 0:
# #327's 18k step read success that way. lint.yml enforces this line.
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
$ErrorActionPreference = 'Stop'
$st = (.\tools\file_walk_check.ps1 -SelfTest) -join "`n"
if ($LASTEXITCODE -ne 0) { Write-Host $st; throw 'file_walk_check -SelfTest failed' }
$n = @($st -split "`n" | Where-Object { $_ -match '^\[OK\]   ' }).Count
if ($n -lt 50) { throw "file_walk_check self-test ran only $n case(s)" }
function RunW([string]$Check, [hashtable]$Extra) {
  $md = Join-Path $env:TEMP ("dz_ci_walk_{0}_{1}" -f $PID, [guid]::NewGuid().ToString('N').Substring(0, 6)); New-Item -ItemType Directory -Path $md -Force | Out-Null
  try {
    $o = (& .\tools\file_walk_check.ps1 -Check $Check -MarkerDir $md @Extra) -join "`n"; Write-Host $o
    if ($o -match 'is not recognized|CategoryInfo') { throw "PowerShell error text: $o" }
    # Every run must reach its end marker; the bat raises a row without it.
    if (-not @(Get-ChildItem $md -Filter 'dz_*_done.txt').Count) { throw "$Check wrote no done marker: $o" }
    return @{ Out = $o; Markers = (@(Get-ChildItem $md -Filter 'dz_*.txt' | Where-Object { $_.Name -notlike '*_done.txt' } | ForEach-Object { $_.BaseName } | Sort-Object) -join ',') }
  } finally { Remove-Item $md -Recurse -Force -EA SilentlyContinue }
}
function Expect($r, [string]$Markers, [string]$Pattern, [string]$What) { if ($r.Markers -ne $Markers -or $r.Out -notmatch $Pattern) { throw ("{0}: expected [{1}] and /{2}/, got [{3}] -- {4}" -f $What, $Markers, $Pattern, $r.Markers, $r.Out) } }
# LIVE: this runner's real TEMP and Outlook folder, MEASURED. Whatever is
# there, each check must state a verdict and print no PowerShell error.
foreach ($c in 'TempAds', 'TempHtml', 'OutlookMsg') {
  $sw = [Diagnostics.Stopwatch]::StartNew(); $r = RunW $c @{}
  Write-Host ("MEASURED: {0} on the runner's own folder: markers [{1}] in {2:N1}s" -f $c, $r.Markers, $sw.Elapsed.TotalSeconds)
  if ($r.Out -notmatch '(?m)^\[(OK|WARNING|DEFERRED - ADMIN REQUIRED)\]') { throw "$c printed no verdict on the runner: $($r.Out)" }
  if ($r.Out -match '(?m)^\[OK\]' -and $r.Markers) { throw "$c printed [OK] and wrote a marker: [$($r.Markers)]" }
}
# EVERY STATE through the real walker, on a scratch tree.
# Touches: file:%RUNNER_TEMP%\dz_ci_walk_<pid> (removed in finally).
$base = $env:RUNNER_TEMP; if (-not $base) { $base = $env:TEMP }
$root = Join-Path $base "dz_ci_walk_$PID"; $k = @{ Root = $root }
$locked = Join-Path $root 'locked'; $outside = $null
try {
  # The folder is not there: TEMP missing is a gap; no Outlook folder is an answer.
  Expect (RunW 'TempAds' $k) 'dz_ads_gap' '(?m)^\[WARNING\] Alternate-data-stream check NOT performed' 'root missing'
  Expect (RunW 'OutlookMsg' $k) '' '(?m)^\[OK\] No Outlook data folder for this user' 'no Outlook folder'
  Expect (RunW 'DownloadsHtml' $k) '' '(?m)^\[OK\] No Downloads folder for this user' 'no Downloads folder'
  Expect (RunW 'DownloadsExe' $k) '' '(?m)^\[OK\] No Downloads folder for this user' 'no Downloads folder, the program listing'
  Expect (RunW 'AppDataExe' $k) 'dz_exeappdata_gap' '(?m)^\[WARNING\] AppData program listing NOT performed' 'no AppData folder: every account has one'
  New-Item -ItemType Directory -Path (Join-Path $root 'sub [1]\deep') -Force | Out-Null
  # The benign twins: a downloaded file's Zone.Identifier, a small page, an old message.
  $ben = Join-Path $root 'sub [1]\downloaded.txt'; Set-Content -LiteralPath $ben -Value 'x'
  Set-Content -LiteralPath $ben -Stream 'Zone.Identifier' -Value "[ZoneTransfer]`r`nZoneId=3"
  Set-Content -LiteralPath (Join-Path $root 'small.html') -Value '<html></html>'
  $old = Join-Path $root 'old.msg'; Set-Content -LiteralPath $old -Value 'x'; (Get-Item -LiteralPath $old).LastWriteTime = (Get-Date).AddDays(-200)
  Expect (RunW 'TempAds' $k) '' '(?m)^\[OK\] No suspicious ADS in Temp\.' 'benign: Zone.Identifier only'
  Expect (RunW 'TempHtml' $k) '' '(?m)^\[OK\] No oversized HTML/HTA files in user TEMP\.' 'benign: a small page'
  Expect (RunW 'OutlookMsg' $k) '' '(?m)^\[OK\] No recent Outlook \.msg/\.oft artefacts\.' 'benign: an old message'
  # A setting that names a FILE: nothing was walked, so it is a gap, never clean.
  Expect (RunW 'AppDataExe' @{ Root = $ben }) 'dz_exeappdata_gap' '(?m)^\[WARNING\] AppData program listing NOT performed .*it is a file, not a folder' 'the root is a file'
  # The two program listings: names that only CONTAIN a program extension are
  # not listed (the old findstr matched ".js" in ".json"); a program is, with
  # its name, and raises nothing.
  foreach ($nm in 'data.json', 'app.exe.config', 'notes.txt') { Set-Content -LiteralPath (Join-Path $root "sub [1]\$nm") -Value 'x' }
  Expect (RunW 'DownloadsExe' $k) '' '(?m)^\[OK\] No programs, scripts, installers or disk images in Downloads' 'benign names in Downloads'
  Expect (RunW 'AppDataExe' $k) '' '(?m)^\[OK\] No programs or libraries in the roaming AppData folder\.' 'benign names in AppData'
  # The malign twins, in a folder whose name holds brackets.
  $evil = Join-Path $root 'sub [1]\deep\note.txt'; Set-Content -LiteralPath $evil -Value 'x'
  Set-Content -LiteralPath $evil -Stream 'dz_ci_payload' -Value 'hidden'
  [IO.File]::WriteAllBytes((Join-Path $root 'sub [1]\deep\big.HTA'), (New-Object byte[] 300000))
  Set-Content -LiteralPath (Join-Path $root 'sub [1]\new.oft') -Value 'x'
  Expect (RunW 'TempAds' $k) 'dz_ads_hit' '(?m)^\[WARNING\] Alternate data stream \(T1564\.004\): .*note\.txt :: dz_ci_payload' 'a planted stream'
  # A hit beside an incomplete walk: BOTH markers, so one hit cannot hide the rest.
  $r = RunW 'TempAds' (@{ Root = $root; BudgetSeconds = 0 })
  if ($r.Out -match '(?m)^\[OK\]' -or $r.Markers -notmatch 'dz_ads_gap') { throw "an out-of-time stream walk was not a raised gap: [$($r.Markers)] $($r.Out)" }
  Expect (RunW 'TempHtml' $k) 'dz_htmltemp_hit' '(?m)^\[WARNING\] Large HTML/HTA files in Temp:' 'a 300 KB .HTA'
  $r = RunW 'TempHtml' $k; if ($r.Out -notmatch 'big\.HTA') { throw "the large file was not listed: $($r.Out)" }
  # The same file in Downloads is LISTED, never raised: a saved web page there is ordinary.
  $r = RunW 'DownloadsHtml' $k
  if ($r.Markers -ne '' -or $r.Out -notmatch '(?m)^\[INFO\] HTML/HTA files over 200 KB in Downloads' -or $r.Out -notmatch 'big\.HTA' -or $r.Out -match '(?m)^\[(WARNING|CRITICAL)\]') { throw "the Downloads listing raised, or did not list, a 300 KB .HTA: [$($r.Markers)] $($r.Out)" }
  foreach ($nm in 'setup.EXE', 'invoice.pdf.js', 'Teams.msix') { Set-Content -LiteralPath (Join-Path $root "sub [1]\deep\$nm") -Value 'x' }
  # An old written date, as an archive leaves it: listed by the day it was placed.
  (Get-Item -LiteralPath (Join-Path $root 'sub [1]\deep\setup.EXE')).LastWriteTime = [datetime]'2019-01-02 03:04'
  $r = RunW 'DownloadsExe' $k
  if ($r.Out -match 'setup\.EXE[^\r\n]*2019-01-02') { throw "a file placed now was dated by its old written time: $($r.Out)" }
  $r = RunW 'DownloadsExe' $k
  if ($r.Markers -ne '' -or $r.Out -notmatch '(?m)^    .*setup\.EXE  ' -or $r.Out -notmatch '(?m)^    .*invoice\.pdf\.js  ' -or $r.Out -notmatch '(?m)^    .*Teams\.msix  ' -or $r.Out -match 'data\.json|exe\.config|(?m)^\[(WARNING|CRITICAL)\]') { throw "the Downloads program listing is wrong: [$($r.Markers)] $($r.Out)" }
  $r = RunW 'AppDataExe' $k
  if ($r.Markers -ne '' -or $r.Out -notmatch '(?m)^    .*setup\.EXE  ' -or $r.Out -match 'invoice\.pdf\.js|exe\.config|(?m)^\[(WARNING|CRITICAL)\]') { throw "the AppData program listing is wrong: [$($r.Markers)] $($r.Out)" }
  Expect (RunW 'OutlookMsg' $k) 'dz_outlookmsg_hit' '(?m)^\[WARNING\] Recent Outlook \.msg/\.oft artefacts' 'a recent .oft'
  # A junction is NOT followed (it can loop, or lead to a whole drive), and that is said.
  $outside = Join-Path $base "dz_ci_walk_out_$PID"; New-Item -ItemType Directory -Path $outside -Force | Out-Null
  [IO.File]::WriteAllBytes((Join-Path $outside 'elsewhere.html'), (New-Object byte[] 300000))
  & cmd.exe /c mklink /J (Join-Path $root 'jn') $outside | Out-Null
  $r = RunW 'TempHtml' $k
  if ($r.Out -notmatch '(?m)^\[INFO\] 1 link\(s\) to another folder .* NOT followed' -or $r.Out -match 'elsewhere\.html') { throw "a junction was followed, or skipped without a word: $($r.Out)" }
  & cmd.exe /c rmdir (Join-Path $root 'jn') | Out-Null
  # A tree deeper than 260 characters is read, not reported as unreadable.
  $deep = $root; while ($deep.Length -lt 300) { $deep = Join-Path $deep ('d' * 40) }
  try {
    [void][IO.Directory]::CreateDirectory('\\?\' + $deep); [IO.File]::WriteAllBytes('\\?\' + (Join-Path $deep 'deep.html'), (New-Object byte[] 300000))
    $r = RunW 'TempHtml' $k
    Write-Host ("MEASURED: a {0}-character folder path: markers [{1}]" -f $deep.Length, $r.Markers)
    # Read it (the hit) or say it could not be (the gap): never [OK] past a file that was not examined.
    $read = ($r.Markers -eq 'dz_htmltemp_hit' -and $r.Out -match 'deep\.html'); $said = ($r.Markers -eq 'dz_htmltemp_gap' -and $r.Out -notmatch '(?m)^\[OK\]')
    if (-not ($read -or $said)) { throw "a file under a long path was neither read nor declared unread: [$($r.Markers)] $($r.Out)" }
  } finally { & cmd.exe /c rmdir /s /q ('\\?\' + (Join-Path $root ('d' * 40))) | Out-Null }
  # Out of time: a declared gap beside nothing, never [OK].
  Remove-Item -LiteralPath (Join-Path $root 'sub [1]') -Recurse -Force
  $r = RunW 'TempHtml' (@{ Root = $root; BudgetSeconds = 0 }); Expect $r 'dz_htmltemp_gap' '(?m)^\[WARNING\] Oversized HTML/HTA check NOT performed in full' 'budget 0'
  if ($r.Out -match '(?m)^\[OK\]') { throw "an out-of-time walk printed [OK]: $($r.Out)" }
  # THE DATE, both ways. First the lines these three listings were until
  # 2026-12-27, as the bats ran them: do they show a program placed today?
  $dd = Join-Path $root 'dates'; New-Item -ItemType Directory -Path (Join-Path $dd 'below') -Force | Out-Null
  foreach ($nm in 'dz_today.exe', 'dz_unpacked.exe', 'dz_old.exe', 'below\dz_below.exe') { Set-Content -LiteralPath (Join-Path $dd $nm) -Value 'x' }
  $gi = Get-Item -LiteralPath (Join-Path $dd 'dz_old.exe'); $gi.CreationTime = (Get-Date).AddDays(-60); $gi.LastWriteTime = (Get-Date).AddDays(-60)
  # As an archive leaves it: placed today, written long ago.
  (Get-Item -LiteralPath (Join-Path $dd 'dz_unpacked.exe')).LastWriteTime = (Get-Date).AddDays(-60)
  foreach ($d in 7, 14) {
    $fo = (& cmd.exe /d /c ('forfiles /p "' + $dd + '" /s /d -' + $d + ' /m "*.exe" /c "cmd /c echo @path @fdate" 2>&1')) -join ' '
    Write-Host ("MEASURED the old line, forfiles /d -${d}: $fo")
    if ($fo -match 'dz_today' -or $fo -notmatch 'dz_old') { throw "forfiles /d -$d did not list the file written long ago and leave out the one written today, so the reason given for this change is wrong: $fo" }
  }
  foreach ($c in 'TempExe', 'SysTempExe') {
    $r = RunW $c @{ Root = $dd }
    if ($r.Markers -ne '' -or $r.Out -match '(?m)^\[(WARNING|CRITICAL|OK)\]') { throw "$c raised on, or did not list, programs in a temporary folder: [$($r.Markers)] $($r.Out)" }
    foreach ($nm in 'dz_today', 'dz_unpacked', 'dz_old', 'dz_below') { if ($r.Out -notmatch "(?m)^    .*$nm\.exe  ") { throw "$c did not list $nm.exe: $($r.Out)" } }
    if ($r.Out.IndexOf('dz_old.exe') -lt $r.Out.IndexOf('dz_today.exe') -or $r.Out.IndexOf('dz_old.exe') -lt $r.Out.IndexOf('dz_unpacked.exe')) { throw "$c did not list the newest first: $($r.Out)" }
  }
  $r = RunW 'Sys32New' @{ Root = $dd }
  if ($r.Markers -ne '' -or $r.Out -notmatch '(?m)^    .*dz_today\.exe  ' -or $r.Out -notmatch '(?m)^    .*dz_unpacked\.exe  ' -or $r.Out -match 'dz_old|dz_below' -or $r.Out -notmatch 'its subfolders were not examined') { throw "the System32 listing is wrong: [$($r.Markers)] $($r.Out)" }
  Remove-Item -LiteralPath (Join-Path $dd 'dz_today.exe'), (Join-Path $dd 'dz_unpacked.exe') -Force
  Expect (RunW 'Sys32New' @{ Root = $dd }) '' '(?m)^\[OK\] No \.exe, \.com, \.scr or \.cpl file directly in System32 has a written or created date in the last 14 days\.' 'only an old program'
  # A swap the two dates cannot show, MEASURED: an old program copied over
  # an old one, and one moved in. The line must say such a file can be missed.
  # The change time NTFS keeps beside them is read too, to learn if it moves.
  Add-Type -TypeDefinition 'using System; using System.IO; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles; public static class DzCiCt { [StructLayout(LayoutKind.Sequential)] public struct B { public long C, A, W, H; public uint At; } [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr p, uint d, uint f, IntPtr t); [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandleEx(SafeFileHandle h, int c, out B b, uint n); public static DateTime Get(string p) { using (var h = CreateFileW(p, 0x80, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero)) { B b; if (h.IsInvalid || !GetFileInformationByHandleEx(h, 0, out b, (uint)Marshal.SizeOf(typeof(B)))) return DateTime.MinValue; return DateTime.FromFileTime(b.H); } } }'
  $src = Join-Path $root 'dates_src'; New-Item -ItemType Directory -Path $src -Force | Out-Null
  foreach ($pq in @(@($dd, 'dz_target.exe'), @($src, 'dz_payload.exe'), @($src, 'dz_moved.exe'))) {
    $fp = Join-Path $pq[0] $pq[1]; Set-Content -LiteralPath $fp -Value $pq[1]
    $gi = Get-Item -LiteralPath $fp; $gi.CreationTime = (Get-Date).AddDays(-60); $gi.LastWriteTime = (Get-Date).AddDays(-60)
  }
  & cmd.exe /d /c ('copy /y "' + (Join-Path $src 'dz_payload.exe') + '" "' + (Join-Path $dd 'dz_target.exe') + '"') | Out-Null
  & cmd.exe /d /c ('move /y "' + (Join-Path $src 'dz_moved.exe') + '" "' + $dd + '\"') | Out-Null
  if ((Get-Content -LiteralPath (Join-Path $dd 'dz_target.exe')) -ne 'dz_payload.exe' -or -not (Test-Path -LiteralPath (Join-Path $dd 'dz_moved.exe'))) { throw 'the swap plants were not made' }
  foreach ($nm in 'dz_target.exe', 'dz_moved.exe') {
    $gi = Get-Item -LiteralPath (Join-Path $dd $nm); $ct = [DzCiCt]::Get($gi.FullName); Write-Host ("MEASURED {0} after the swap: created {1:yyyy-MM-dd}, written {2:yyyy-MM-dd}, NTFS change time {3:yyyy-MM-dd}" -f $nm, $gi.CreationTime, $gi.LastWriteTime, $ct)
    # The reason the line carries its warning. If this stops being so, reword the line.
    if ($gi.CreationTime -gt (Get-Date).AddDays(-30) -or $gi.LastWriteTime -gt (Get-Date).AddDays(-30) -or $ct -lt (Get-Date).AddDays(-1)) { throw "${nm}: the swap did not leave both dates old and the change time new, so what the System32 line says is wrong" }
  }
  $r = RunW 'Sys32New' @{ Root = $dd }
  if ($r.Markers -ne '' -or $r.Out -match 'dz_target|dz_moved' -or $r.Out -notmatch 'a file moved in, or copied over an existing one, can keep older dates and is then not shown') { throw "the System32 listing does not say what its dates miss: [$($r.Markers)] $($r.Out)" }
  Remove-Item -LiteralPath $src -Recurse -Force
  $s32 = @(Get-ChildItem -LiteralPath (Join-Path $env:SystemRoot 'System32') -File -Force | Where-Object { @('.exe', '.com', '.scr', '.cpl') -contains $_.Extension }); $c14 = (Get-Date).AddDays(-14)
  $byDate = @($s32 | Where-Object { $_.LastWriteTime -ge $c14 -or $_.CreationTime -ge $c14 }); $byCt = @($s32 | Where-Object { [DzCiCt]::Get($_.FullName) -ge $c14 }); $noCt = @($s32 | Where-Object { [DzCiCt]::Get($_.FullName) -eq [datetime]::MinValue })
  Write-Host ("MEASURED System32 on this image: {0} programs; {1} recent by written/created, {2} recent by NTFS change time, {3} whose change time could not be read" -f $s32.Count, $byDate.Count, $byCt.Count, $noCt.Count)
  # Both system folders are read, through the merge.
  $r = RunW 'SysTempExe' @{ RootList = @((Join-Path $root 'no_such_folder'), $dd) }
  if ($r.Markers -ne 'dz_exesystemp_gap' -or $r.Out -notmatch 'dz_target\.exe' -or $r.Out -notmatch 'no_such_folder \(not found\)') { throw "SysTempExe over two folders: [$($r.Markers)] $($r.Out)" }
  Remove-Item -LiteralPath $dd -Recurse -Force
  # THE READ THAT FAILS: a subfolder this account is denied.
  New-Item -ItemType Directory -Path $locked -Force | Out-Null
  [IO.File]::WriteAllBytes((Join-Path $locked 'hidden.html'), (New-Object byte[] 300000))
  $denied = $false
  try {
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    & icacls.exe $locked /deny ("{0}:(OI)(CI)(RD)" -f $me) | Out-Null
    try { $null = Get-ChildItem -LiteralPath $locked -Force -ErrorAction Stop } catch { $denied = $true }
  } catch { Write-Host ("[ SKIP ] the deny ACL could not be set on this image ({0})" -f $_.Exception.Message) }
  if ($denied) {
    $r = RunW 'TempHtml' $k
    if ($r.Markers -ne 'dz_htmltemp_gap' -or $r.Out -match '(?m)^\[OK\]' -or $r.Out -notmatch 'NOT performed in full') { throw "a folder that cannot be read was not a raised gap: [$($r.Markers)] $($r.Out)" }
    Write-Host 'file walk: a folder this account is denied is a raised gap, never an all-clear'
    $r = RunW 'DownloadsHtml' $k
    if ($r.Markers -ne 'dz_htmldl_gap' -or $r.Out -match '(?m)^\[OK\]') { throw "a Downloads folder that cannot be read in full was not a raised gap: [$($r.Markers)] $($r.Out)" }
    foreach ($pr in @(@('DownloadsExe', 'dz_exedl_gap'), @('AppDataExe', 'dz_exeappdata_gap'), @('TempExe', 'dz_exetemp_gap'), @('SysTempExe', 'dz_exesystemp_gap'))) {
      $r = RunW $pr[0] $k
      if ($r.Markers -ne $pr[1] -or $r.Out -match '(?m)^\[OK\]' -or $r.Out -notmatch 'NOT performed in full') { throw "$($pr[0]): a folder that cannot be read was not a raised gap: [$($r.Markers)] $($r.Out)" }
    }
    # A FILE whose streams cannot be read: Get-Item -Stream reports that as a bare Win32 error.
    & icacls.exe $locked /reset /T /C /Q | Out-Null; Remove-Item -LiteralPath $locked -Recurse -Force
    $nf = Join-Path $root 'noread.txt'; Set-Content -LiteralPath $nf -Value 'x'
    & icacls.exe $nf /deny ("{0}:(R)" -f $me) | Out-Null
    $r = RunW 'TempAds' $k
    Write-Host ("MEASURED: a file this account may not read, in the stream check: markers [{0}]" -f $r.Markers)
    # Windows may still list a file's stream names without read access; then [OK] is a real answer.
    $gap = ($r.Markers -eq 'dz_ads_gap' -and $r.Out -notmatch '(?m)^\[OK\]'); $ok = ($r.Markers -eq '' -and $r.Out -match '(?m)^\[OK\] No suspicious ADS')
    if (-not ($gap -or $ok)) { throw "a file this account may not read gave neither a raised gap nor a clean answer: [$($r.Markers)] $($r.Out)" }
    & icacls.exe $nf /reset /C /Q | Out-Null
  } else { Write-Host '[ SKIP ] denied-folder case not run: this account can still list the folder through the deny rule; the self-test pins the judgement' }
} finally {
  # Native tools write to stderr; under 'Stop' that would end the cleanup early.
  $ErrorActionPreference = 'Continue'
  if (Test-Path -LiteralPath $locked) { & icacls.exe $locked /reset /T /C /Q | Out-Null }
  Get-ChildItem -LiteralPath $root -Force -EA SilentlyContinue | ForEach-Object { & icacls.exe $_.FullName /reset /C /Q | Out-Null }
  if (Test-Path -LiteralPath (Join-Path $root 'jn')) { & cmd.exe /c rmdir (Join-Path $root 'jn') | Out-Null }
  Remove-Item -LiteralPath $root -Recurse -Force -EA SilentlyContinue
  if ($outside) { Remove-Item -LiteralPath $outside -Recurse -Force -EA SilentlyContinue }
  if (Test-Path -LiteralPath $root) { throw "the CI scratch folder $root could not be removed" }
}
Write-Host 'file walk: every state read through the real walker for TempAds, TempHtml, OutlookMsg, DownloadsHtml, DownloadsExe, AppDataExe, TempExe, SysTempExe and Sys32New'
# MEASURED: what Windows PowerShell 5.1 says about one of the compatibility
# junctions every profile holds (a deny-List ACE for Everyone, by design).
$sm = Get-Item -LiteralPath (Join-Path $env:USERPROFILE 'Start Menu') -Force -EA SilentlyContinue
if ($sm) { $lt = '<threw>'; try { $lt = [string]$sm.LinkType } catch {}; Write-Host ("MEASURED: profile junction 'Start Menu': LinkType [{0}], Attributes [{1}]" -f $lt, $sm.Attributes) } else { Write-Host "MEASURED: this profile has no 'Start Menu' entry" }
# LIVE, the later checks on the runner's own folders, MEASURED: each
# must state a verdict, and the ransomware walk must not raise on a clean image.
foreach ($c in 'RansomExt', 'TokenCache', 'CredStores', 'DownloadsHtml', 'DownloadsExe', 'AppDataExe', 'TempExe', 'SysTempExe', 'Sys32New') {
  $sw = [Diagnostics.Stopwatch]::StartNew(); $r = RunW $c @{}
  Write-Host ("MEASURED: {0} on the runner's own folders: markers [{1}] in {2:N1}s" -f $c, $r.Markers, $sw.Elapsed.TotalSeconds)
  if ($r.Out -notmatch '(?m)^\[(OK|INFO|WARNING|CRITICAL)') { throw "$c printed no verdict on the runner: $($r.Out)" }
}
# The program listings on a clean image: read in full, inside the budget.
foreach ($c in 'DownloadsExe', 'AppDataExe', 'TempExe', 'SysTempExe', 'Sys32New') { $r = RunW $c @{}; if ($r.Markers) { throw "a clean runner left a gap in ${c}: [$($r.Markers)] $($r.Out)" } }
$r = RunW 'SysTempExe' @{}
if ((Test-Path -LiteralPath (Join-Path $env:SystemRoot 'SystemTemp')) -and $r.Out -notmatch 'examined under [^\r\n]*\\Temp, [^\r\n]*\\SystemTemp') { throw "SystemTemp is on this image and was not read: $($r.Out)" }
# From a 32-bit PowerShell too it is System32 that is read, not SysWOW64.
$p32 = Join-Path $env:SystemRoot 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'
$md = Join-Path $base "dz_ci_walk32_$PID"
try {
  $o32 = (& $p32 -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\tools\file_walk_check.ps1 -Check Sys32New -MarkerDir $md) -join "`n"
  $n32 = [regex]::Match($o32, '(\d+) file\(s\) examined under ([^\r\n(]+)'); $n64 = [regex]::Match((RunW 'Sys32New' @{}).Out, '(\d+) file\(s\) examined under')
  Write-Host ("MEASURED Sys32New from a 32-bit PowerShell: {0} files under {1}; from 64-bit: {2}" -f $n32.Groups[1].Value, $n32.Groups[2].Value.Trim(), $n64.Groups[1].Value)
  if (-not $n64.Success -or $n32.Groups[1].Value -ne $n64.Groups[1].Value -or $o32 -match 'Sysnative' -or $n32.Groups[2].Value -notmatch '\\System32') { throw "a 32-bit PowerShell read another folder, or named one a reader cannot open: $o32" }
} finally { Remove-Item -LiteralPath $md -Recurse -Force -EA SilentlyContinue }
$r = RunW 'RansomExt' @{}
# A clean runner's result is a claim to pin: no hit, and no gap -- an
# administrator can read its own profile, Public and TEMP inside the budget.
if ($r.Markers -match 'ransom_hit|ransom_gap') { throw "a clean runner did not read clean for ransomware extensions: [$($r.Markers)] $($r.Out)" }
# Every profile's compatibility junctions are links, named and not followed --
# never 19 unreadable folders (the first Windows run of this walk read them so).
if ($sm -and $r.Out -notmatch 'were NOT followed[^\r\n]*Start Menu|were NOT followed[^\r\n]*and \d+ more') { throw "the profile's compatibility junctions were not named as links: $($r.Out)" }
# A junction carrying Windows' own deny-List ACE, beside an ordinary folder
# with the same ACE: the junction is a link (not followed, no gap); the folder
# is a gap. Touches: file:%RUNNER_TEMP%\dz_ci_junc_<pid> (removed in finally).
$rj = Join-Path $base "dz_ci_junc_$PID"
try {
  New-Item -ItemType Directory -Path (Join-Path $rj 'target') -Force | Out-Null
  & cmd.exe /c mklink /J (Join-Path $rj 'Start Menu') (Join-Path $rj 'target') | Out-Null
  & icacls.exe (Join-Path $rj 'Start Menu') /deny '*S-1-1-0:(RD)' /L /Q | Out-Null
  $ji = Get-Item -LiteralPath (Join-Path $rj 'Start Menu') -Force; $jlt = '<threw>'; try { $jlt = [string]$ji.LinkType } catch {}
  Write-Host ("MEASURED: a planted junction with a deny-List ACE: LinkType [{0}], Attributes [{1}]" -f $jlt, $ji.Attributes)
  $r = RunW 'RansomExt' @{ Root = $rj }
  Expect $r '' '(?m)^\[OK\] No files with known ransomware extensions' 'a junction with a deny-List ACE is a link, not an unreadable folder'
  if ($r.Out -notmatch 'were NOT followed[^\r\n]*Start Menu') { throw "the planted junction was not named as a link: $($r.Out)" }
  $od = Join-Path $rj 'plain'; New-Item -ItemType Directory -Path $od -Force | Out-Null
  & icacls.exe $od /deny '*S-1-1-0:(RD)' /Q | Out-Null
  $listed = $true; try { Get-ChildItem -LiteralPath $od -Force -ErrorAction Stop | Out-Null } catch { $listed = $false }
  if ($listed) { Write-Host '[ SKIP ] plain-folder twin not run: this account can still list it through the deny rule; the self-test pins the judgement' }
  else { Expect (RunW 'RansomExt' @{ Root = $rj }) 'dz_ransom_gap' '(?m)^\[WARNING\] Ransomware-extension check NOT performed in full -- ' 'an ordinary folder with the same deny-List ACE is still a gap' }
} finally {
  $ErrorActionPreference = 'Continue'
  if (Test-Path -LiteralPath (Join-Path $rj 'plain')) { & icacls.exe (Join-Path $rj 'plain') /reset /C /Q | Out-Null }
  if (Test-Path -LiteralPath (Join-Path $rj 'Start Menu')) { & icacls.exe (Join-Path $rj 'Start Menu') /reset /L /C /Q | Out-Null; & cmd.exe /c rmdir (Join-Path $rj 'Start Menu') | Out-Null }
  Remove-Item -LiteralPath $rj -Recurse -Force -EA SilentlyContinue
  $ErrorActionPreference = 'Stop'
  if (Test-Path -LiteralPath $rj) { throw "the CI scratch folder $rj could not be removed" }
}
# THE RANSOMWARE WALK, both directions, on a scratch tree.
# Touches: file:%RUNNER_TEMP%\dz_ci_ransom_<pid> (removed in finally).
$rr = Join-Path $base "dz_ci_ransom_$PID"
try {
  New-Item -ItemType Directory -Path (Join-Path $rr 'a\b\c\d') -Force | Out-Null
  # The benign twins: a name that holds a ransomware word but not as the extension.
  Set-Content -LiteralPath (Join-Path $rr 'a\lockbit-report.txt') -Value 'x'
  Set-Content -LiteralPath (Join-Path $rr 'a\b\black.pdf') -Value 'x'
  Expect (RunW 'RansomExt' @{ Root = $rr }) '' '(?m)^\[OK\] No files with known ransomware extensions in user directories\.' 'benign: ransomware words that are not the extension'
  # Deeper than the walk looks: said, never silently examined or passed.
  Set-Content -LiteralPath (Join-Path $rr 'a\b\c\d\deep.akira') -Value 'x'
  $r = RunW 'RansomExt' @{ Root = $rr }
  if ($r.Markers -or $r.Out -notmatch '3 folder levels deep; deeper files were not examined') { throw "the depth limit was not stated, or a file below it was graded: [$($r.Markers)] $($r.Out)" }
  # The malign twin, three levels down.
  Set-Content -LiteralPath (Join-Path $rr 'a\b\c\budget.xlsx.akira') -Value 'x'
  $r = RunW 'RansomExt' @{ Root = $rr }
  Expect $r 'dz_ransom_hit' '(?m)^\[CRITICAL\]\[T1486\] Files with ransomware-associated extensions found:' 'an .akira file three levels down'
  if ($r.Out -notmatch 'budget\.xlsx\.akira') { throw "the encrypted file was not listed by name: $($r.Out)" }
  # The read that fails: TEMP-style missing root.
  Expect (RunW 'RansomExt' @{ Root = (Join-Path $rr 'no_such_folder') }) 'dz_ransom_gap' '(?m)^\[WARNING\] Ransomware-extension check NOT performed -- ' 'the folder not found'
  # SEVERAL folders through the real walker and the real merge: one has the
  # file, one does not exist. Both raised: the finding AND the named gap.
  $r = RunW 'RansomExt' @{ RootList = @($rr, (Join-Path $rr 'no_such_folder')) }
  if ($r.Markers -ne 'dz_ransom_gap,dz_ransom_hit' -or $r.Out -notmatch 'no_such_folder \(not found\)') { throw "a finding beside a missing folder was not both raised: [$($r.Markers)] $($r.Out)" }
  # Token cache: recent activity is an INFO listing, never a counted finding.
  Set-Content -LiteralPath (Join-Path $rr 'a\cache.dat') -Value 'x'
  $r = RunW 'TokenCache' @{ Root = $rr }
  if ($r.Markers -or $r.Out -notmatch '(?m)^\[INFO\] Recent AAD/token cache activity') { throw "recent token-cache activity was not an INFO listing: [$($r.Markers)] $($r.Out)" }
} finally {
  Remove-Item -LiteralPath $rr -Recurse -Force -EA SilentlyContinue
  if (Test-Path -LiteralPath $rr) { throw "the CI scratch folder $rr could not be removed" }
}
Write-Host 'file walk: ransomware extensions found by extension at the stated depth; words that are not the extension are not'
exit 0
