# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It creates a local account and folders at the root of C:, and renames
# C:\SecurityAudit aside and back; do not run it on a machine you use. It
# lives in .github/ so it never reaches a USB stick.
#
# tools\outdir_guard.ps1 against REAL folders and a REAL standard user:
#   absent                      -> created: only administrators write, the
#                                  standard user can neither write nor read
#   made by a plain mkdir       -> the standard user CAN write (the finding);
#                                  then it is renamed aside AS IT WAS and a
#                                  new folder made: hardened, note inside
#   made by the standard user   -> the same
#   a junction in its place     -> the junction is renamed aside, its target
#                                  untouched (a file and a subfolder in it
#                                  keep their rules)
#   a file in its place         -> renamed aside
#   a safe folder whose list    -> renamed aside (an administrator who locked
#   folder belongs to the user     only the top folder by hand)
#   a safe folder without this  -> ok, the read rule added, every other rule
#   account's read rule            kept
#   in use by a standard user   -> refused, exit 1, the folder untouched
#   a handle from before        -> points into the renamed folder; the new
#                                  one is out of its reach
#   run by the standard user    -> not-elevated, nothing changed
# Then the real bats: with the folder open and in use they stop, exit 1,
# and write nothing into it; from a copy without the guard they write to the
# temp folder, stop after the script-policy probe, and never make
# C:\SecurityAudit.
# A terminating error ends this body with exit 1. A statement-terminating
# error inside `try { } finally { $ErrorActionPreference = 'Continue' }`
# otherwise resumes AFTER the finally, and the body runs its own exit 0:
# #327's 18k step read success that way. lint.yml enforces this line.
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
$ErrorActionPreference = 'Stop'
. .\.github\ci\lib\expect.ps1

$st = (.\tools\outdir_guard.ps1 -SelfTest) -join "`n"
if ($LASTEXITCODE -ne 0) { Write-Host $st; throw 'outdir_guard -SelfTest failed' }
Write-Host ($st -split "`n" | Select-Object -Last 1)

$tool = (Resolve-Path .\tools\outdir_guard.ps1).Path
$t0 = (Get-Date).AddSeconds(-5)
$repo = (Get-Location).Path
$tag = [string]($PID % 100000)
$pub = Join-Path $env:PUBLIC ("dz_ci_og_" + $tag)
$sidType = [System.Security.Principal.SecurityIdentifier]
$BA = 'S-1-5-32-544'; $SY = 'S-1-5-18'
$meSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function NewPath([string]$n) { return ('C:\dz_ci_outdir_' + $n + $tag) }
# Behind a comma: one renamed folder must come back as a list of one, not as
# a string whose [0] is its first letter (Windows PowerShell 5.1).
function Get-Asides([string]$Path) { return ,@(Get-ChildItem -LiteralPath 'C:\' -Force | Where-Object { $_.Name -like ((Split-Path $Path -Leaf) + '_open_*') } | ForEach-Object { $_.FullName }) }

function Guard([string]$Path) {
  $sf = Join-Path $env:TEMP ("dz_ci_og_state_" + $tag + ".txt"); $nf = Join-Path $env:TEMP ("dz_ci_og_note_" + $tag + ".txt")
  Remove-Item -LiteralPath $sf, $nf -Force -EA SilentlyContinue
  $o = (& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $tool -Path $Path -StateFile $sf -NoteFile $nf 2>&1 | Out-String); $code = $LASTEXITCODE
  $state = ''; if (Test-Path -LiteralPath $sf) { $state = [string](Get-Content -LiteralPath $sf -TotalCount 1) }
  $note = ''; if (Test-Path -LiteralPath $nf) { $note = (Get-Content -LiteralPath $nf) -join "`n" }
  $moved = ''; $mf = $Path + '\dz_outdir_moved.txt'
  if ($state -ne 'refused' -and (Test-Path -LiteralPath $mf -PathType Leaf)) { $moved = (Get-Content -LiteralPath $mf) -join "`n" }
  Write-Host ("  guard {0} -> state=[{1}] exit={2}" -f $Path, $state, $code)
  if ($note) { Write-Host $note }
  if ($moved) { Write-Host $moved }
  if ($state -eq '') { Write-Host $o }
  return @{ State = $state; Code = $code; Note = $note; Moved = $moved; Out = $o }
}
function Facts([string]$Target) {
  $acl = Get-Acl -LiteralPath $Target
  $rules = @($acl.GetAccessRules($true, $true, $sidType))
  return @{
    Owner = $acl.GetOwner($sidType).Value; Protected = $acl.AreAccessRulesProtected
    Sids = @($rules | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
    Own = @($rules | Where-Object { -not $_.IsInherited }).Count
    Text = ('owner=' + $acl.GetOwner($sidType).Value + ' protected=' + $acl.AreAccessRulesProtected + ' sddl=' + $acl.Sddl)
  }
}
function Test-OnlyTrusted($f, [string[]]$Readers) {
  foreach ($s in $f.Sids) { if ($s -ne $BA -and $s -ne $SY -and ($Readers -notcontains $s)) { return $false } }
  return $true
}
function Test-NewFolder([string]$Path) {
  $f = Facts $Path
  return ($f.Protected -and $f.Owner -eq $BA -and (Test-OnlyTrusted $f @($meSid)) -and ($f.Sids -contains $BA) -and ($f.Sids -contains $SY))
}

$user = ('dzciog' + $tag)
$pw = 'Dz!' + [guid]::NewGuid().ToString('N').Substring(0, 16) + 'aA1'
$sec = ConvertTo-SecureString $pw -AsPlainText -Force
$userSid = ''
$auditAside = ''
$batsStarted = $false
$holders = New-Object System.Collections.Generic.List[object]
$copy = Join-Path $env:TEMP ("dz_ci_og_copy_" + $tag)
try {
  New-Item -ItemType Directory -Path $pub -Force | Out-Null
  Set-Service seclogon -StartupType Manual -EA SilentlyContinue
  Start-Service seclogon -EA SilentlyContinue
  New-LocalUser -Name $user -Password $sec -PasswordNeverExpires -AccountNeverExpires -Description 'doze_sec CI throwaway' | Out-Null
  Add-LocalGroupMember -Group 'Users' -Member $user
  $cred = New-Object System.Management.Automation.PSCredential($user, $sec)
  $userSid = (New-Object Security.Principal.NTAccount($user)).Translate($sidType).Value
  & icacls.exe $pub /grant ('*' + $userSid + ':(OI)(CI)M') | Out-Null
  # Run one cmd line as the standard user and wait for it.
  function AsUser([string]$Line) {
    $p = Start-Process -FilePath 'cmd.exe' -ArgumentList ('/d /c ' + $Line) -Credential $cred -LoadUserProfile -WorkingDirectory $env:SystemRoot -WindowStyle Hidden -Wait -PassThru
    return [string]$p.ExitCode
  }
  # Start a cmd as the standard user that stays alive with $Dir as its
  # current folder (which keeps a handle on it), until $stop exists.
  function Hold([string]$Dir) {
    $stop = Join-Path $pub ('stop_' + [guid]::NewGuid().ToString('N') + '.txt')
    $ready = $stop + '.ready'
    $line = '/d /c cd /d "' + $Dir + '" && echo r> "' + $ready + '" && (for /l %i in (1,1,600) do @if not exist "' + $stop + '" ping -n 2 127.0.0.1 >nul)'
    $p = Start-Process -FilePath 'cmd.exe' -ArgumentList $line -Credential $cred -LoadUserProfile -WorkingDirectory $env:SystemRoot -WindowStyle Hidden -PassThru
    for ($i = 0; $i -lt 60 -and -not (Test-Path -LiteralPath $ready); $i++) { Start-Sleep -Milliseconds 500 }
    if (-not (Test-Path -LiteralPath $ready)) { throw "the standard user's holding window did not start in $Dir" }
    $h = @{ Proc = $p; Stop = $stop }
    $holders.Add($h)
    return $h
  }
  function Release($h) {
    Set-Content -LiteralPath $h.Stop -Value 'x' -Encoding ASCII
    for ($i = 0; $i -lt 40 -and -not $h.Proc.HasExited; $i++) { Start-Sleep -Milliseconds 500 }
  }

  # ---- absent -> created ------------------------------------------------
  $a = NewPath 'a'
  $r = Guard $a
  $f = Facts $a; Write-Host ('MEASURED created folder: ' + $f.Text)
  Expect ($r.State -eq 'created' -and $r.Code -eq 40 -and -not $r.Moved) 'an absent folder is created' $r.Out
  Expect (Test-NewFolder $a) 'the created folder: inheritance off, owner Administrators, rules name only SYSTEM, Administrators and the account that ran it' $f.Text
  Set-Content -LiteralPath (Join-Path $a 'report.txt') -Value 'a report' -Encoding ASCII
  New-Item -ItemType Directory -Path (Join-Path $a 'ThreatLists') | Out-Null
  Set-Content -LiteralPath (Join-Path $a 'ThreatLists\ttp_generated_checks.bat') -Value '@echo off' -Encoding ASCII
  $fc = Facts (Join-Path $a 'ThreatLists\ttp_generated_checks.bat'); Write-Host ('MEASURED a file made in it afterwards: ' + $fc.Text)
  Expect ((Test-OnlyTrusted $fc @($meSid)) -and $fc.Own -eq 0 -and $fc.Owner -eq $BA) 'a file made in it afterwards inherits those rules and nothing else' $fc.Text
  $w = AsUser ('echo planted> "' + $a + '\planted.txt"')
  Expect (-not (Test-Path -LiteralPath (Join-Path $a 'planted.txt'))) 'a standard user cannot create a file in the created folder' ("exit=$w")
  $w = AsUser ('echo rem planted>> "' + $a + '\ThreatLists\ttp_generated_checks.bat"')
  Expect (((Get-Content -LiteralPath (Join-Path $a 'ThreatLists\ttp_generated_checks.bat')) -join '') -eq '@echo off') 'a standard user cannot change the batch file Section 18 calls' ("exit=$w")
  $w = AsUser ('type "' + $a + '\report.txt" > "' + $pub + '\read.txt" 2>&1')
  $got = (Get-Content -LiteralPath (Join-Path $pub 'read.txt') -EA SilentlyContinue) -join '|'
  Write-Host ("MEASURED what the standard user got for the report: [$got] exit=$w")
  Expect ((Test-Path -LiteralPath (Join-Path $pub 'read.txt')) -and $got -notmatch 'a report') 'a standard user cannot read a report in it' $got
  $w = AsUser ('type "%SystemRoot%\win.ini" > "' + $pub + '\read2.txt" 2>&1')
  Expect ((Test-Path -LiteralPath (Join-Path $pub 'read2.txt')) -and (Get-Item -LiteralPath (Join-Path $pub 'read2.txt')).Length -gt 0) 'while the same command does read a file that account may read (the test can fail)' ("exit=$w")
  $w = AsUser ('rmdir "' + $a + '" & ren "' + $a + '" gone_' + $tag + ' & mkdir "' + $a + '\ThreatLists\sub"')
  Expect ((Test-Path -LiteralPath $a) -and -not (Test-Path -LiteralPath ('C:\gone_' + $tag)) -and -not (Test-Path -LiteralPath (Join-Path $a 'ThreatLists\sub'))) 'a standard user cannot remove, rename or add to the created folder' ("exit=$w")
  $r = Guard $a
  Expect ($r.State -eq 'ok' -and $r.Code -eq 41 -and -not $r.Moved -and (Get-Asides $a).Count -eq 0) 'a second run reads the folder as safe, says nothing and moves nothing' ($r.Note + $r.Out)

  # ---- a safe folder that lacks this account's read rule --------------------
  & icacls.exe $a /remove:g ('*' + $meSid) | Out-Null
  & icacls.exe $a /grant ('*' + $userSid + ':(OI)(CI)RX') | Out-Null
  $f = Facts $a; Write-Host ('MEASURED before: ' + $f.Text)
  $r = Guard $a
  $f = Facts $a; Write-Host ('MEASURED after:  ' + $f.Text)
  if ($meSid -eq $BA -or $meSid -eq $SY) { Write-Host '  [note] this step runs as a trusted identity itself; the read rule is not needed' }
  Expect ($r.State -eq 'ok' -and $f.Protected -and $f.Owner -eq $BA -and ($f.Sids -contains $meSid) -and ($f.Sids -contains $userSid) -and (Test-OnlyTrusted $f @($meSid, $userSid))) 'a safe folder gains this account''s read rule and keeps the rule an administrator added; inheritance stays off' $f.Text
  & icacls.exe $a /remove:g ('*' + $userSid) | Out-Null

  # ---- a plain mkdir: the finding, then renamed aside --------------------------
  $b = NewPath 'b'
  & cmd.exe /d /c mkdir $b
  & cmd.exe /d /c mkdir (Join-Path $b 'ThreatLists')
  Set-Content -LiteralPath (Join-Path $b 'ThreatLists\ioc_x.txt') -Value 'line' -Encoding ASCII
  Set-Content -LiteralPath (Join-Path $b 'baseline.snapshot') -Value 'old baseline' -Encoding ASCII
  $w = AsUser ('echo by the user> "' + $b + '\ThreatLists\user.txt"')
  Expect (Test-Path -LiteralPath (Join-Path $b 'ThreatLists\user.txt')) 'THE FINDING: a standard user can create a file in a folder made by a plain mkdir under C:\' ("exit=$w")
  $w = AsUser ('echo appended>> "' + $b + '\ThreatLists\ioc_x.txt"')
  Expect (((Get-Content -LiteralPath (Join-Path $b 'ThreatLists\ioc_x.txt')) -join '|') -match 'appended') 'THE FINDING: and can change a list an administrator put there' ("exit=$w")
  $r = Guard $b
  $as = Get-Asides $b
  Expect ($r.State -eq 'hardened' -and $r.Code -eq 42 -and $as.Count -eq 1) 'the open folder is renamed aside and a new one made' ($r.Out + ($as -join ','))
  Expect ($r.Moved -match '\[WARNING\] Until this run, .* was not a folder that only administrators could change' -and $r.Moved -match 'S-1-5-11 may write' -and $as.Count -eq 1 -and $r.Moved.Contains($as[0])) 'the note inside the new folder says so, names who could write and names where the old folder went' $r.Moved
  Expect (@(($r.Moved -split "`n") | Where-Object { $_ -match '\[WARNING\]' }).Count -eq 1) 'with one finding line; the rest is [INFO]' $r.Moved
  Expect (Test-NewFolder $b) 'the new folder carries the rules of a created one' (Facts $b).Text
  Expect (@(Get-ChildItem -LiteralPath $b -Force | Where-Object { $_.Name -ne 'dz_outdir_moved.txt' -and $_.Name -ne 'dz_outdir_made.txt' }).Count -eq 0 -and (Test-Path -LiteralPath (Join-Path $b 'dz_outdir_made.txt'))) 'and holds nothing from the old one (no list, no baseline), only the note and the marker that this tool made it' ((Get-ChildItem -LiteralPath $b -Force | ForEach-Object Name) -join ', ')
  if ($as.Count -eq 1) {
    Expect ((Test-Path -LiteralPath (Join-Path $as[0] 'baseline.snapshot')) -and (Test-Path -LiteralPath (Join-Path $as[0] 'ThreatLists\user.txt')) -and ((Get-Content -LiteralPath (Join-Path $as[0] 'ThreatLists\ioc_x.txt')) -join '|') -match 'appended') 'everything the old folder held is in the renamed one, as it was' ((Get-ChildItem -LiteralPath $as[0] -Recurse -Force | ForEach-Object FullName) -join ', ')
    $fo = Facts $as[0]
    Expect (-not $fo.Protected -and ($fo.Sids -contains 'S-1-5-11')) 'and its rules were not changed' $fo.Text
  }
  $w = AsUser ('echo x> "' + $b + '\late.txt"')
  Expect (-not (Test-Path -LiteralPath (Join-Path $b 'late.txt'))) 'the standard user cannot write to the new folder' ("exit=$w")
  $r2 = Guard $b
  Expect ($r2.State -eq 'ok' -and $r2.Moved -eq $r.Moved -and (Get-Asides $b).Count -eq 1) 'the next call reads it as safe and the note is still there for the bat to report' $r2.Moved

  # ---- made by the standard user ---------------------------------------------
  $e = NewPath 'e'
  $w = AsUser ('mkdir "' + $e + '" && echo theirs> "' + $e + '\baseline.snapshot"')
  $f = Facts $e; Write-Host ('MEASURED a folder the standard user made at C:\ : ' + $f.Text)
  Expect ((Test-Path -LiteralPath $e) -and $f.Owner -eq $userSid) 'a standard user can make the folder first, and then owns it' ("exit=$w " + $f.Text)
  $r = Guard $e
  $as = Get-Asides $e
  Expect ($r.State -eq 'hardened' -and $r.Moved -match 'owner' -and $as.Count -eq 1 -and (Test-NewFolder $e) -and -not (Test-Path -LiteralPath (Join-Path $e 'baseline.snapshot'))) 'it is renamed aside; the new folder is not theirs and does not hold their baseline' ($r.Moved + "`n" + (Facts $e).Text)

  # ---- a junction where the folder should be -----------------------------------
  $d = NewPath 'd'; $dt = NewPath 'dt'
  & cmd.exe /d /c mkdir $dt
  & cmd.exe /d /c mkdir (Join-Path $dt 'sub')
  Set-Content -LiteralPath (Join-Path $dt 'inside.txt') -Value 'target file' -Encoding ASCII
  & cmd.exe /d /c mklink /J $d $dt | Out-Null
  $before = ((Facts $dt).Text + ' | ' + (Facts (Join-Path $dt 'sub')).Text + ' | ' + (Facts (Join-Path $dt 'inside.txt')).Text)
  $r = Guard $d
  $as = Get-Asides $d
  $after = ((Facts $dt).Text + ' | ' + (Facts (Join-Path $dt 'sub')).Text + ' | ' + (Facts (Join-Path $dt 'inside.txt')).Text)
  Expect ($r.State -eq 'hardened' -and $r.Moved -match 'link' -and $as.Count -eq 1) 'a junction where the folder should be is renamed aside' ($r.Moved + $r.Out)
  Expect ($as.Count -eq 1 -and ((Get-Item -LiteralPath $as[0] -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) 'what was renamed is the junction itself' ''
  Expect (((Get-Item -LiteralPath $d -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0 -and (Test-NewFolder $d)) 'the new folder is a real folder with the rules of a created one' (Facts $d).Text
  Expect ($after -eq $before -and @(Get-ChildItem -LiteralPath $dt -Force).Count -eq 2) 'where the junction leads is untouched: the folder, a subfolder and a file in it keep their rules, and nothing was written there' ($before + "`n" + $after)

  # ---- a file where the folder should be -----------------------------------------
  $g = NewPath 'g'
  Set-Content -LiteralPath $g -Value 'x' -Encoding ASCII
  $r = Guard $g
  Expect ($r.State -eq 'hardened' -and $r.Moved -match 'a file, not a folder' -and (Test-NewFolder $g) -and (Get-Asides $g).Count -eq 1) 'a file with the folder''s name is renamed aside' ($r.Moved + $r.Out)

  # ---- a safe top folder whose list folder belongs to someone else -----------------
  # An administrator locked an open folder by hand: the top reads safe, and
  # a file the standard user made while it was open is still theirs.
  $k = NewPath 'k'
  & cmd.exe /d /c mkdir $k
  & cmd.exe /d /c mkdir (Join-Path $k 'ThreatLists')
  $w = AsUser ('echo @echo off> "' + $k + '\ThreatLists\ttp_generated_checks.bat"')
  & icacls.exe $k /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
  & icacls.exe $k /setowner '*S-1-5-32-544' | Out-Null
  $fk = Facts $k; $fkc = Facts (Join-Path $k 'ThreatLists\ttp_generated_checks.bat')
  Write-Host ('MEASURED a folder locked by hand: ' + $fk.Text + ' | the file the user made in it: ' + $fkc.Text)
  Expect ($fk.Protected -and $fk.Owner -eq $BA -and (Test-OnlyTrusted $fk @()) -and $fkc.Owner -eq $userSid) 'a folder locked by hand reads safe at the top while a file in it still belongs to the standard user' ($fk.Text + ' | ' + $fkc.Text)
  $r = Guard $k
  Expect ($r.State -eq 'hardened' -and $r.Moved -match 'this tool did not make it' -and (Get-Asides $k).Count -eq 1 -and -not (Test-Path -LiteralPath (Join-Path $k 'ThreatLists'))) 'a folder that reads safe at the top but was not made by this tool is renamed aside: what it holds is not vouched for' ($r.Moved + $r.Note + $r.Out)
  # The marker cannot be borrowed: one a standard user planted while the
  # folder was open belongs to them.
  $k2 = NewPath 'm'
  & cmd.exe /d /c mkdir $k2
  $w = AsUser ('echo made> "' + $k2 + '\dz_outdir_made.txt"')
  & icacls.exe $k2 /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
  & icacls.exe $k2 /setowner '*S-1-5-32-544' | Out-Null
  $r = Guard $k2
  Expect ($r.State -eq 'hardened' -and $r.Moved -match 'dz_outdir_made\.txt does not carry the owner and rules' -and ((Get-Asides $k2).Count -eq 1)) 'and a marker the standard user planted while the folder was open does not vouch for it' ($r.Moved + $r.Note + $r.Out)
  # A report an earlier ELEVATED audit wrote into the open folder belongs
  # to Administrators. The standard user renames it to the marker's name
  # and writes into it; then the top is locked by hand.
  $k4 = NewPath 'r'
  & cmd.exe /d /c mkdir $k4
  Set-Content -LiteralPath (Join-Path $k4 'SecurityReport_old.txt') -Value 'an old report' -Encoding ASCII
  $w = AsUser ('ren "' + $k4 + '\SecurityReport_old.txt" dz_outdir_made.txt && echo doze_sec outdir_guard made folder 00000000-00000000-00000000> "' + $k4 + '\dz_outdir_made.txt" && echo theirs> "' + $k4 + '\ttp.bat"')
  & icacls.exe $k4 /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
  & icacls.exe $k4 /setowner '*S-1-5-32-544' | Out-Null
  $fm = Facts (Join-Path $k4 'dz_outdir_made.txt')
  Write-Host ('MEASURED a report renamed to the marker name by the standard user (exit ' + $w + '): ' + $fm.Text)
  Expect ((Test-Path -LiteralPath (Join-Path $k4 'dz_outdir_made.txt')) -and $fm.Owner -eq $BA) 'a standard user can rename an administrator-owned report in an open folder to the marker name, and it keeps its owner' $fm.Text
  $r = Guard $k4
  Expect ($r.State -eq 'hardened' -and $r.Moved -match 'dz_outdir_made\.txt does not carry the owner and rules' -and (Get-Asides $k4).Count -eq 1 -and -not (Test-Path -LiteralPath (Join-Path $k4 'ttp.bat'))) 'that borrowed marker does not vouch for the folder: its rules were inherited, never its own' ($r.Moved + $r.Note + $r.Out)
  $ff = Facts (Join-Path $k4 'dz_outdir_made.txt'); Write-Host ('MEASURED the marker this tool writes: ' + $ff.Text + ' | ' + ((Get-Content -LiteralPath (Join-Path $k4 'dz_outdir_made.txt')) -join ''))
  $r = Guard $k4
  Expect ($r.State -eq 'ok' -and (Get-Asides $k4).Count -eq 1) 'and the folder this tool then made, with its own marker, reads safe on the next call' ($r.Note + $r.Out)
  # A folder whose own rules shut administrators out: made by the standard user.
  $k5 = NewPath 's'
  $w = AsUser ('mkdir "' + $k5 + '" && icacls "' + $k5 + '" /inheritance:r /grant:r *' + $userSid + ':(OI)(CI)F')
  $shut = $false; try { [void][IO.Directory]::GetFileSystemEntries($k5) } catch [UnauthorizedAccessException] { $shut = $true } catch { Write-Host ('  listing it threw ' + $_.Exception.GetType().Name) }
  Write-Host ("MEASURED a folder that grants only the standard user (their icacls exit $w): this elevated step is refused its listing: $shut")
  Expect ($w -eq '0' -and $shut) 'the plant took: the standard user''s folder shuts this elevated step out' ("exit=$w shut=$shut")
  $r = Guard $k5
  Write-Host ("MEASURED the guard on it: state=[" + $r.State + '] ' + (($r.Moved -split "`n")[0]))
  Expect ($r.State -eq 'hardened' -and $r.Moved -match 'is not Administrators or SYSTEM' -and (Test-NewFolder $k5) -and (Get-Asides $k5).Count -eq 1) 'a folder a standard user locked against administrators is opened, judged by its owner and renamed aside, not left to block every audit' ($r.Moved + $r.Note + $r.Out)
  # One general command an administrator might lock a tree with gives every
  # file the same rules. A report the standard user renamed to the marker
  # name and filled with the folder's real id beforehand must still not pass.
  $k6 = NewPath 't'
  & cmd.exe /d /c mkdir $k6
  Set-Content -LiteralPath (Join-Path $k6 'SecurityReport_old.txt') -Value 'an old report' -Encoding ASCII
  $vol = ''; if ((& cmd.exe /d /c vol C: | Out-String) -match '([0-9A-Fa-f]{4})-([0-9A-Fa-f]{4})\s*$') { $vol = ($Matches[1] + $Matches[2]).ToUpperInvariant() }
  $fid = ''; if ((& fsutil.exe file queryfileid $k6 | Out-String) -match '0x([0-9A-Fa-f]{32})') { $fid = $Matches[1].ToUpperInvariant() }
  $realId = ''; if ($vol -and $fid) { $realId = $vol + '-' + $fid.Substring(16, 8) + '-' + $fid.Substring(24, 8) }
  $w = AsUser ('ren "' + $k6 + '\SecurityReport_old.txt" dz_outdir_made.txt && (echo|set /p="doze_sec outdir_guard made folder ' + $realId + '")> "' + $k6 + '\dz_outdir_made.txt"')
  & icacls.exe $k6 /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' /T | Out-Null
  & icacls.exe $k6 /setowner '*S-1-5-32-544' | Out-Null
  $fm = Facts (Join-Path $k6 'dz_outdir_made.txt'); $ft = Facts $k6
  Write-Host ('MEASURED after icacls /inheritance:r /grant:r ... /T -- the folder: ' + $ft.Text + ' | the borrowed marker: ' + $fm.Text + ' | holds [' + ((Get-Content -LiteralPath (Join-Path $k6 'dz_outdir_made.txt') -Raw)) + '] id computed here: ' + $realId)
  $r = Guard $k6
  Expect ($realId -and $r.State -eq 'hardened' -and $r.Moved -match 'dz_outdir_made\.txt does not carry the owner and rules' -and (Get-Asides $k6).Count -eq 1) 'a borrowed marker holding the right folder id, after a whole-tree lock, still does not vouch for the folder' ($r.Moved + $r.Note + $r.Out)
  # A conditional allow rule, which .NET's rule list leaves out and Windows enforces.
  $k3 = NewPath 'q'
  $r = Guard $k3
  $sdq = 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(XA;OICI;FA;;;WD;(Member_of {SID(BA)}))'
  $okq = $true; try { $aq = Get-Acl -LiteralPath $k3; $aq.SetSecurityDescriptorSddlForm($sdq); Set-Acl -LiteralPath $k3 -AclObject $aq } catch { $okq = $false; Write-Host ('  [note] the conditional rule could not be set here: ' + $_.Exception.Message) }
  $sdNow = (Get-Acl -LiteralPath $k3).Sddl
  Write-Host ('MEASURED a folder with a conditional allow rule: ' + $sdNow + ' | rules .NET lists: ' + @((Get-Acl -LiteralPath $k3).GetAccessRules($true, $true, $sidType)).Count)
  if ($okq -and $sdNow -match 'XA;') {
    $r = Guard $k3
    Expect ($r.State -eq 'hardened' -and $r.Moved -match 'a kind this check does not read') 'a folder carrying a conditional allow rule is not read as safe' ($r.Moved + $r.Note + $r.Out)
  } else { Write-Host '  [SKIP] the conditional-rule case: this runner would not store the rule (declared, not a pass)' }

  # ---- in use by a standard user: refused ---------------------------------------------
  $c = NewPath 'c'
  & cmd.exe /d /c mkdir $c
  Set-Content -LiteralPath (Join-Path $c 'kept.txt') -Value 'kept' -Encoding ASCII
  $before = (Facts $c).Text
  $h = Hold $c
  $r = Guard $c
  Expect ($r.State -eq 'refused' -and $r.Code -eq 44 -and $r.Note -match 'AUDIT NOT PERFORMED' -and $r.Note -match 'WHAT TO DO:' -and $r.Note -match 'a program is using it' -and $r.Out -match 'AUDIT NOT PERFORMED') 'an open folder a standard user keeps in use is refused, with what to do' ($r.Note + $r.Out)
  Expect ((Facts $c).Text -eq $before -and (Get-Asides $c).Count -eq 0 -and @(Get-ChildItem -LiteralPath $c -Force).Count -eq 1) 'and it is left exactly as it was: no rule changed, nothing written, nothing renamed' ((Facts $c).Text)
  Release $h
  $r = Guard $c
  Expect ($r.State -eq 'hardened' -and (Test-NewFolder $c)) 'once it is no longer in use the next run replaces it' ($r.Note + $r.Out)

  # ---- a handle from before the rename ---------------------------------------------------
  # The standard user holds a file in the open folder open for writing, and
  # writes through that handle only AFTER the guard has run.
  $n = NewPath 'n'
  & cmd.exe /d /c mkdir $n
  & cmd.exe /d /c mkdir (Join-Path $n 'ThreatLists')
  $go = Join-Path $pub 'go.txt'; $rdy = Join-Path $pub 'rdy.txt'
  $line = '/d /c (echo first& echo r> "' + $rdy + '"& (for /l %i in (1,1,120) do @if not exist "' + $go + '" ping -n 2 127.0.0.1 >nul)& echo written after the lock) > "' + $n + '\ThreatLists\ttp_generated_checks.bat"'
  $hp = Start-Process -FilePath 'cmd.exe' -ArgumentList $line -Credential $cred -LoadUserProfile -WorkingDirectory $env:SystemRoot -WindowStyle Hidden -PassThru
  $holders.Add(@{ Proc = $hp; Stop = $go })
  for ($i = 0; $i -lt 60 -and -not (Test-Path -LiteralPath $rdy); $i++) { Start-Sleep -Milliseconds 500 }
  $r = Guard $n
  Write-Host ("MEASURED with a file in the open folder held open for writing: state=[{0}]" -f $r.State)
  Expect ($r.State -eq 'hardened' -or $r.State -eq 'refused') 'a folder with a file held open is replaced or refused, never accepted' ($r.Note + $r.Out)
  Set-Content -LiteralPath $go -Value 'x' -Encoding ASCII
  for ($i = 0; $i -lt 40 -and -not $hp.HasExited; $i++) { Start-Sleep -Milliseconds 500 }
  if ($r.State -eq 'hardened') {
    $as = Get-Asides $n
    Expect (-not (Test-Path -LiteralPath (Join-Path $n 'ThreatLists\ttp_generated_checks.bat'))) 'what the old handle wrote after the lock did not land in the new folder' ((Get-ChildItem -LiteralPath $n -Recurse -Force | ForEach-Object FullName) -join ', ')
    Expect ($as.Count -eq 1 -and ((Get-Content -LiteralPath (Join-Path $as[0] 'ThreatLists\ttp_generated_checks.bat')) -join '|') -match 'written after the lock') 'it landed in the renamed folder, which nothing reads' ''
  }

  # ---- a path it may not change ---------------------------------------------------
  $before = (Facts $pub).Text
  $r = Guard $pub
  Expect ($r.State -eq 'refused' -and (Facts $pub).Text -eq $before) 'any other path is refused and left as it was' $r.Note

  # ---- not elevated -----------------------------------------------------------------
  $j = NewPath 'j'
  $sfu = Join-Path $pub 'state.txt'
  $toolU = Join-Path $pub 'outdir_guard.ps1'
  Copy-Item -LiteralPath $tool -Destination $toolU
  $w = AsUser ('powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $toolU + '" -Path "' + $j + '" -StateFile "' + $sfu + '"')
  $su = ''; if (Test-Path -LiteralPath $sfu) { $su = [string](Get-Content -LiteralPath $sfu -TotalCount 1) }
  Write-Host ("  guard as the standard user -> state=[$su] exit=$w")
  Expect ($su -eq 'not-elevated' -and $w -eq '43') 'run by a standard user the guard answers not-elevated (exit 43)' ($su + ' exit=' + $w)
  Expect (-not (Test-Path -LiteralPath $j)) 'and creates nothing' ''

  # ---- the real bats ------------------------------------------------------------------
  $audit = 'C:\SecurityAudit'
  if (Test-Path -LiteralPath $audit) { $auditAside = 'C:\dz_ci_keep_audit_' + $tag; Rename-Item -LiteralPath $audit -NewName (Split-Path $auditAside -Leaf) }
  # Only now is whatever sits at that name this step's own.
  $batsStarted = $true
  function RunBat([string]$BatPath, [string]$Extra) {
    $log = Join-Path $env:TEMP ("dz_ci_og_bat_" + $tag + ".txt")
    $p = Start-Process -FilePath 'cmd.exe' -ArgumentList ('/d /c ""' + $BatPath + '" -readonly ' + $Extra + ' > "' + $log + '" 2>&1 < nul"') -WindowStyle Hidden -Wait -PassThru
    return @{ Code = $p.ExitCode; Out = ((Get-Content -LiteralPath $log -EA SilentlyContinue) -join "`n") }
  }
  # (1) open and in use: both bats stop and write nothing into it.
  & cmd.exe /d /c mkdir $audit
  $h = Hold $audit
  # A variable named ERRORLEVEL in the caller's environment must not be read as the guard's answer (41 = ok).
  $env:ERRORLEVEL = '41'
  foreach ($bat in 'doze_sec.bat', 'doze_sec_noAdmin.bat') {
    foreach ($extra in '-noConsoleLog', '') {
      $x = RunBat (Join-Path $repo $bat) $extra
      $label = $bat + ' ' + $extra
      Expect ($x.Code -eq 1) ("$label exits 1 when the open output folder cannot be replaced") ("exit=" + $x.Code + "`n" + $x.Out)
      Expect ($x.Out -match 'AUDIT NOT PERFORMED -- the output folder C:\\SecurityAudit could not be made safe' -and $x.Out -match 'WHAT TO DO:' -and $x.Out -match 'Nothing was audited') ("$label says why, and what to do, on the console") $x.Out
      Expect (@(Get-ChildItem -LiteralPath $audit -Force).Count -eq 0) ("$label wrote nothing into the folder it could not check") ((Get-ChildItem -LiteralPath $audit -Force | ForEach-Object Name) -join ', ')
    }
  }
  Remove-Item Env:\ERRORLEVEL -EA SilentlyContinue
  Release $h
  & cmd.exe /d /c rmdir $audit
  # (2) a copy without the guard: no answer. Nothing is made at
  # C:\SecurityAudit; the run stops after the script-policy probe.
  & robocopy.exe $repo $copy /E /XD .git /NFL /NDL /NJH /NJS /NP | Out-Null
  Remove-Item -LiteralPath (Join-Path $copy 'tools\outdir_guard.ps1') -Force
  foreach ($bat in 'doze_sec.bat', 'doze_sec_noAdmin.bat') {
    $nr = Join-Path $env:TEMP 'SecurityAudit_notrun'
    Remove-Item -LiteralPath $nr -Recurse -Force -EA SilentlyContinue
    $x = RunBat (Join-Path $copy $bat) '-noConsoleLog'
    $rep = @(Get-ChildItem -LiteralPath $nr -Filter 'SecurityReport_*.txt' -EA SilentlyContinue)
    $rt = ''; if ($rep.Count) { $rt = (Get-Content -LiteralPath $rep[0].FullName) -join "`n" }
    $cl = @($x.Out -split "`n"); $cf = @(0..($cl.Count - 1) | Where-Object { $cl[$_] -match 'cannot find the (file|path) specified' })
    Write-Host ("MEASURED {0} without the guard tool: {1} 'cannot find the file/path' line(s) on the console" -f $bat, $cf.Count)
    if ($cf.Count) { Write-Host ('  the lines before the first one: ' + (($cl[([Math]::Max(0, $cf[0] - 6))..$cf[0]]) -join ' || ')) }
    Expect ($x.Code -eq 1) ("$bat without the guard tool exits 1") ("exit=" + $x.Code + "`n" + ($x.Out -split "`n" | Select-Object -Last 25 | Out-String))
    Expect (-not (Test-Path -LiteralPath $audit)) ("$bat without the guard tool never makes C:\SecurityAudit") ''
    Expect ($rt -match 'AUDIT NOT PERFORMED -- the output folder C:\\SecurityAudit was not checked' -and $rt -notmatch '\[1/18\]') ("$bat says so in a report under the temp folder, and no section ran") ($rt -split "`n" | Select-Object -First 30 | Out-String)
    Remove-Item -LiteralPath $nr -Recurse -Force -EA SilentlyContinue
  }
} finally {
  $ErrorActionPreference = 'Continue'
  Remove-Item Env:\ERRORLEVEL -EA SilentlyContinue
  foreach ($h in $holders) { try { Set-Content -LiteralPath $h.Stop -Value 'x' -Encoding ASCII -EA SilentlyContinue; if (-not $h.Proc.HasExited) { Start-Sleep -Seconds 3 }; if (-not $h.Proc.HasExited) { & taskkill.exe /PID $h.Proc.Id /T /F 2>&1 | Out-Null } } catch { } }
  # C:\SecurityAudit back as it was for the steps that follow. Once the
  # bat cases have started, whatever is at that name is this step's own
  # test folder (the runner's was renamed to $auditAside first, if it had one).
  if ($batsStarted) {
    if (Test-Path -LiteralPath 'C:\SecurityAudit') { & cmd.exe /d /c rmdir /s /q 'C:\SecurityAudit' 2>&1 | Out-Null }
    if ($auditAside -and (Test-Path -LiteralPath $auditAside) -and -not (Test-Path -LiteralPath 'C:\SecurityAudit')) { Rename-Item -LiteralPath $auditAside -NewName 'SecurityAudit' }
    if ($auditAside -and (Test-Path -LiteralPath $auditAside)) { Write-Host "FAILED: C:\SecurityAudit could not be put back; it is at $auditAside"; $script:ExpectFailures.Add('C:\SecurityAudit was not put back for the steps that follow') }
  }
  Get-ChildItem -LiteralPath 'C:\' -Force -EA SilentlyContinue | Where-Object { $_.Name -like ('dz_ci_outdir_*' + $tag + '*') -or ($_.Name -like 'SecurityAudit_open_*' -and $_.CreationTime -ge $t0) } | ForEach-Object {
    if (($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { & cmd.exe /d /c rmdir $_.FullName 2>&1 | Out-Null }
    elseif ($_.PSIsContainer -and $_.Name -like ('dz_ci_outdir_s' + $tag + '*')) { & takeown.exe /f $_.FullName /a /r /d y 2>&1 | Out-Null; & icacls.exe $_.FullName /reset /T /C 2>&1 | Out-Null; & cmd.exe /d /c rmdir /s /q $_.FullName 2>&1 | Out-Null }
    elseif (-not $_.PSIsContainer) { Remove-Item -LiteralPath $_.FullName -Force -EA SilentlyContinue }
    else {
      Get-ChildItem -LiteralPath $_.FullName -Force -EA SilentlyContinue | Where-Object { ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 } | ForEach-Object { & cmd.exe /d /c rmdir $_.FullName 2>&1 | Out-Null }
      & cmd.exe /d /c rmdir /s /q $_.FullName 2>&1 | Out-Null
    }
  }
  Remove-Item -LiteralPath $pub, $copy -Recurse -Force -EA SilentlyContinue
  if ($userSid) { Get-CimInstance Win32_UserProfile -Filter ("SID='" + $userSid + "'") -EA SilentlyContinue | Remove-CimInstance -EA SilentlyContinue }
  Remove-LocalUser -Name $user -EA SilentlyContinue
}
Complete-Expectations 'the output-folder guard'
exit 0
