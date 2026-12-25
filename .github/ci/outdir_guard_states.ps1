# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It creates a local account, folders at the root of C: and changes their
# access rules; do not run it on a machine you use. It lives in .github/ so
# it never reaches a USB stick.
#
# tools\outdir_guard.ps1 against REAL folders and a REAL standard user:
#   absent                      -> created: only administrators write, the
#                                  standard user can neither write nor read
#   made by a plain mkdir       -> the standard user CAN write (the finding),
#                                  then hardened: every child inherits, the
#                                  user's writes are refused
#   made by the standard user   -> hardened: the owner is Administrators
#   a junction in an open tree  -> refused, the folder locked, the target of
#                                  the junction untouched
#   the path is a junction      -> refused, the target untouched
#   a file in the way           -> refused
#   -CreateOnly on a folder     -> present, nothing changed
#   run by the standard user    -> not-elevated, nothing changed
# Then the real bat with a junction where C:\SecurityAudit should be: it
# stops, writes nothing through the link, and exits 1.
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
$tag = [string]($PID % 100000)
$pub = Join-Path $env:PUBLIC ("dz_ci_og_" + $tag)
$sidType = [System.Security.Principal.SecurityIdentifier]
$BA = 'S-1-5-32-544'; $SY = 'S-1-5-18'
$meSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$made = New-Object System.Collections.Generic.List[string]
function P([string]$n) { $p = 'C:\dz_ci_outdir_' + $n + $tag; if (-not $made.Contains($p)) { $made.Add($p) }; return $p }

function Guard([string]$Path, [switch]$CreateOnly) {
  $sf = Join-Path $env:TEMP ("dz_ci_og_state_" + $tag + ".txt"); $nf = Join-Path $env:TEMP ("dz_ci_og_note_" + $tag + ".txt")
  Remove-Item -LiteralPath $sf, $nf -Force -EA SilentlyContinue
  $a = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $tool, '-Path', $Path, '-StateFile', $sf, '-NoteFile', $nf)
  if ($CreateOnly) { $a += '-CreateOnly' }
  $o = (& powershell.exe @a 2>&1 | Out-String); $code = $LASTEXITCODE
  $state = ''; if (Test-Path -LiteralPath $sf) { $state = [string](Get-Content -LiteralPath $sf -TotalCount 1) }
  $note = ''; if (Test-Path -LiteralPath $nf) { $note = (Get-Content -LiteralPath $nf) -join "`n" }
  Write-Host ("  guard {0} -> state=[{1}] exit={2}" -f $Path, $state, $code)
  if ($note) { Write-Host $note }
  return @{ State = $state; Code = $code; Note = $note; Out = $o }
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

$user = ('dzciog' + $tag)
$pw = 'Dz!' + [guid]::NewGuid().ToString('N').Substring(0, 16) + 'aA1'
$sec = ConvertTo-SecureString $pw -AsPlainText -Force
$userSid = ''
$auditAside = ''
$linkAudit = $false
try {
  New-Item -ItemType Directory -Path $pub -Force | Out-Null
  Set-Service seclogon -StartupType Manual -EA SilentlyContinue
  Start-Service seclogon -EA SilentlyContinue
  New-LocalUser -Name $user -Password $sec -PasswordNeverExpires -AccountNeverExpires -Description 'doze_sec CI throwaway' | Out-Null
  Add-LocalGroupMember -Group 'Users' -Member $user
  $cred = New-Object System.Management.Automation.PSCredential($user, $sec)
  $userSid = (New-Object Security.Principal.NTAccount($user)).Translate($sidType).Value
  & icacls.exe $pub /grant ('*' + $userSid + ':(OI)(CI)M') | Out-Null
  # Run one cmd line as the standard user; its exit code is the answer.
  function AsUser([string]$Line) {
    $p = Start-Process -FilePath 'cmd.exe' -ArgumentList ('/d /c ' + $Line) -Credential $cred -LoadUserProfile -WorkingDirectory $env:SystemRoot -WindowStyle Hidden -Wait -PassThru
    return [int]$p.ExitCode
  }

  # ---- absent -> created ------------------------------------------------
  $a = P 'a'
  $r = Guard $a
  $f = Facts $a; Write-Host ('MEASURED created folder: ' + $f.Text)
  Expect ($r.State -eq 'created' -and $r.Code -eq 0) 'an absent folder is created' $r.Out
  Expect ($f.Protected -and $f.Owner -eq $BA -and (Test-OnlyTrusted $f @($meSid)) -and ($f.Sids -contains $BA) -and ($f.Sids -contains $SY)) 'the created folder: inheritance off, owner Administrators, rules name only SYSTEM, Administrators and the account that ran it' $f.Text
  Set-Content -LiteralPath (Join-Path $a 'report.txt') -Value 'a report' -Encoding ASCII
  New-Item -ItemType Directory -Path (Join-Path $a 'ThreatLists') | Out-Null
  Set-Content -LiteralPath (Join-Path $a 'ThreatLists\ttp_generated_checks.bat') -Value '@echo off' -Encoding ASCII
  $fc = Facts (Join-Path $a 'ThreatLists\ttp_generated_checks.bat'); Write-Host ('MEASURED a file made in it afterwards: ' + $fc.Text)
  Expect ((Test-OnlyTrusted $fc @($meSid)) -and $fc.Own -eq 0) 'a file made in it afterwards inherits those rules and nothing else' $fc.Text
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
  $w = AsUser ('mkdir "' + $a + '\ThreatLists\sub"')
  Expect (-not (Test-Path -LiteralPath (Join-Path $a 'ThreatLists\sub'))) 'a standard user cannot make a folder in it' ("exit=$w")
  $r = Guard $a
  Expect ($r.State -eq 'ok' -and $r.Code -eq 0 -and $r.Note -notmatch 'WARNING') 'a second run reads the folder as safe and says nothing' ($r.Note + $r.Out)

  # ---- a plain mkdir: the finding, then hardened ---------------------------
  $b = P 'b'
  & cmd.exe /d /c mkdir $b
  & cmd.exe /d /c mkdir (Join-Path $b 'ThreatLists')
  Set-Content -LiteralPath (Join-Path $b 'ThreatLists\ioc_x.txt') -Value 'line' -Encoding ASCII
  Set-Content -LiteralPath (Join-Path $b 'own.bat') -Value '@echo off' -Encoding ASCII
  & icacls.exe (Join-Path $b 'own.bat') /inheritance:r /grant:r '*S-1-1-0:F' | Out-Null
  $w = AsUser ('echo by the user> "' + $b + '\ThreatLists\user.txt"')
  Expect (Test-Path -LiteralPath (Join-Path $b 'ThreatLists\user.txt')) 'THE FINDING: a standard user can create a file in a folder made by a plain mkdir under C:\' ("exit=$w")
  $w = AsUser ('echo appended>> "' + $b + '\ThreatLists\ioc_x.txt"')
  Expect (((Get-Content -LiteralPath (Join-Path $b 'ThreatLists\ioc_x.txt')) -join '|') -match 'appended') 'THE FINDING: and can change a list an administrator put there' ("exit=$w")
  $r = Guard $b
  Expect ($r.State -eq 'hardened' -and $r.Code -eq 0) 'the open folder is hardened' $r.Out
  Expect ($r.Note -match '\[WARNING\] Until this run, any account on this PC could change the files in' -and $r.Note -match 'S-1-5-11 may write') 'and the note says so, naming who could write' $r.Note
  Expect (@(($r.Note -split "`n") | Where-Object { $_ -match '\[WARNING\]' }).Count -eq 1) 'with one finding line; the rest is [INFO]' $r.Note
  $f = Facts $b; Write-Host ('MEASURED hardened folder: ' + $f.Text)
  Expect ($f.Protected -and $f.Owner -eq $BA -and (Test-OnlyTrusted $f @($meSid))) 'the hardened folder carries the same rules as a created one' $f.Text
  foreach ($c in 'ThreatLists', 'ThreatLists\ioc_x.txt', 'ThreatLists\user.txt', 'own.bat') {
    $fc = Facts (Join-Path $b $c); Write-Host ("MEASURED child {0}: {1}" -f $c, $fc.Text)
    Expect ((-not $fc.Protected) -and $fc.Own -eq 0 -and $fc.Owner -eq $BA -and (Test-OnlyTrusted $fc @($meSid))) ("child $c inherits, carries no rule of its own and belongs to Administrators") $fc.Text
  }
  $w = AsUser ('echo again>> "' + $b + '\ThreatLists\user.txt"')
  Expect (((Get-Content -LiteralPath (Join-Path $b 'ThreatLists\user.txt')) -join '|') -notmatch 'again') 'the standard user can no longer change even the file they made' ("exit=$w")
  $w = AsUser ('echo x> "' + $b + '\own.bat"')
  Expect (((Get-Content -LiteralPath (Join-Path $b 'own.bat')) -join '') -eq '@echo off') 'nor the file that carried Everyone: full control' ("exit=$w")
  $r = Guard $b
  Expect ($r.State -eq 'ok') 'the next run reads it as safe' $r.Note

  # ---- made by the standard user ------------------------------------------
  $e = P 'e'
  $w = AsUser ('mkdir "' + $e + '" && echo theirs> "' + $e + '\baseline.snapshot"')
  $f = Facts $e; Write-Host ('MEASURED a folder the standard user made at C:\ : ' + $f.Text)
  Expect ((Test-Path -LiteralPath $e) -and $f.Owner -eq $userSid) 'a standard user can make the folder first, and then owns it' ("exit=$w " + $f.Text)
  $r = Guard $e
  $f = Facts $e
  Expect ($r.State -eq 'hardened' -and $r.Note -match 'owner' -and $f.Owner -eq $BA -and $f.Protected -and (Test-OnlyTrusted $f @($meSid))) 'it is hardened: taken back from its owner' ($r.Note + "`n" + $f.Text)
  $fc = Facts (Join-Path $e 'baseline.snapshot')
  Expect ($fc.Owner -eq $BA -and $fc.Own -eq 0) 'and so is the file they left in it' $fc.Text
  $w = AsUser ('echo x>> "' + $e + '\baseline.snapshot"')
  Expect (((Get-Content -LiteralPath (Join-Path $e 'baseline.snapshot')) -join '|') -eq 'theirs') 'which they can no longer change' ("exit=$w")

  # ---- a junction in an open tree -------------------------------------------
  $c = P 'c'; $ct = P 'ct'
  & cmd.exe /d /c mkdir $c
  & cmd.exe /d /c mkdir $ct
  & cmd.exe /d /c mklink /J (Join-Path $c 'stuff') $ct | Out-Null
  Set-Content -LiteralPath (Join-Path $c 'kept.txt') -Value 'x' -Encoding ASCII
  & icacls.exe (Join-Path $c 'kept.txt') /inheritance:r /grant:r '*S-1-1-0:F' | Out-Null
  $before = (Facts $ct).Text
  $r = Guard $c
  Expect ($r.State -eq 'refused' -and $r.Code -eq 1 -and $r.Note -match 'AUDIT NOT PERFORMED' -and $r.Note -match 'stuff') 'a junction in an open folder is refused, and named' ($r.Note + $r.Out)
  $f = Facts $c
  Expect ($f.Protected -and (Test-OnlyTrusted $f @($meSid))) 'the folder is locked all the same, so no more can be added' $f.Text
  Expect ((Facts $ct).Text -eq $before) 'where the junction leads was not touched' ((Facts $ct).Text + "`n" + $before)
  $r = Guard $c
  Expect ($r.State -eq 'refused' -and $r.Note -match 'stuff') 'and it stays refused while the link is there, though the top folder now reads safe' $r.Note
  & cmd.exe /d /c rmdir (Join-Path $c 'stuff')
  $r = Guard $c
  $fc = Facts (Join-Path $c 'kept.txt')
  Expect ($r.State -eq 'hardened' -and $r.Note -match 'had to stop before it finished') 'with the link removed the run that follows finishes the work and says so' $r.Note
  Expect ((-not $fc.Protected) -and $fc.Own -eq 0 -and (Test-OnlyTrusted $fc @($meSid))) 'and the file that carried Everyone: full control through the refusals inherits now' $fc.Text
  Expect (-not (Test-Path -LiteralPath (Join-Path $c 'dz_outdir_hardening.pending'))) 'the marker is gone' ''
  $r = Guard $c
  Expect ($r.State -eq 'ok') 'and the run after that reads it as safe' $r.Note

  # ---- the path itself is a junction ------------------------------------------
  $d = P 'd'; $dt = P 'dt'
  & cmd.exe /d /c mkdir $dt
  & cmd.exe /d /c mklink /J $d $dt | Out-Null
  $before = (Facts $dt).Text
  $r = Guard $d
  Expect ($r.State -eq 'refused' -and $r.Code -eq 1 -and $r.Note -match 'link') 'a junction where the folder should be is refused' ($r.Note + $r.Out)
  Expect ((Facts $dt).Text -eq $before -and @(Get-ChildItem -LiteralPath $dt -Force).Count -eq 0) 'and where it leads is untouched and empty' (Facts $dt).Text
  $r = Guard $d -CreateOnly
  Expect ($r.State -eq 'refused') 'the create-only call refuses it too, so no console log is written through it' $r.Note

  # ---- a file in the way --------------------------------------------------------
  $g = P 'g'
  Set-Content -LiteralPath $g -Value 'x' -Encoding ASCII
  $r = Guard $g
  Expect ($r.State -eq 'refused' -and $r.Note -match 'FILE') 'a file with the folder''s name is refused' ($r.Note + $r.Out)

  # ---- create-only ----------------------------------------------------------------
  $h = P 'h'
  & cmd.exe /d /c mkdir $h
  $before = (Facts $h).Text
  $r = Guard $h -CreateOnly
  Expect ($r.State -eq 'present' -and (Facts $h).Text -eq $before) 'create-only leaves a folder that is there alone (the full call reports on it)' $r.Out
  $i = P 'i'
  $r = Guard $i -CreateOnly
  $f = Facts $i
  Expect ($r.State -eq 'created' -and $f.Protected -and (Test-OnlyTrusted $f @($meSid))) 'create-only makes an absent folder with its rules' $f.Text

  # ---- a path it may not change ---------------------------------------------------
  $before = (Facts $pub).Text
  $r = Guard $pub
  Expect ($r.State -eq 'refused' -and (Facts $pub).Text -eq $before) 'any other path is refused and left as it was' $r.Note

  # ---- not elevated -----------------------------------------------------------------
  $j = P 'j'
  $sfu = Join-Path $pub 'state.txt'
  $w = AsUser ('powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $tool + '" -Path "' + $j + '" -StateFile "' + $sfu + '"')
  $su = ''; if (Test-Path -LiteralPath $sfu) { $su = [string](Get-Content -LiteralPath $sfu -TotalCount 1) }
  Write-Host ("  guard as the standard user -> state=[$su] exit=$w")
  if ($su -eq '') { Write-Host '  [note] the standard user could not run the tool from the checkout; the not-elevated answer is not measured here' }
  Expect ($su -eq '' -or $su -eq 'not-elevated') 'run by a standard user the guard answers not-elevated' $su
  Expect (-not (Test-Path -LiteralPath $j)) 'and creates nothing' ''

  # ---- the real bat, a junction where C:\SecurityAudit should be --------------------
  $audit = 'C:\SecurityAudit'
  if (Test-Path -LiteralPath $audit) { $auditAside = 'C:\dz_ci_outdir_aside' + $tag; Rename-Item -LiteralPath $audit -NewName (Split-Path $auditAside -Leaf) }
  $lt = P 'lt'
  & cmd.exe /d /c mkdir $lt
  & cmd.exe /d /c mklink /J $audit $lt | Out-Null
  $linkAudit = $true
  foreach ($bat in 'doze_sec.bat', 'doze_sec_noAdmin.bat') {
    foreach ($extra in '-noConsoleLog', '') {
      $log = Join-Path $env:TEMP ("dz_ci_og_bat_" + $tag + ".txt")
      $p = Start-Process -FilePath 'cmd.exe' -ArgumentList ('/d /c ""' + (Resolve-Path (".\" + $bat)).Path + '" -readonly ' + $extra + ' > "' + $log + '" 2>&1 < nul"') -WindowStyle Hidden -Wait -PassThru
      $o = (Get-Content -LiteralPath $log -EA SilentlyContinue) -join "`n"
      $label = $bat + ' ' + $extra
      Expect ($p.ExitCode -eq 1) ("$label exits 1 when the output folder is a link") ("exit=" + $p.ExitCode + "`n" + $o)
      Expect ($o -match 'AUDIT NOT PERFORMED -- the output folder C:\\SecurityAudit could not be made safe' -and $o -match 'Nothing was audited') ("$label says why on the console") $o
      Expect (@(Get-ChildItem -LiteralPath $lt -Force).Count -eq 0) ("$label wrote nothing through the link") ((Get-ChildItem -LiteralPath $lt -Force | ForEach-Object Name) -join ', ')
    }
  }
} finally {
  $ErrorActionPreference = 'Continue'
  if ($linkAudit) { & cmd.exe /d /c rmdir 'C:\SecurityAudit' 2>&1 | Out-Null }
  if ($auditAside -and (Test-Path -LiteralPath $auditAside) -and -not (Test-Path -LiteralPath 'C:\SecurityAudit')) { Rename-Item -LiteralPath $auditAside -NewName 'SecurityAudit' }
  foreach ($p in $made) {
    $it = Get-Item -LiteralPath $p -Force -EA SilentlyContinue
    if ($null -eq $it) { continue }
    if (($it.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { & cmd.exe /d /c rmdir $p 2>&1 | Out-Null; continue }
    if (-not $it.PSIsContainer) { Remove-Item -LiteralPath $p -Force -EA SilentlyContinue; continue }
    Get-ChildItem -LiteralPath $p -Force -EA SilentlyContinue | Where-Object { ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 } | ForEach-Object { & cmd.exe /d /c rmdir $_.FullName 2>&1 | Out-Null }
    & cmd.exe /d /c rmdir /s /q $p 2>&1 | Out-Null
  }
  Remove-Item -LiteralPath $pub -Recurse -Force -EA SilentlyContinue
  if ($userSid) { Get-CimInstance Win32_UserProfile -Filter ("SID='" + $userSid + "'") -EA SilentlyContinue | Remove-CimInstance -EA SilentlyContinue }
  Remove-LocalUser -Name $user -EA SilentlyContinue
}
Complete-Expectations 'the output-folder guard'
exit 0
