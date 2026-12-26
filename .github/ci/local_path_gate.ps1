# CI ONLY -- run by .github/workflows/windows-smoke.yml on a throwaway runner.
# It maps a drive letter to this computer's own C$ share and plants COM
# registrations under a throwaway HKCU key; do not run it on a machine you
# use. It lives in .github/ so it never reaches a USB stick.
#
# A path the audit reads out of data (a COM registration here) is opened only
# on a local drive. On real Windows PowerShell 5.1, with the real drive table:
#   C:\...                      -> opened and graded as before
#   \\127.0.0.1\c$\...          -> a finding, NOT opened: no SMB connection
#                                  to that server appears (and the control --
#                                  asking for the same path directly -- makes
#                                  one, or the claim is a declared SKIP)
#   <mapped letter>:\...        -> a finding, not opened
# A terminating error ends this body with exit 1. A statement-terminating
# error inside `try { } finally { $ErrorActionPreference = 'Continue' }`
# otherwise resumes AFTER the finally, and the body runs its own exit 0:
# #327's 18k step read success that way. lint.yml enforces this line.
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
$ErrorActionPreference = 'Stop'
. .\.github\ci\lib\expect.ps1

$st = (& powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\tools\lint_local_paths.ps1 -SelfTest) -join "`n"
if ($LASTEXITCODE -ne 0) { Write-Host $st; throw 'lint_local_paths -SelfTest failed on 5.1' }
$st = (& powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\tools\lint_local_paths.ps1) -join "`n"
if ($LASTEXITCODE -ne 0) { Write-Host $st; throw 'lint_local_paths found a fault on 5.1' }
Write-Host ($st -split "`n" | Select-Object -Last 1)

$tag = [string]($PID % 100000)
$dir = Join-Path $env:ProgramData ('dz_selftest_lp_' + $tag)
$key = 'HKCU:\Software\dz_selftest_lp_' + $tag
$md = Join-Path $env:RUNNER_TEMP ('dz_lp_markers_' + $tag)
$server = '127.0.0.1'
$letter = ''
foreach ($c in 'Q', 'R', 'T', 'V', 'W', 'Y') { if (-not (Test-Path -LiteralPath ($c + ':\'))) { $letter = $c; break } }
if (-not $letter) { throw 'no free drive letter among Q R T V W Y on this runner' }
$mapped = $false
function Get-ConnCount {
    # Filtered here: the cmdlet's own -ServerName raises an error when no
    # connection matches, which would read as "could not ask".
    try { return @(Get-SmbConnection -ErrorAction Stop | Where-Object { [string]$_.ServerName -eq $server }).Count } catch { Write-Host ('  Get-SmbConnection: ' + $_.Exception.Message); return -1 }
}
try {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    New-Item -ItemType Directory -Path $md -Force | Out-Null
    $local = Join-Path $dir 'x.dll'
    Set-Content -LiteralPath $local -Value 'not a real library' -Encoding ASCII
    $unc = '\\' + $server + '\c$' + $local.Substring(2)
    Write-Host ('MEASURED drive types: C = ' + [string]([IO.DriveInfo]'C').DriveType + ' ; ' + $letter + ' (not there yet) = ' + [string]([IO.DriveInfo]$letter).DriveType)
    # 1. The tool, a registration naming the network path, and the SMB table.
    foreach ($g in '{11111111-1111-1111-1111-111111111111}', '{22222222-2222-2222-2222-222222222222}') {
        New-Item -Path (Join-Path $key ($g + '\InprocServer32')) -Force | Out-Null
    }
    Set-ItemProperty -LiteralPath (Join-Path $key '{11111111-1111-1111-1111-111111111111}\InprocServer32') -Name '(default)' -Value $local
    Set-ItemProperty -LiteralPath (Join-Path $key '{22222222-2222-2222-2222-222222222222}\InprocServer32') -Name '(default)' -Value $unc
    $n0 = Get-ConnCount
    $out = (& powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\tools\com_clsid_check.ps1 -MarkerDir $md -Root $key) -join "`n"
    Write-Host $out
    # Other shapes, each through the tool. A network form is a finding that
    # says it was not opened. A drive letter that is not there, a stream and
    # a \\?\C:\ form of a local file are NOT called a network path.
    $shapes = @(
        @(('\\?\UNC\' + $server + '\c$\x.dll'), $true),
        @(('\\' + $server + '@SSL\DavWWWRoot\x.dll'), $true),
        @(('\\.\UNC\' + $server + '\c$\x.dll'), $true),
        @(('\\.\' + $local), $true),
        @(('\\.\C:\..\UNC\' + $server + '\c$\x.dll'), $true),
        @(('//?/C:/../UNC/' + $server + '/c$/x.dll'), $true),
        @(('\\?\' + $local), $false),
        @(($letter + ':\x.dll'), $false),
        @(($local + ':stream'), $false)
    )
    for ($i = 0; $i -lt $shapes.Count; $i++) {
        $g = '{3333333' + $i + '-3333-3333-3333-333333333333}'
        New-Item -Path (Join-Path $key ($g + '\InprocServer32')) -Force | Out-Null
        Set-ItemProperty -LiteralPath (Join-Path $key ($g + '\InprocServer32')) -Name '(default)' -Value $shapes[$i][0]
    }
    $out3 = (& powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\tools\com_clsid_check.ps1 -MarkerDir $md -Root $key) -join "`n"
    $n1 = Get-ConnCount
    Write-Host ("MEASURED SMB connections to $server before the checks: $n0 ; after both runs: $n1")
    for ($i = 0; $i -lt $shapes.Count; $i++) {
        $ln = @($out3 -split "`n" | Where-Object { $_ -match ('\{3333333' + $i + '-') })
        Write-Host ('MEASURED [' + $shapes[$i][0] + '] -> ' + ($ln -join ' / '))
        $said = (@($ln | Where-Object { $_ -match '\[not-on-a-local-drive not-opened\]' }).Count -gt 0)
        if ($shapes[$i][1]) { Expect ($ln.Count -eq 1 -and $said) ('a network form is not opened, and said: [' + $shapes[$i][0] + ']') $out3 }
        else { Expect (-not $said) ('not called a network path: [' + $shapes[$i][0] + ']') $out3 }
        if ($shapes[$i][0] -ceq ('\\?\' + $local)) { Expect ($ln.Count -eq 1 -and $ln[0] -notmatch 'no-file') 'the \\?\C:\ form of the local file is opened as that file (listed, and not as a missing file)' ($ln -join ' / ') }
    }
    $lnLocal = @($out -split "`n" | Where-Object { $_ -match '\{11111111-' })
    $lnUnc = @($out -split "`n" | Where-Object { $_ -match '\{22222222-' })
    Expect ($lnLocal.Count -eq 1 -and $lnLocal[0] -notmatch 'not-on-a-local-drive' -and $lnLocal[0] -match 'x\.dll') 'the registration naming a local file is graded as before (opened, not validly signed)' $out
    Expect ($lnUnc.Count -eq 1 -and $lnUnc[0] -match '\[not-on-a-local-drive not-opened\]') 'the registration naming \\server\share is a finding that says it was not opened' $out
    Expect ($out -match '(?m)^\[WARNING\]\[T1546\.015\]') 'both are under the WARNING the check raises' $out
    # The control: asking for that path directly DOES connect. Without it the
    # "no connection" above would prove nothing.
    $seen = $false; try { $seen = Test-Path -LiteralPath $unc } catch { Write-Host ('  the control threw: ' + $_.Exception.Message) }
    $n2 = Get-ConnCount
    Write-Host ("MEASURED the control (Test-Path on the network path, answered $seen): SMB connections to $server now: $n2")
    Expect ($n0 -ge 0 -and $n1 -ge 0 -and $n2 -ge 0) 'the SMB connection table could be read on this runner' ("before=$n0 after=$n1 control=$n2")
    if ($n2 -le $n1) {
        Write-Host '[ SKIP ] the SMB connection table did not show the control connection on this runner, so "the check made no connection" is NOT proven here; the verdict line above still shows the path was refused before it was asked for.'
    } else {
        Expect ($n1 -eq $n0) 'the check made no SMB connection to the server its data named (the control did)' ("before=$n0 after=$n1 control=$n2")
    }

    # 2. A mapped drive letter.
    if ($true) {
        $mo = (& cmd.exe /d /c ('net use ' + $letter + ': \\' + $server + '\c$ /persistent:no 2>&1')) -join ' '
        $mapped = ($LASTEXITCODE -eq 0)
        Write-Host ("MEASURED net use ${letter}: -> exit $LASTEXITCODE $mo ; drive type now: " + [string]([IO.DriveInfo]$letter).DriveType)
        if (-not $mapped) { Write-Host '[ SKIP ] the drive could not be mapped on this runner; the mapped-drive case did not run.' }
        else {
            $viaLetter = $letter + ':' + $local.Substring(2)
            Expect ([string]([IO.DriveInfo]$letter).DriveType -eq 'Network') 'Windows reports the mapped letter as a network drive' ''
            Expect (Test-Path -LiteralPath $viaLetter) 'the file IS reachable through the mapped letter' $viaLetter
            Set-ItemProperty -LiteralPath (Join-Path $key '{22222222-2222-2222-2222-222222222222}\InprocServer32') -Name '(default)' -Value $viaLetter
            $out2 = (& powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\tools\com_clsid_check.ps1 -MarkerDir $md -Root $key) -join "`n"
            $ln2 = @($out2 -split "`n" | Where-Object { $_ -match '\{22222222-' })
            Expect ($ln2.Count -eq 1 -and $ln2[0] -match '\[not-on-a-local-drive not-opened\]') 'the registration naming a file on the mapped drive is a finding that says it was not opened' $out2
        }
    }
} finally {
    $ErrorActionPreference = 'Continue'
    if ($mapped) { & cmd.exe /d /c ('net use ' + $letter + ': /delete /y') 2>&1 | Out-Null }
    Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $md -Recurse -Force -ErrorAction SilentlyContinue
}
Complete-Expectations 'the local-path gate'
exit 0
