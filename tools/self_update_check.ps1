# self_update_check.ps1 -- INIT 10/14 self-update version check.
#
# Extracted from doze_sec.bat's inline PowerShell so the try/catch/elseif
# chain is no longer assembled through fragile cmd.exe echo escaping (the
# crash class behind the INIT 12 / HTML report regressions). The caller runs
# this twice -- once teed to the report, once to the console.
#
# Prints a human-readable status to stdout. NEVER throws: every network/HTTP
# failure degrades to an [INFO] line so the audit always continues.
# Windows PowerShell 5.1 compatible.

param(
    [Parameter(Mandatory=$true)] [string]$LocalVer,
    [Parameter(Mandatory=$true)] [string]$RemoteUrl,
    [Parameter(Mandatory=$false)][string]$DownloadUrl = ''
)

$ErrorActionPreference = 'Continue'

# GitHub PAT for private-repo access: env var first, then a token file.
$token = $env:DOZESEC_TOKEN
if (-not $token) {
    $tf = Join-Path $env:USERPROFILE '.dozesec_token'
    if (Test-Path -LiteralPath $tf) { $token = (Get-Content -LiteralPath $tf -Raw -EA SilentlyContinue).Trim() }
}
$headers = @{ 'User-Agent' = 'doze_sec' }
# The token is a GitHub credential: it is sent to GitHub and nowhere else.
if ($token -and $RemoteUrl -cmatch '\Ahttps://raw\.githubusercontent\.com/') { $headers['Authorization'] = "Bearer $token" }

# Only over HTTPS: over plain HTTP anyone on the path can answer "a newer
# version exists" and name where to get it.
if ($RemoteUrl -cnotmatch '\Ahttps://[A-Za-z0-9.\-]+(:[0-9]{1,5})?/') {
    Write-Output '[INFO] Update check NOT performed: the update address is not an https:// address.'
    exit 0
}

try {
    $remoteVer = ([string](Invoke-WebRequest $RemoteUrl -UseBasicParsing -TimeoutSec 10 -Headers $headers -EA Stop).Content).Trim(' ', "`t", "`r", "`n")
    # The reply is a version number or it is not printed: this line goes to
    # the console and the report, and whoever answers must not be able to
    # write a finding line or an escape sequence into either.
    if ($remoteVer -cnotmatch '\A[0-9]{1,5}(\.[0-9]{1,5}){1,3}\z') {
        Write-Output ('[INFO] Update check NOT performed: the reply was not a version number (' + $remoteVer.Length + ' character(s), not shown).')
        exit 0
    }
    Write-Output ('  Remote version : ' + $remoteVer)
    Write-Output ('  Local version  : ' + $LocalVer)
    $rv = ($remoteVer -replace '[^0-9.]', '').Trim('.')
    $lv = ($LocalVer  -replace '[^0-9.]', '').Trim('.')
    if ([version]$rv -gt [version]$lv) {
        Write-Output '[UPDATE AVAILABLE] A newer version exists. Download from:'
        if ($DownloadUrl) { Write-Output ('  ' + $DownloadUrl) }
        Write-Output 'Verify SHA256 hash after downloading before running.'
    } else {
        Write-Output '[OK] Script is current (no update required).'
    }
} catch {
    $sc = $null
    try { $sc = [int]$_.Exception.Response.StatusCode } catch {}
    if ($sc -eq 401) {
        Write-Output '  [INFO] Update check: authentication failed (HTTP 401). GitHub PAT is invalid, expired, or lacks Contents:Read on this repo.'
    } elseif ($sc -eq 403) {
        Write-Output '  [INFO] Update check: forbidden (HTTP 403). Token may be rate-limited or scope-restricted.'
    } elseif ($sc -eq 404 -and $token) {
        Write-Output '  [INFO] Update check: 404 even with token. PAT does not grant access to this repo; verify it is scoped to kj299/doze_sec.'
    } elseif ($sc -eq 404) {
        Write-Output '  [INFO] Update check: 404 (repo is private and no GitHub PAT found). Set $env:DOZESEC_TOKEN or write the PAT to %USERPROFILE%\.dozesec_token. Self-update disabled; this is not a scan failure.'
    } elseif ($sc) {
        Write-Output ('  [INFO] Update check failed (HTTP ' + $sc + '): ' + $_.Exception.Message)
    } else {
        Write-Output ('  [INFO] Update check failed: ' + $_.Exception.Message)
    }
}
