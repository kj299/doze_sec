# CI ONLY. Dot-source, then call Wait-DefenderAnswer at the top of a step
# whose live half needs Defender to answer.
#
# On the hosted runner Get-MpPreference fails now and then with 0x800106ba
# (the Defender service is not answering): three helpers-job runs in two
# pull requests stopped that way, each at a different step, each time in a
# step the change under test did not touch. A step that needs a live answer
# waits here for one first, and prints what it saw, so a run that still
# fails says in one line that the runner's Defender never answered -- it is
# not left to be read out of whichever assertion happened to come next.
# This waits; it does not skip. With no answer inside the time, it throws.
function Wait-DefenderAnswer {
    param([int]$Seconds = 180)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $tries = 0
    $last = ''
    while ($true) {
        $tries++
        try {
            Get-MpPreference -ErrorAction Stop | Out-Null
            Write-Host ("MEASURED: Defender answered Get-MpPreference on try {0}, after {1:N0}s" -f $tries, $sw.Elapsed.TotalSeconds)
            return
        } catch { $last = [string]$_.Exception.Message }
        if ($tries -eq 1) {
            $svc = ''
            try { $s = Get-Service -Name WinDefend -ErrorAction Stop; $svc = ([string]$s.Status + ', startup type ' + [string]$s.StartType) } catch { $svc = ('could not be read: ' + $_.Exception.Message) }
            Write-Host ("MEASURED: Get-MpPreference did not answer ({0}); the WinDefend service is {1}. Waiting up to {2}s." -f $last, $svc, $Seconds)
        }
        if ($sw.Elapsed.TotalSeconds -ge $Seconds) { break }
        Start-Sleep -Seconds 5
    }
    $svc = ''
    try { $s = Get-Service -Name WinDefend -ErrorAction Stop; $svc = [string]$s.Status } catch { $svc = 'unreadable' }
    throw ("the runner's Defender did not answer Get-MpPreference in {0}s ({1} tries; last: {2}; WinDefend service: {3}). This is the runner, not the change under test." -f $Seconds, $tries, $last, $svc)
}
