# top_findings.ps1 -- Prepend a TOP FINDINGS summary block to the audit report.
#
# Walks the report after all sections complete, collects every [CRITICAL]
# and [WARNING] finding, looks up an analyst-friendly "Why it matters"
# explanation, sorts by severity, and prepends a summary block right
# before Section 1 (after pre-flight INIT headers).
#
# Output looks like:
#
#   ====================================================================
#    TOP FINDINGS (highest severity first) -- review these first
#   ====================================================================
#
#    1. [CRITICAL] Section: [17/18] NATION-STATE THREAT INDICATORS
#       Finding: [CRITICAL] Non-default WMI EventFilter subscriptions present: 2
#       Why it matters: Non-default WMI persistence subscription. Survives
#         reboots without an EXE on disk -- stealthy, common in APT toolkits.
#
#    2. [WARNING] Section: [12/18] CREDENTIAL AND LSASS PROTECTION
#       Finding: [WARNING] LSASS PPL not configured
#       Why it matters: LSASS Protected Process Light is disabled or unset.
#         Without PPL, Mimikatz can dump cleartext credentials from LSASS.
#
# Usage:
#   pwsh -NoProfile -ExecutionPolicy Bypass -File top_findings.ps1 -Report <path>

param(
    [Parameter(Mandatory=$true)]
    [string]$Report,
    [int]$MaxFindings = 10
)

$ErrorActionPreference = 'Continue'

if (-not (Test-Path -LiteralPath $Report)) { return }
# Detect line-ending style from raw bytes so we can preserve it on write.
# Get-Content strips \r, so we can't infer CRLF vs LF from the parsed lines.
$rawBytes = [System.IO.File]::ReadAllBytes($Report)
$rawText = [System.Text.Encoding]::UTF8.GetString($rawBytes)
$useCRLF = ($rawText -match "`r`n")
$nl = if ($useCRLF) { "`r`n" } else { "`n" }
$lines = $rawText -split "`r?`n"
if (-not $lines -or $lines.Count -eq 0) { return }

# Why-it-matters lookup table. Pattern -> explanation. Patterns are
# regex matched against the FULL finding line (case-insensitive).
# Add to this table as new findings are introduced.
$whyTable = [ordered]@{
    # First on purpose: a check whose helper script is missing gets this note,
    # whatever the check is (first match wins).
    'NOT performed -- tools\\[A-Za-z0-9_]+\.ps1 not found' = 'A helper script this check needs is missing from the tools folder, so the check did not run. This is missing coverage, not a pass. Copy the whole doze_sec folder again (the tools folder must sit beside the .bat), or re-run from a fresh download.'
    ' listing NOT performed -- the Security log could not be read' = 'The Security log could not be read, so this listing of what it recorded (sign-ins, privileged logons, scheduled tasks created, Kerberos tickets, NTLM checks) shows nothing for that reason, not because nothing happened. This is missing coverage, not a pass; the line gives the error.'
    'Firewall (inbound ALLOW|outbound BLOCK) rule listing NOT performed' = 'The firewall rules could not be read, so a rule an attacker added to hold a port open would not appear here. The firewall profile state is graded separately. This is missing coverage, not a pass.'
    'TCP (listening-port|connection) listing NOT performed' = 'Neither Windows nor netstat would list this PC''s TCP connections, so a backdoor listening for connections or a live session to an attacker''s server would not appear here. This is missing coverage, not a pass.'
    'membership listing NOT performed' = 'The members of this built-in group could not be read, so an account an attacker added to it (to keep administrator rights, or remote-desktop access) would not appear here. This is missing coverage, not a pass.'
    'Browser extension (check|inventory) NOT performed' = 'A browser profile, its preferences file or an extension force-install policy key is there but could not be read (the line names it and the error), so a malicious or force-installed extension in it would not appear here. This is missing coverage, not a pass; a corrupt or locked profile is a common cause.'
    'Port-monitor check NOT performed|Time-provider check NOT performed|Netsh helper check NOT performed' = 'A registry key Windows always has (print port monitors, time providers or netsh helpers) was missing or could not be read, so a DLL an attacker registered there to load into a SYSTEM service would go unseen. A key that exists on every Windows reading as missing is itself unusual. This is missing coverage, not a pass.'
    '(BootExecute|BootExecuteNoPnpSync|SetupExecute|SetupExecuteNoPnpSync|PlatformExecute|Execute|S0InitialCommand) entry ' = 'Session Manager runs every entry of these values as SYSTEM before Windows has started, before antivirus or any other security product. Windows itself puts only its disk check (autochk) there. The line names the program and who signed it. An antivirus boot-time scanner you installed is expected. Any other program, Microsoft''s own included, is not something to wave through: a native tool does what it is told. Do NOT restart to see whether the entry goes away -- a restart is when it runs. Read the whole entry first. The one exception is spelled out on its own line: the entry Windows Update leaves while an update waits for a restart.'
    'Active Setup ''[^'']*'' (StubPath|runs|names)' = 'Active Setup runs its StubPath command once for each user at their next sign-in, with that user''s rights. Windows, Edge and Chrome keep entries here, and only the lines they are known to keep read as fine. The line says what was flagged: a staging folder, a script, an unsigned file, a Microsoft program with no known business here, something on the line the check cannot account for (for a program it does not know, anything but a plain switch), a signed program in a folder any user can write to, a name that only looks like a Windows one, or an entry that is switched off but would be flagged if it ran. A signature on the program says who made it, not what it was told to run. On a PC your organisation manages, a setup script here can be theirs: ask before removing it.'
    '(BootExecute|BootExecuteNoPnpSync|SetupExecute|SetupExecuteNoPnpSync|PlatformExecute|Execute|S0InitialCommand) check NOT performed|Active Setup check NOT performed' = 'Part of this check could not be done: a Session Manager or Active Setup registry key or component could not be read, a folder on the search path could not be looked into, or the check stopped at its limit. A program set to run before Windows starts, or at each sign-in, could go unseen there. This is missing coverage, not a pass; the line names what could not be read and, for a folder, what to look for in it by hand.'
    'Startup item with attack-shaped content or a program in a staging folder' = 'Something in a Startup folder starts, at sign-in, a command with attack-shaped content (encoded or downloading PowerShell) or a program in a staging folder (Temp, Downloads, Public, the recycle bin). No installer places that. Treat it as an intrusion: note the item and the file named beneath the line before changing anything, and expect it to have run at every sign-in since the time on its when: line.'
    'Startup item this check could not account for' = 'An item in a Startup folder could not be traced to a validly signed program handed nothing but plain switches: a shortcut to a script host, a Microsoft tool or an unsigned program, one handed a file or an address, a program or script placed directly in the folder, or an Internet shortcut. The line names the item and what it starts. A shortcut your own software placed, to its own program, is the common harmless cause; a placed file or an address you do not recognise is the finding.'
    'Startup folder (check|evaluation) (NOT performed|produced no verdict)' = 'A Startup folder exists but could not be opened (or the check did not finish), so a program placed there to run at every sign-in would go unseen. This is missing coverage, not a pass; the line names the folder and why.'
    'Masquerading-by-name check NOT performed|Masquerading-by-parent check NOT performed' = 'The process snapshot or process tree could not be read or graded, so a copy of a Windows process running from the wrong place, started by the wrong parent, or an LSASS copy (how credential dumpers read its memory) would go unseen. This is missing coverage, not a pass; the line says what could not be read.'
    'PSv2 engine state NOT determined' = 'None of the five ways of asking could say whether the PowerShell 2 engine is installed. PowerShell 2 predates AMSI, so if it is there an attacker can run scripts antivirus never scans. This is missing coverage, not a pass; the line lists what was tried.'
    'Security Center check NOT performed' = 'Windows Security Center could not be asked which antivirus products are registered, so one that is registered but switched off would go unseen. Security Center exists on every Windows 10 and 11 PC; a broken WMI repository is a common cause.'
    'Section \d+ verdict NOT determined' = 'The audit could not read back its own list of findings, so it would not call this section CLEAN. The findings printed in the section still stand; re-run the audit, and check that the output folder is writable.'
    'LSASS PPL DISABLED|LSASS PPL not configured|LSASS PPL not enabled|LSASS protection set but not in effect' = 'LSASS Protected Process Light is disabled or unset. Without PPL, Mimikatz can dump cleartext credentials directly from LSASS memory.'
    'WDigest ENABLED'      = 'WDigest plaintext credential caching is on. Attackers extract cleartext passwords from LSASS using documented techniques.'
    'NTLMv1 allowed'       = 'NTLMv1 is crackable in minutes via Responder + hashcat. Set LmCompatibilityLevel=5 to require NTLMv2.'
    'Firewall DISABLED'    = 'Windows Firewall is off, removing host-level network filtering. Lateral movement and inbound C2 become easier.'
    'Firewall service DISABLED' = 'The Windows Defender Firewall service is not running, so no profile filters anything whatever its setting says. Stopping it is a one-line defense evasion; start it and set it to Automatic.'
    'SMBv1 server component INSTALLED' = 'The SMBv1 server component is installed and this run could not read whether the server accepts SMBv1; installed, it does by default. Removing the component closes the EternalBlue path for good.'
    'SMBv1 ENABLED'        = 'SMBv1 is the protocol exploited by EternalBlue / WannaCry. It must be disabled in 2024+.'
    'UAC auto-elevates without prompting' = 'UAC is on but set to elevate administrators silently (ConsentPromptBehaviorAdmin=0), so anything running as an administrator gains full rights with no prompt to notice or refuse. Set it back to prompt for consent.'
    'Winlogon (Userinit|Shell) MODIFIED' = 'Winlogon runs Userinit and Shell at every logon. A value other than the Windows default means another program starts with every session, before the desktop: a long-standing persistence technique. Check the path shown, and treat an unexplained one as a compromise.'
    'Winlogon (Userinit|Shell) value is MISSING' = 'Userinit and Shell exist on every Windows. A deleted value is not how Windows ships; something removed it. Windows falls back to a built-in default, so logon still works, which is why this is a warning and not a hijack.'
    'check NOT performed -- the Winlogon registry key could not be read' = 'The audit could not read the Winlogon key, so it cannot say whether Userinit or Shell was hijacked. This is missing coverage, not a pass: an administrator can normally read this key, so find out why it failed.'
    'Hidden-account check NOT performed|Remote-session shadowing check NOT performed|Camera, microphone and location permission check NOT performed|Monitoring-product check NOT performed' = 'Part of the check for someone watching the person using this PC could not be done, so it cannot say whether that part is clear. The line above names what could not be read. If you are worried that someone with access to this PC is monitoring you, read the READ THIS FIRST section at the top of this report before changing anything: removing monitoring software can alert whoever installed it.'
    'Winlogon Notify check NOT performed|Network provider check NOT performed|Credential provider check NOT performed|LSA package check NOT performed|Screensaver check NOT performed|Logon script check NOT performed' = 'A registry key on the logon and unlock path could not be read, so the audit cannot say what is registered there. These keys are where credential-capturing and persistence DLLs are installed. This is missing coverage, not a pass: the line names the key; open it in regedit, elevated, and look at what it holds.'
    'PowerShell profile check NOT performed' = 'A PowerShell profile exists but could not be read, so the audit cannot say what it runs. A profile runs at every PowerShell start, which makes it a persistence spot. Antivirus holding the file open briefly is the common cause; re-run, and if it persists, open the file named in the line.'
    'COM CLSID override check NOT performed' = 'Part of this account''s COM class registrations could not be read, so a COM hijack there (a program loaded in place of a Windows component) would go unseen. This is missing coverage, not a pass.'
    'Service signature check NOT performed' = 'The audit could not read the list of services, so it cannot say whether any service runs an unsigned program or one from a staging folder. Services start with the machine, which makes them a favourite persistence spot. This is missing coverage, not a pass: run Get-CimInstance Win32_Service in an elevated PowerShell and see whether it answers.'
    'Service cross-check NOT performed in full|Hidden-task \(Tarrask\) check NOT performed in full' = 'Some service or scheduled-task registrations could not be read, so the check that compares what Windows shows against what is registered (the way rootkit-hidden services and tasks are found) did not cover them. The line names them. On an administrator run this is unusual and worth a look; open the named key in regedit, elevated.'
    'Scheduled-task check NOT performed' = 'The audit could not read the scheduled-task list, or it came back empty, so a task that launches a program from Temp, Downloads or Public at every logon would go unseen. Scheduled tasks are one of the commonest ways malware restarts itself. This is missing coverage, not a pass: run Get-ScheduledTask in an elevated PowerShell and see what it says.'
    'Suspicious-path process check NOT performed|LOLBin process check NOT performed|Masquerading check NOT performed|VPN client listing NOT performed' = 'The audit could not read the list of running processes, or the matcher failed, so the checks that read it could not run. Malware that hides from process listings causes exactly this, and so does a broken WMI repository. This is missing coverage, not a pass: run Get-CimInstance Win32_Process in an elevated PowerShell and see whether it answers.'
    'Downloads HTML/HTA listing NOT performed' = 'The audit could not read all of the Downloads folder, so a large web page or HTA saved there (the HTML-smuggling delivery shape) would not be listed. This is missing coverage, not a pass.'
    'AppInit_DLLs check NOT performed' = 'The audit could not read the AppInit_DLLs key, so a DLL injected into every GUI process would go unseen. This is missing coverage, not a pass.'
    'Script Block Logging check NOT performed' = 'The audit could not read the PowerShell logging policy key, so it cannot say whether PowerShell commands are recorded. This is missing coverage, not a pass.'
    'UAC check NOT performed' = 'The audit could not read the UAC policy key, or a value in it is not one Windows defines, so it cannot say whether elevation prompts. This is missing coverage, not a pass.'
    'AMSI bypass attempts detected' = 'A PowerShell script block recorded on this PC contains text used to switch off AMSI, the interface that lets antivirus read scripts before they run. Security tools and their test scripts contain the same text; look at which script each event names before deciding.'
    'AMSI-bypass check .* NOT performed' = 'The PowerShell event log could not be read, so the audit cannot say whether an attempt to switch off script scanning was recorded. This is missing coverage, not a pass.'
    'Suspicious service installations found' = 'Windows recorded a service being installed from a temp, download or public folder, or one that runs through a script host. Malware installs services this way to survive a restart; some installers do it briefly too. Check each service name and file listed.'
    'Credential Guard setting check NOT performed|AutoRun policy check NOT performed|Windows Script Host setting check NOT performed|Mark-of-the-Web check NOT performed|SmartScreen check NOT performed|Kerberos encryption-type check NOT performed|PowerShell logging policy check NOT performed' = 'The audit could not read the registry setting the line names (it gives the key and the error), so it cannot say how that protection is set. These checks used to print "not set -- the default applies" in this case, because reg.exe answers the same way for a missing value and a refused one. This is missing coverage, not a pass; open the named key in regedit, elevated.'
    'listing \(Event 4688\) NOT performed' = 'The audit could not read the Security log''s process-creation events (or could not search them), so this listing of what ran in the last 24 hours shows nothing for that reason, not because nothing ran. This is missing coverage, not a pass; the line gives wevtutil''s or the matcher''s exit code.'
    'root certificate\(s\) installed in the last \d+ days, by when Windows wrote them' = 'A root certificate was added to a trusted store recently (judged by when Windows wrote it, not by the date the certificate says it is valid from). Anything signed by a root you trust is trusted: a planted root lets an attacker read or fake TLS traffic (DPRK Ruby Sleet). HTTPS-scanning antivirus, Fiddler and corporate proxies also add one: if you recognise the issuer, it is expected; if not, remove it in certlm.msc.'
    'Root certificate check NOT performed' = 'A certificate store could not be read, so a root planted there would go unseen. This is missing coverage, not a pass; the line names the store.'
    'Driver hash match NOT performed|On-disk driver walk NOT performed' = 'Part of the kernel-driver audit did not run: the known-bad hash list was missing or empty, a driver could not be hashed, or a drop folder could not be listed. A renamed vulnerable driver (the BYOVD shape) is caught by its hash, so this is missing coverage, not a pass.'
    'VirusTotal check NOT performed|VirusTotal file check NOT performed|VirusTotal IP check NOT performed|VT pre-flight integrity check NOT performed|Pre-flight VT integrity check NOT performed' = 'You asked for VirusTotal lookups (-vt, or a .vt_token file for the pre-flight check), and some were not made: the key was missing or rejected, VirusTotal rate-limited the run, or a lookup failed (no network, a proxy). The line says how many of how many. A file, address or audit binary that was not looked up is missing coverage, not a pass; the free tier allows about 500 lookups a day.'
    'Baseline NOT captured in full|Baseline comparison NOT performed|Baseline analysis NOT performed' = 'Part of the saved-baseline comparison did not run: a category (services, drivers, ports...) could not be read now, or was not captured when the baseline was saved. That category is compared in neither direction, so a change there would go unseen; the line names it. If it was missing at save time, run doze_sec.bat -baseline again to re-save.'
    'PowerShell history check NOT performed' = 'This account''s PowerShell command history is there but could not be read (the line names the file or folder and the error), so commands typed on this PC were not reviewed. This is missing coverage, not a pass.'
    'Cloud CLI credential check NOT performed' = 'An Azure, AWS, Google Cloud or kubectl credential file in this account''s profile is there but could not be read, or its folder refused to list, so the audit cannot say which cloud tokens sit on this PC. This is missing coverage, not a pass; the line names the path.'
    'Auto-generated CTI checks NOT performed - ThreatLists' = 'The file of CTI checks -updateTTP generated holds a line this version of doze_sec does not write (an older check that prints "check clear" when its query fails, or a value cmd would expand), so none of it was run. -updateTTP only adds to that file: run doze_sec.bat -resetTTP and then -updateTTP to replace it.'
    'Kernel code integrity is NOT enforced' = 'The running kernel reports that it is not checking kernel driver signatures on this boot (the nointegritychecks boot option, or an equivalent). Any kernel driver, including a rootkit, can load. Windows never ships this way and it cannot be set while Secure Boot is on, so treat it as tampering unless you set it yourself for driver development. Fix: bcdedit /set nointegritychecks off, then restart.'
    'Signature-judge check (NOT performed|produced no verdict)' = 'Part of the check of who judges signatures for Windows did not run, so this report cannot say that a "validly signed" can be relied on. The line in Section 13 names what could not be read. If it names signature catalogs, start the Cryptographic Services service and audit again. This is missing coverage, not a pass.'
    'wrong code (to judge|about signatures)|was altered after it was signed|who judges signatures for Windows were changed|helps? to judge signatures for Windows' = 'Windows asks a DLL whether a file is signed, and here that answer is false or comes from the wrong place. An altered file can then read as validly signed everywhere, this report included. First read the [CRITICAL] line in Section 13: if its only complaint is that a DLL reads as not signed, run sfc /verifyonly as it says, because a damaged Windows can cause that. Otherwise, setting it up needs administrator rights: treat this PC as compromised, stop using it for anything private, and get help or reinstall Windows from Microsoft media. Do not delete the registry entry by hand.'
    'testsigning enabled\. Unsigned kernel drivers can load' = 'Test-signing mode lets a kernel driver signed with any certificate, including one an attacker made, load on this boot; Windows shows "Test Mode" on the desktop. Driver developers turn it on; nobody else should have it. Fix: bcdedit /set testsigning off, then restart.'
    'A kernel debugger is attached' = 'A kernel debugger is attached to this boot, and while one is, Windows may load unsigned kernel code. Outside a driver lab this is not normal. Fix: bcdedit /debug off, then restart.'
    'Driver signature enforcement check NOT performed' = 'The audit could not ask the running kernel whether it enforces driver signatures, so test signing or disabled integrity checks would go unseen. This is missing coverage, not a pass.'
    'Boot-loader integrity flags NOT performed' = 'The audit could not read the boot configuration (by setting ID, or from bcdedit in English), so a boot or kernel debugger switched on there would go unseen. This is missing coverage, not a pass. Run the audit as administrator.'
    'Drive health check NOT performed' = 'Windows did not report the health of any drive, so a failing disk would go unseen. This is missing coverage, not a pass; back up important data if you have reason to doubt the disk.'
    'Service-install event listing \(Event 7045\) NOT performed' = 'The System event log could not be read, so Section 16 cannot list the services installed recently. Section 18 grades the same log; if it says NOT performed too, nothing on this PC was checked for a service installed from a staging folder. This is missing coverage, not a pass.'
    'ADFS check NOT performed|Azure AD Connect check NOT performed' = 'The service manager did not say whether the ADFS or Azure AD Connect service exists (the line gives sc.exe''s exit code; 1060 would have meant not installed). Both are identity-federation services attackers target to forge sign-ins (GoldenSAML) or pivot to the cloud, so the audit cannot say whether that surface is present. Run the printed sc query elevated to see it.'
    'Service-install check .* NOT performed' = 'The System event log could not be read, so the audit cannot say whether a service was installed from a staging folder. This is missing coverage, not a pass.'
    'Script Block event listing NOT performed' = 'The PowerShell event log could not be read, so the recent-PowerShell listing is empty for that reason, not because nothing ran.'
    'Accessibility IFEO check NOT performed' = 'One or more registry keys that can redirect the logon-screen accessibility tools could not be read, so a backdoor planted there would go unseen. An administrator can normally read these keys; a key that refuses is itself worth explaining.'
    'Defender previously detected Win32/AccessibilityEscalation' = 'Defender has a record of someone replacing or redirecting a logon-screen accessibility tool on this PC. That is a backdoor technique: treat it as evidence of past tampering even if the file is clean now.'
    'Defender detected .* and did NOT remove it' = 'Microsoft Defender found malware on this PC and its record says the threat is still there: the action failed, someone allowed it, or the status is one Defender leaves on the machine. Open Windows Security, Protection history, and treat this as an active infection until that file is gone. Never answer it by adding an exclusion.'
    'Defender detected and removed' = 'Microsoft Defender found malware on this PC and removed or quarantined it, so something malicious reached the machine. Check the named file and how it arrived (a download, an attachment, a USB stick). A file you recognise, such as an antivirus test sample, can be one.'
    'Defender detection history NOT checked' = 'Defender did not answer when asked what it has detected, so malware it found, or failed to remove, would go unseen here. This is missing coverage, not a pass; look in Windows Security, Protection history.'
    'Defender detection-history check NOT performed' = 'Defender is the active antivirus but would not answer when asked for its detection history, so a past accessibility-backdoor detection would go unseen. This is missing coverage, not a pass.'
    'may have been replaced with a non-Microsoft binary' = 'A logon-screen accessibility tool is not the file Microsoft signed. Replacing it (often with cmd.exe) gives a SYSTEM command prompt at the logon screen with no password. Run sfc /scannow, and find out how the file was changed.'
    'has been replaced by another Windows program' = 'A program the sign-in screen can start holds a different Windows program, such as the command window. Anyone at this PC, or connecting by Remote Desktop, can then get full control with no password. Run sfc /scannow as administrator, audit again, and find out who had administrator rights or the disk.'
    'is signed by Microsoft but ' = 'A program the sign-in screen can start is Microsoft''s, but not one this audit knows under that name. It may be another program put in its place. Run sfc /scannow as administrator and audit again; if the line stays, it may be a Windows version this audit does not know.'
    'has the right built-in name but is not signed as Windows' = 'A program the sign-in screen can start names itself correctly but is not signed the way Windows signs its own programs. It may come from another company. Run sfc /scannow as administrator and audit again.'
    'is a link to another file, and Windows ships a program there' = 'A program the sign-in screen can start has been turned into a link, so something else would start in its place. Windows never does this. Run sfc /scannow as administrator, audit again, and find out what made the link.'
    'is MISSING from the system directory' = 'A logon-screen accessibility tool that Windows ships is not there. Deleting or moving it is one step of replacing it. Run sfc /scannow to restore it and look for what removed it.'
    'Accessibility binary signature check NOT performed' = 'One or more logon-screen accessibility tools could not be read, so the audit cannot say whether they are still Microsoft''s files. This is missing coverage, not a pass.'
    'VBAWarnings=1 ' = 'Office is set to run every macro in every document without asking. A malicious attachment then runs the moment it is opened. Set it back to "Disable all macros with notification" (File > Options > Trust Center > Macro Settings), or find out which policy set it.'
    'blockcontentexecutionfrominternet=0' = 'Microsoft blocks macros in files from the internet by default; this setting turns that block off, so a macro in a downloaded document or email attachment can be enabled with one click. The line names which setting decided it (Cloud Policy, Group Policy or your own); if you did not ask for this, find out who changed it.'
    'holds a value Office does not define' = 'A macro setting holds a value Office does not document. Nothing writes that by accident: check who changed it and what Office does with it.'
    'Office macro policy check NOT performed( in full)? -- ' = 'Part of the Office macro settings could not be read, so a setting that lets malicious documents run their macros could be in force unseen. This is missing coverage, not a pass; the line names what could not be read.'
    'Web proxy in effect for ' = 'Web traffic from the account the line names goes through the proxy server or auto-config script it names, so whoever runs that proxy can read, change or redirect it. Workplaces, VPNs, some antivirus products and developer tools set one on purpose; if neither you nor whoever manages this PC did, remove it (Settings > Network and internet > Proxy) and find out what set it.'
    'Machine-wide WinHTTP proxy in effect' = 'Windows Update, Defender''s cloud lookups and other services connect through the proxy the line names. A proxy set by someone else can block updates or redirect them. If your workplace did not set it, check with netsh winhttp show proxy and reset it with netsh winhttp reset proxy (as administrator).'
    'Proxy-settings check (NOT performed|produced no verdict)' = 'The proxy settings the line names could not be read, so a proxy that intercepts web traffic would go unseen. This is missing coverage, not a pass.'
    'Office Trusted Location outside Office''s defaults' = 'Office runs every macro in the folder the line names with no prompt, skipping its block on macros from the internet. A workplace sometimes trusts a shared folder on purpose; if neither you nor whoever manages this PC added it, remove it (File > Options > Trust Center > Trust Center Settings > Trusted Locations) and look at what was saved there.'
    'Macros were enabled in a document from ' = 'Someone clicked Enable Content on a macro document that came from the internet or an email, and Office now runs its macros every time it is opened. That is how most macro attacks begin. If you do not know the document, do not open it again, clear Trusted Documents in the Trust Center, and check this PC for what the macro may have installed.'
    'Office Trusted Locations check (NOT performed|produced no verdict)' = 'Part of the Office Trusted Locations or Trusted Documents could not be read, so a folder whose macros run with no prompt could be there unseen. This is missing coverage, not a pass; the line names what could not be read.'
    'Defender core status .*check NOT performed' = 'Defender would not say whether real-time protection, antivirus and tamper protection are on, and Windows Security Center names no other antivirus, so Defender switched off would go unseen. This is missing coverage, not a pass: open Windows Security > Virus and threat protection and look.'
    'Defender disable-flags check NOT performed' = 'Defender would not list its settings, so a policy that switched part of it off would go unseen. This is missing coverage, not a pass.'
    'Defender exclusions .*check NOT performed' = 'The folders, programs and file types Defender skips could not be read, so an exclusion that blinds it would go unseen. This is missing coverage, not a pass.'
    'No ASR rules configured' = 'Defender has no attack-surface-reduction rule set at all, so Office-macro droppers, LSASS credential theft and vulnerable-driver loads are stopped by signatures alone. Stage 1 of the remediation puts the key rules into Audit mode, which blocks nothing and records what Block mode would stop.'
    'The programs excluded from .* were NOT checked' = 'The list of programs excluded from Defender''s LSASS rule could not be read. An excluded program can read LSASS memory and leave no record, so an empty log proves nothing until that list is read. This is missing coverage, not a pass.'
    'its records were NOT checked, or only partly' = 'Defender''s own log of programs that tried to read LSASS memory could not be read, so the audit cannot say whether one did. This is missing coverage, not a pass.'
    'record\(s\) in the Defender log could not be read and were skipped' = 'Some of Defender''s records could not be parsed, so a program that tried to read LSASS memory may be among them. This is missing coverage, not a pass.'
    'records NOT checked -- Section 9 reported its mode' = 'The audit could not tell what state Defender''s LSASS rule is in, so it cannot say what an empty log means. This is missing coverage, not a pass.'
    'Defender ASR rules check NOT performed' = 'Defender would not list its attack-surface-reduction rules, so rules switched off would go unseen. This is missing coverage, not a pass.'
    'Endpoint-agent check NOT performed in full' = 'The service manager would not say whether some listed security agents are installed, so one installed but stopped would go unseen. This is missing coverage, not a pass; the line names the services.'
    'Portproxy check NOT performed( in full)? -- the PortProxy' = 'Windows would not show this audit the registry key where port-forwarding rules are kept, so a rule relaying traffic through this PC would go unseen. This is missing coverage, not a pass.'
    'OpenSSH Server check NOT performed' = 'Windows would not say whether the OpenSSH Server service exists or is running, so a remote-shell service would go unseen. This is missing coverage, not a pass.'
    'not found -- .* NOT performed' = 'A helper script that ships with the tool is missing from the tools folder, so this check did not run. Re-download the tool; a missing helper can also mean something removed it.'
    'Remote-access tool RUNNING' = 'A remote-access program is running: whoever holds its account or password can see and control this PC. Many people install these on purpose. If you did not, or do not know who did, treat it as someone having a way back in: find out who installed it before removing it.'
    'Remote-access tool INSTALLED' = 'A remote-access program is installed, even if it is not running now. Many start with Windows or on demand. If you did not install it, find out who did; uninstalling it alone does not remove an account someone else already holds.'
    'Remote-access tool check .* NOT performed' = 'The process list or the list of installed programs could not be read, so a remote-access tool would go unseen. This is missing coverage, not a pass.'
    'Files with ransomware-associated extensions found' = 'Files carry an extension that a known ransomware family appends when it encrypts (.lockbit, .akira, .WNCRY and others). If the files listed are yours and no longer open, treat it as an active incident: disconnect the PC from the network and do not pay or reboot before getting help. A file that merely has such a name and opens normally is not encrypted.'
    'RDP check NOT performed' = 'The audit could not read a Remote Desktop registry key, or a value in it is not one Windows defines, so it cannot say whether Remote Desktop is on or whether it requires Network Level Authentication. This is missing coverage, not a pass.'
    'fDenyTSConnections registry value is MISSING' = 'This value says whether Remote Desktop is on, and it exists on every Windows. A missing value is unusual and worth explaining; until it is, treat Remote Desktop as possibly on.'
    'Alternate data stream \(T1564' = 'A file in the temp folder carries a second, named stream of content that ordinary file listings and most tools do not show. Attackers use these to hide payloads beside a harmless-looking file. Read the stream named in the line before deleting anything.'
    'Large HTML/HTA files in Temp' = 'A large HTML or HTA file in the temp folder is the shape of HTML smuggling: a page that rebuilds a payload on this PC so nothing suspicious crosses the network. Some installers and help viewers leave large pages too; check where the file came from.'
    'Recent Outlook \.msg/\.oft artefacts' = 'Saved Outlook items written recently. A crafted item can make Outlook send this account''s network credentials to an attacker''s server (CVE-2023-23397). Review where each item came from; an item you saved yourself is expected.'
    '(Alternate-data-stream|Oversized HTML/HTA|Outlook \.msg/\.oft|Ransomware-extension|Token cache activity|Browser credential store) check NOT performed in full' = 'Part of the folder could not be read, or the walk ran out of time, so files there were not examined. This is missing coverage, not a pass; the line lists what was not read. A folder in your own profile that you cannot open is itself worth explaining.'
    '(Alternate-data-stream|Oversized HTML/HTA|Outlook \.msg/\.oft|Ransomware-extension|Token cache activity|Browser credential store) check NOT performed' = 'This check did not run; the line says why. This is missing coverage, not a pass.'
    '(EnableLUA|ConsentPromptBehaviorAdmin) registry value MISSING' = 'This UAC policy value exists on every Windows 10 and 11. A missing value is unusual and worth explaining: deleting it is one way to change how elevation behaves without setting an obviously bad value.'
    'UAC DISABLED'         = 'No prompt before privilege elevation. Any malware running as user gets silent admin via auto-elevating processes.'
    'Unquoted service path: a file already sits where Windows looks first' = 'A service path is unquoted, and a program already sits at a place Windows tries before the real one; it runs with the service''s rights, often SYSTEM, the next time the service starts. Look at the file named beneath the finding before restarting anything.'
    'Unquoted service path a non-administrator can hijack' = 'A service path is unquoted and someone without administrator rights can put a program where Windows looks first, which would then run with the service''s rights. The vendor fix is to quote the path; meanwhile check that folder for files you do not recognise.'
    'Unquoted service path check (NOT performed|produced no verdict)' = 'The service settings could not be read, so a service that could be tricked into running the wrong program would go unseen. This is missing coverage, not a pass.'
    'Unsigned/suspicious DLLs in system paths' = 'A DLL that programs load by name sits in a system folder without Microsoft''s signature, so it may run inside every program that loads it (DLL hijacking). The file, its signature status and times are listed beneath; find where it came from before removing it.'
    'a program that runs what it is told is there under another name|A shell or script runner is in a Windows system folder' = 'A command prompt or script runner sits in a Windows system folder under another name. If a program of that name belongs there, whatever starts it now starts the other one; a valid Microsoft signature on the file does not clear it. Putting it there needs administrator rights, so treat this PC as compromised: keep a copy of the file, find out what put it there, then run sfc /scannow.'
    'is a link to .*starting the program starts that file instead|A program in a Windows system folder is a link to another place' = 'A program name in a Windows system folder leads to a file somewhere else, or to another company''s shell or script runner. Read the line for which: if you do not know the place or the company it names, find out what installed it, and until then treat it as hostile.'
    'has a name ending in a space or a dot' = 'Windows drops a space or dot at the end of a name, so this file cannot be opened the ordinary way and is easily taken for a program of the same name. Nothing Windows ships is named like that: treat it as hostile and find out what put it there.'
    'has two built-in names' = 'A program in a Windows system folder gives two different names for itself, one of them a shell or script runner, and it is not validly signed by Microsoft. It may be an ordinary product or a disguised one; find out what installed it.'
    'it is signed as another company''s program' = 'A program in a Windows system folder says it was built as a shell or script runner, and it is signed as another company''s program. A product you installed may ship one. If you do not know the company, or the line only says that Microsoft signed it for another company, find out what installed it.'
    'is not the file Windows put there' = 'A file in a Windows system folder has the name of a Windows program and is not the one Windows put there: it was altered, or something else was put in its place. Changing it needs administrator rights, so treat this PC as compromised until you know what did it (a damaged disk can do it too). Keep a copy of the file first. Then run sfc /scannow as administrator, which can put Windows'' own file back; if it could not repair every file, run DISM /Online /Cleanup-Image /RestoreHealth and then sfc again.'
    'is a program in a Windows system folder, and it|A program in a Windows system folder is unsigned, altered' = 'A program sits in a Windows system folder without a signature that says it belongs there. The line names it, with its dates and hash. Some products (Docker is one) install unsigned programs there, but a name proves nothing: an intruder can use the same one. Check that the dates match when you installed the product, and look the SHA256 up (on VirusTotal, say). If either does not fit, treat it as hostile.'
    'is not the file Windows ships' = 'A program the sign-in screen can start is signed by a made-up "Microsoft Windows" that this PC was made to trust. Whoever is at this PC, or connects to it by Remote Desktop, may be able to use it with no password. Treat this PC as compromised: keep a copy of the file, run sfc /scannow as administrator, and find the root certificate that was added (Section 17 lists recent ones).'
    'System program signature check .*(NOT performed|produced no verdict)' = 'The signatures of some programs in the Windows system folders could not be judged, so an altered program there would go unseen. If the line says that most programs read as unsigned, check that the Cryptographic Services service is running and audit again. This is missing coverage, not a pass.'
    'Swapped-program check .*(NOT performed|produced no verdict)' = 'Some programs in the Windows system folders could not be read, so a command prompt under another name there would go unseen. This is missing coverage, not a pass.'
    'Sticky Keys check (NOT performed|produced no verdict)' = 'The logon screen''s Sticky Keys setting could not be read, so a Shift x5 shortcut there -- the trigger for the sethc.exe backdoor -- would go unseen. This is missing coverage, not a pass.'
    'System-path DLL signature check .*(NOT performed|produced no verdict)' = 'Some DLL signatures in system folders could not be read, so a hijacking DLL there would go unseen. They were not counted as unsigned; this is missing coverage, not a pass.'
    'High unique account count - possible password spray' = 'Failed sign-ins on this PC were tried against many different account names, the shape of a password spray: one password tried on many accounts. The names are listed beneath the finding; names that do not exist on this PC are typical of one.'
    'Secure Boot check (NOT performed|produced no verdict)' = 'Windows would not say whether Secure Boot is on, so a PC that starts unprotected boot code would go unseen. This is missing coverage, not a pass.'
    'Password-spray check .*(NOT performed|produced no verdict)' = 'The Security log could not be read, so failed sign-ins spread over many accounts -- the shape of a password spray -- would go unseen. This is missing coverage, not a pass.'
    'netsh portproxy rules ACTIVE' = 'This PC relays connections on a local port to another address. Volt Typhoon hides command-and-control traffic this way; WSL2, Docker and Hyper-V set the same rules on purpose. Each rule is listed beneath the finding: delete only one you do not recognise.'
    'portproxy tunnel rules are ACTIVE' = 'netsh portproxy rules are an active Volt Typhoon TTP for hiding C2 traffic behind the local interface.'
    'runs from .*\(T1036 masquerading\)' = 'A Windows system-process name running from a directory Windows never uses: an implant wearing a familiar name so Task Manager reads as normal. The path proves the file is not the Windows binary, not what it is: check its signature (Get-AuthenticodeSignature) and what started it, and treat a match as an incident.'
    'tried to read LSASS memory' = 'Defender''s rule against reading LSASS memory caught a program asking for access to it. LSASS holds the credentials of everyone signed in, so a program reading its memory is how passwords and tokens get stolen. Read the program named on the line: Microsoft says many ordinary programs ask for access they do not need, and names Google Chrome''s updater, so an updater or a vendor program you installed, validly signed, under Program Files, is the common harmless cause. A program from a temporary folder, a download folder or a user profile, or one you do not recognise, is the finding. If the line says the access was recorded but NOT blocked, the rule is only watching and the read went through: Section 9 offers to switch it to blocking.'
    'BITS recorded an UPLOAD that has already happened' = 'Windows'' own log says a file was SENT from this machine to a web address, and that transfer is finished -- the job is gone from the queue, so this record is the only trace of it. Read the file named on the line: if it is yours (your documents, a browser profile, a mail store, a key file, an archive you did not make) treat it as data theft that has already occurred, and assume whatever it held is gone. Change the passwords used on this machine from a different, clean one, and do not wipe the log -- whoever investigates will want it. Some management software uploads diagnostics on purpose, so a collector that belongs to your company, named rather than a bare address, with a file that is diagnostics rather than your own, is the benign case. If the line is CRITICAL it is because the collector is a bare public address with no name behind it, which has no routine cause.'
    'BITS wrote a file straight into an autostart folder' = 'A background transfer wrote a file directly into a Startup folder, which means Windows runs that file at the next sign-in. Nothing legitimate does this: installers write to Program Files and create a shortcut, they do not stream an executable into Startup. Treat the file named on the line as hostile, look at Section 5''s Startup-folder list for what else is there, and expect it to have run already if anyone has signed in since the time on the line.'
    'BITS transferred to or from a bare IP address' = 'A background transfer went to or from an address with no name behind it. Windows Update, the browsers'' updaters and an on-premises update cache all use names, so a bare address has no routine cause -- it is how a transfer avoids a name that could be blocked or recognised. A private address (10.x, 192.168.x, 172.16-31.x) is NOT reported here, because an on-premises WSUS server or distribution point is reached that way; what is reported is a public one. Look up the address, and read it together with Section 3''s network connections.'
    'A BITS transfer was driven by a program running from a staging folder' = 'The program that asked Windows to move this file was itself running from the shared Public folder or the recycle bin, or from a temporary or downloads folder while not validly signed. An updater runs from Program Files; a program in one of those folders using a Windows service to fetch or send files is how an intrusion moves data without making its own network connections. The folder alone is not the signal -- ordinary installers run from Downloads and from temporary folders, and those are only reported here when the binary is still present and unsigned.'
    'An archive made on this machine is password-protected AND split into volumes' = 'An archive in a staging folder (Downloads, a temp folder, the Public folder or the recycle bin) carries no download mark -- so no browser fetched it; it was made or copied here -- and it is both password-protected and cut into volumes. That is the exact shape Microsoft''s intrusion reports describe for Volt Typhoon, HAFNIUM and NICKEL: collected files packed with rar.exe or 7z.exe so they can be sent out in pieces and read by nobody who intercepts them. Nothing legitimate on a personal machine does both. Treat it as data theft in preparation or already under way: do not delete it before noting its path, size and time; look at Section 4 and Section 16 for what made it; and assume whatever it holds has been chosen for taking.'
    'An archive made on this machine is password-protected and packs credential files|An archive made on this machine is split into volumes and packs credential files' = 'An archive made or copied here (no download mark) is hidden or split AND its visible entry names include a credential-class file: a mail store (.pst/.ost), a password database (.kdbx), a private key, a copy of a registry hive or of ntds.dit, or a browser''s saved-password store. The names beneath the line are what the archive itself says it holds. A backup you made would not normally be split or hidden; treat anything else as credentials packed to leave, change the passwords involved from a clean machine, and keep the file as evidence.'
    'An archive made on this machine is password-protected' = 'A password-protected archive sits in a staging folder with no download mark, so no browser fetched it: it was made here, or copied here, or synced by the OneDrive client (which Microsoft documents as writing no mark). Two benign causes: a backup you protected yourself, and a protected archive OneDrive synced for you. The attacker''s cause is the same shape with a different author. Open it with your archiver: if you know what it is, it is yours; if you do not, it is collected data packed so nobody can read it in transit.'
    'An archive made on this machine is split into volumes' = 'An archive cut into volumes (.part1.rar, .r00, .z01, .7z.001) sits in a staging folder with no download mark. Splitting is how a large collection is sent out in pieces that each pass a size limit; a person splits an archive to fit removable media or an upload cap, which is the benign cause. If a 7z is named, the line may also say its password could not be determined: 7-Zip compresses its header by default, and this audit decompresses it, but not when it is coded with something other than LZMA, larger than the decode cap, out of decode time, or damaged. Open the first volume with your archiver and see what the set holds; the other parts may already have left.'
    'An archive made on this machine packs credential files' = 'A plain archive (no password, one volume) made or copied here holds, by its own entry names, a credential-class file: a mail store, a password database, a private key, a hive copy or a browser''s saved-password store. A backup you made is the common benign cause, which is why this is WARNING and not CRITICAL; the names beneath the line say what it holds. If you did not make it, someone collected those files on purpose.'
    'An archive carries a download mark but sits in ' = 'An archive of the packed-to-leave shape (password-protected and split into volumes, or hidden or split and holding credential files) carries a download mark -- yet it sits in the Public folder, a system temp folder, ProgramData or the recycle bin, and no browser saves a download there. A download mark is a few lines in a stream that any program can write (Set-Content -Stream Zone.Identifier), so it does not clear this shape in this place. If you moved a download here yourself, that is the benign cause; otherwise read it as made here: the line names the origin the mark records, or says it records none.'
    'An archive made on this machine may be password-protected' = 'An archive whose header does not say whether it is password-protected (a 7z header this audit could not decompress -- coded with something other than LZMA, larger than the decode cap, out of decode time, or failing its CRC -- or a damaged archive that cannot be read through) sits in the shared Public folder, where nothing unpacks and nothing routine saves archives. Open it with your archiver: a password prompt answers the question.'
    'file\(s\) in staging folder .* could not be read by an administrator' = 'A file in a staging folder could not be opened even with administrator rights, so whether it is an archive was not checked and the all-clear does not cover it. Staging folders hold nothing an administrator is normally denied: check the file with icacls and Get-Acl, and who owns it.'
    'could not be listed by an administrator -- archives there were NOT checked' = 'A staging folder could not be listed even with administrator rights, so archives in it were not examined and the all-clear does not cover it. A folder an administrator cannot open is itself unusual: check its permissions (icacls <folder>) and who owns it.'
    'is queued to UPLOAD a file off this machine' = 'A Background Intelligent Transfer Service job is set up to send a file FROM this machine to a web address. BITS is a Windows service, so the transfer continues after you log off, survives restarts and does not look like a program of its own on the network. The lines beneath the finding name the file that would leave and the collector it would go to. Some management software does this on purpose -- a ConfigMgr management point receives client uploads this way, and diagnostics tools ship a .cab the same way -- so the owner account and the collector are what tell that apart from an intrusion: a collector that belongs to your company, named rather than a bare IP address, with a file that is diagnostics rather than your own documents. If the finding is CRITICAL, it is because the collector is a bare public IP address with no name behind it, or because the file is one of yours: your own documents, desktop, downloads or OneDrive folder, a browser profile with its saved passwords, a mail store, a password database or a private key, a copy of a registry hive from Windows'' own config folder, or something read out of a volume shadow copy. A certificate file is named rather than treated as a key, because a .pem is as often a public certificate as a private one. In that case treat it as data theft in progress: do not resume or delete the job before noting its details, remove it with Remove-BitsTransfer once they are recorded, and assume whatever the file holds is already gone.'
    'is EXCLUDED from Defender' = 'A program has been excluded from Defender''s rule against reading LSASS memory, so it can read the credentials in LSASS and leave no record at all. Microsoft documents that this rule ignores ordinary antivirus exclusions and honours only its own, so an exclusion here was set deliberately for this rule. If you or your IT department did not add it, treat it as someone preparing to steal credentials: remove the exclusion and look at what that program is.'
    'Silent-process-exit monitoring is ENABLED' = 'Windows has been told to watch this program exit and act on it, which is what makes the dump settings beneath it apply. For LSASS, nothing in Windows configures this by itself: a person did, with a debugger, a dump tool, or by hand. If that person was not you, your IT department or an incident responder, treat it as preparation to capture the credentials in LSASS''s memory.'
    'is configured to have its memory DUMPED when it exits' = 'This program is set up so that Windows writes its memory to a file when it exits. For LSASS that file holds the credentials of everyone signed in, and anyone who can read the file can use them. The line names the folder it would be written to. Remove the setting once whoever asked for it no longer needs it; until then every restart can leave another copy of the credentials on disk.'
    'Error Reporting is configured to write a dump of' = 'Windows Error Reporting has been set up to write a memory dump of this program specifically. For LSASS that file holds the credentials of everyone signed in. A support engineer may ask for this to diagnose a crash; nothing in Windows sets it for LSASS on its own.'
    'A memory dump of' = 'A file holding a program''s memory is on disk. For LSASS that file holds the credentials of everyone who signed in since the last restart, in a form an attacker can use directly, and copying the file is all that is needed. If you did not create it: do not delete it (whoever investigates will want it), change the passwords used on this machine from a different, clean computer, and treat the account as compromised. The line gives the file''s path, size and the time it was written -- that time is when the credentials were taken.'
    'is a copy of LSASS' = 'A second process holding a copy of LSASS''s memory, made by process snapshotting or reflection: credential-dumping tools make one and read the copy instead of LSASS, so LSASS itself is never read. Windows does not copy LSASS on a healthy machine; an administrator''s own dump (ProcDump -r) does. Treat it as credential theft in progress unless you made the dump yourself: note the copy''s and its parent''s PIDs and start times beneath the finding, check Section 12 for the Event 4688 record, and change the passwords used on this machine from a different, clean one.'
    'is a copy of its parent' = 'A system process whose parent has its own name and image is a copy of it (process snapshotting or reflection). Windows Error Reporting copies a hung process this way while it reports on it, and so does code injection by forking, which runs the attacker''s code in the copy. Check whether WerFault.exe is running and the copy is gone on a second look; a copy that stays is the finding.'
    'lsass\.exe was copied at' = 'The Security log recorded lsass.exe created by lsass.exe itself (Event 4688): a copy of LSASS, the record credential-dumping tools leave when they read a copy instead of LSASS. Unless you made a dump of LSASS yourself at that time, treat it as credential theft: change the passwords used on this machine from a different, clean one, and look at what else ran around that time (Section 16 lists Event 4688).'
    'lsass\.exe was started at .* by ' = 'The Security log recorded the real lsass.exe started by something other than wininit.exe (Event 4688). Windows starts LSASS once, at boot, from wininit.exe: look at the process named as its starter.'
    'has the wrong parent:' ='Windows starts each system process from one parent (svchost.exe only from services.exe, lsass.exe and services.exe only from wininit.exe), so a different parent -- or a parent that is gone where the real one cannot exit -- means something else started it, even if the file sits in System32. Read the child: and parent: lines beneath the finding: a parent line that says the number now belongs to a later process means the real parent exited and its PID was reused. Known benign shapes: a process-isolated Windows container (its own tree on the host; check whether the parent chain leads to the container runtime), and a program run in a Sandboxie-Plus sandbox (the parent is SandboxieDcomLaunch.exe or SandboxieRpcSs.exe under the Sandboxie-Plus install directory).'
    'Windows runs one \S+' = 'Windows runs exactly one wininit.exe, services.exe, lsass.exe and LsaIso.exe, and one csrss.exe per session: a second one is an impostor even when its own parent looks right -- the shape of a renamed chain (a fake wininit starting a fake services starting an implant). The instance: lines show each copy''s parent, session, path and start time; the one with the odd path, parent or start time is the impostor.'
    'runs in session \d+ -- Windows runs' = 'wininit.exe, services.exe, lsass.exe and LsaIso.exe run only in session 0, and winlogon.exe never does: a copy in the wrong session was not started by Windows.'
    'WMI EventFilter|WMI permanent EventFilter|EventFilter subscriptions present' = 'Non-default WMI permanent subscription. Survives reboots without an EXE on disk -- stealthy, common in APT toolkits (APT29, FIN8).'
    'ActiveScript.*Consumer' = 'WMI ActiveScript consumer hosts an inline VBScript/JScript payload. Even stealthier than CommandLineEventConsumer.'
    'named-pipe check NOT performed' = 'The named pipes could not be listed (or came back empty), so a C2 framework''s default pipe would go unseen. This is missing coverage, not a finding; re-run elevated and check that nothing interferes with listing \\.\pipe\.'
    'Cobalt Strike named pipes detected|Possible Cobalt Strike pipes detected|Cobalt Strike default named pipes present' = 'Active Cobalt Strike C2 beacon. Treat as live compromise -- isolate the host immediately.'
    'Possible next-gen C2 named pipes detected|Sliver|Brute Ratel|Havoc' = 'Next-gen post-exploitation C2 framework named pipe detected. Treat as live compromise.'
    'Suspicious process paths|Suspicious paths' = 'Process running from \Temp\, \AppData\, \Downloads\, \Public\, or \Recycle -- attacker-favored staging directory.'
    'IFEO Debugger hijack' = 'Image File Execution Options Debugger redirect = accessibility-binary hijack (T1546.008). SYSTEM shell on login screen via Shift x5.'
    'testsigning.*[Yy]es|Test.Signing.*[Ee]nabled' = 'testsigning=yes allows unsigned kernel driver loads. Often used by BYOVD (Bring Your Own Vulnerable Driver) adversaries.'
    'Service with attack-shaped content or a program or DLL in a staging folder' = 'A service -- something Windows starts with full rights, often before anyone signs in -- runs attack-shaped content (encoded or downloading PowerShell, a script fetched from the web), or a program or DLL from a staging folder (Temp, Downloads, Public, the recycle bin). No installer leaves that (T1543.003). Treat it as an intrusion: the line names the service, the command and when its key was written; do not start the service, and note those before changing anything.'
    'Machine environment value ''[^'']*'' \(.*\) holds a NUL character' = 'A machine environment variable holds a NUL character with text after it. Windows reads the value only up to the NUL, so the text after it is hidden from Windows but shown by any tool that prints the value whole. Nothing Windows writes looks like this: read the value named in Section 7 by hand (reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment").'
    'Service this check could not account for' = 'A service could not be traced to a line a clean Windows keeps, or to a validly signed program handed nothing but plain switches: it is unsigned, runs a script host or a Microsoft tool, is handed a file, an address or a value, sits in a folder a standard user can write to, or -- for a service inside svchost.exe or lsass.exe -- has that host load a DLL that is not one of Windows'' own. Ordinary software sometimes does this (a database told its data folder). The line names the service and the command; check that it belongs to software you installed.'
    'Service (check|evaluation) (NOT performed|produced no verdict)' = 'A service''s registry key, or the list of svchost groups, could not be read, or the check did not finish, so a service planted there would go unseen. Both are readable by an administrator on an ordinary PC, so a refusal is itself worth explaining: reg query the key the line names. This is missing coverage, not a pass.'
    'scheduled task\(s\) with actions in suspicious locations|Tasks with Actions in Suspicious' = 'A scheduled task launches a binary from \Temp\, \AppData\, \Downloads\, \Public\, or \ProgramData\update. Unsigned binaries here are a common persistence TTP (T1053.005); validly-signed per-user updaters (Brave/Zoom/Chrome) are downgraded to [INFO].'
    'IOC category matches found' = 'One or more Section 18 CTI sub-checks matched a known-bad indicator (process / pipe / service / file / DNS / LOLBin / registry / hash). Review the per-sub-check [WARNING]/[CRITICAL] lines in Section 18.'
    'Process IOC matches found above' = 'A running process''s name, PID or path holds an ioc_processes.txt entry (credential dumpers, tunnelling and exfiltration tools, ransomware names). The matching line is printed just above it in Section 18a. It is a substring match: confirm with Get-Process -Id <PID> | Format-List Path, Company and Get-AuthenticodeSignature on the path before acting.'
    'C2 domain IOC matches found in DNS cache' = 'The DNS client cache holds a name containing an ioc_domains.txt fragment, so something on this PC resolved it recently, or HOSTS lists it. The matching cache lines are printed above it in Section 18f. Several fragments are developer tunnels (ngrok.io, trycloudflare.com); ask who uses them before treating it as C2.'
    'Registry IOC match NOT performed in full' = 'Some keys on ioc_registry.txt could not be read, so a match in them would go unseen; the line names each one. This is missing coverage, not a pass. A key this account cannot read that the list names as attacker persistence is itself worth explaining: reg query it from an administrator prompt.'
    'IOC match NOT performed|LOLBin pattern match NOT performed|IOC sweep NOT performed' = 'A Section 18 match could not run: its list could not be read or holds no entries, or Windows would not list what it matches against (processes, pipes, services, scheduled tasks). This is a gap, not a clean result -- these checks used to print [OK] or [SKIPPED] and raise nothing. The line says which. For a list, check that the ThreatLists folder next to the report (or in the tool folder) holds it; for a listing, run the Command: line printed above it.'
    'LOLBin abuse patterns detected' = 'A running process command line holds an ioc_lolbins.txt pattern: a built-in Windows binary used the way attackers use it (download, decode, proxy execution). The matching command lines are printed above it in Section 18g; read each and ask whether you started it.'
    'Suspicious Run-key autorun in another account' = 'Another account on this PC has a Run or RunOnce entry with a strong backdoor shape (encoded or downloading PowerShell, a staging folder). It runs every time that person signs in, so it can watch or control their session. The line names the account and the entry; if neither of you put it there, treat it as a compromise of that account.'
    'Other accounts'' Run-key check NOT performed' = 'One or more accounts on this PC could not be read, so an autorun planted in them would go unseen. This is missing coverage, not a pass; the line names each account and why.'
    'IFEO Debugger-hijack check NOT performed' = 'The Image File Execution Options key could not be read, so a debugger planted to run instead of a program (the classic hijack) would go unseen. That key is readable on an ordinary PC; this is missing coverage, not a pass.'
    'Run or RunOnce command with attack-shaped content or a program in a staging folder' = 'A command Windows starts at sign-in, from a Run or RunOnce key, carries attack-shaped content (encoded or downloading PowerShell, a script fetched from the web) or runs a program from a staging folder (Temp, Downloads, Public, the recycle bin). No installer leaves that. Treat it as an intrusion: note the value and the file named beneath the line before changing anything, and expect it to have run already at every sign-in since the time on its when: line.'
    'Run or RunOnce command this check could not account for' = 'A command Windows starts at sign-in, from a Run or RunOnce key, could not be traced to a validly signed program handed nothing but plain switches: it is unsigned, runs a script host or a Microsoft tool, is handed a file, an address or a network path, or sits in a folder a standard user can write to. The line beneath names the program, its signer and what it is handed. A program you installed and recognise, from its own folder, is the common harmless cause; a script host, a staging folder or a file you do not recognise is the finding.'
    'Run-key (check|evaluation) (NOT performed|produced no verdict)' = 'A Run or RunOnce key of this account or of the machine could not be read, or the check did not finish, so a command started at sign-in from there would go unseen. Those keys are readable on an ordinary PC, so a refusal is itself worth explaining: reg query the key the line names. This is missing coverage, not a pass.'
    'IFEO Debugger value - another program runs in place' = 'An Image File Execution Options Debugger value makes Windows run another program whenever the named one starts. Developers set it on purpose to debug; nothing else needs it. Read the target and the debugger on the line: a debugger you did not set, or one in a staging folder, is the hijack.'
    'IFEO evaluation (NOT performed|produced no verdict)' = 'The Image File Execution Options key could not be read in full, or the check did not finish, so a debugger planted to run instead of a program would go unseen. This is missing coverage, not a pass.'
    'Suspicious registry IOCs found' = 'A registry value matched the ioc_registry.txt threat list (persistence Run keys, COM hijack, defense-evasion toggles). Cross-check the listed key against the IOC source and recent changes.'
    'Service IOC matches found' = 'A service name or display name holds an ioc_services.txt entry (remote-execution services such as PSEXESVC, look-alikes of real Windows services, BYOVD driver services). The matching services are listed above it in Section 18c with their binary path. It is a substring match, and PsExec leaves PSEXESVC behind after legitimate admin use: check the binary path and its signature before acting.'
    'Named pipe IOC matches found' = 'A named pipe holds an ioc_named_pipes.txt pattern, the default pipe names of C2 frameworks (Cobalt Strike postex_/msagent_/status_, Sliver, Metasploit). The pipes are listed above it in Section 18b. Find the owning process: Get-ChildItem \\.\pipe\ shows the names; a Sysinternals handle search names the process holding one.'
    'Scheduled task IOC matches found' = 'A scheduled task''s path or action holds an ioc_scheduled_tasks.txt entry (persistence tasks named after Windows or vendor updaters). The matching tasks and their full actions are listed above it in Section 18e. Read the action: Get-ScheduledTask -TaskPath <path> -TaskName <name> | Select-Object -ExpandProperty Actions.'
    'Known malware staging files found' = 'A file on disk matched an ioc_file_paths.txt entry (attacker staging location). VERIFY each path before acting: overly-broad path IOCs (e.g. a browser Cookies file, \Downloads\*.iso, \Startup\*.lnk) can match ubiquitous legitimate files and produce false positives -- prune such entries from ioc_file_paths.txt or upstream.'
    'Non-standard entries found in HOSTS' = 'The HOSTS file has entries beyond localhost. Malware uses HOSTS to blackhole security/AV update domains or redirect traffic (DNS hijacking). Review each non-localhost line.'
    'BYOVD'                = 'Known vulnerable driver present on disk. Attackers load these to disable EDR from kernel mode. Read the kernel: line first -- LOADED means it is in the kernel now; on disk only with no install event fits a tool such as Process Explorer having extracted it. Look the full sha256 up at loldrivers.io; the install: line gives the timeline.'
    'Security event log was cleared at .* before this PC took its current name' = 'The clear record names a different computer than this one and predates Windows'' install date here: it was written before this PC took its current name, as when a Windows image is prepared (every log cleared at once) and then renamed on first boot. If this PC was ever called that other name while you were using it, the clear happened in its own life: treat it as a compromise. If you built this image, or got it from a source you trust, that is the explanation. If not, treat it as a compromise: whatever happened before the clear is gone.'
    'System event log was cleared at .* often benign' = 'Windows clears the System log itself after some updates, driver installs and disk cleanup, so this alone is often benign. The Security log 1102 is the cover-up signal, and Section 16 grades it on its own line.'
    'Event log ''[^'']+'' was cleared at' = 'A specific event log was cleared. A security tool''s own log (Sysmon, PowerShell) is where an intruder''s actions were recorded, and clearing it is how they are hidden. The Event 104 record names the account that cleared it.'
    'Security event log was CLEARED|System event log was CLEARED' = 'Event log clearing (1102/104) is a textbook anti-forensics move. Treat as evidence of recent attacker activity.'
    'COM CLSID overrides|COM Object Hijacking' = 'HKCU CLSID InprocServer32 overrides are a T1546.015 persistence technique. Often paired with DLL search-order hijacking.'
    'VT \d+/\d+ engines flagged' = 'VirusTotal engines flagged this file (the count is in the line). Look the SHA-256 up yourself before acting: one or two engines on a rare program is often a false positive, many engines is not.'
    'PendingFileRenameOperations' = 'Files are queued to be renamed or deleted at the next restart; the operations are listed beneath this finding. A legitimate installer or the Defender platform update mid-flow is the usual cause; malware completing an install is the other. Read the paths. The [INFO] line beneath says whether the flag was written before or after the last boot: before means it survived a restart (re-created, or never processed because Fast Startup "Shut down" does not run the queue -- use Restart).'
    'Windows Update requires a reboot|Component Based Servicing has a reboot queued' = 'Windows Update or servicing is waiting for a restart. Run the audit after a Restart (not Shut down) for a complete picture; the [INFO] line beneath says whether the flag predates the last boot.'
    'AppInit_DLLs (is )?set' = 'AppInit_DLLs causes a DLL to be injected into every GUI process. Legacy persistence technique; should be empty on modern Windows.'
    'Sticky Keys'          = 'Sticky Keys shortcut at the login screen is a remote unauthenticated trigger for sethc.exe (which attackers commonly hijack to launch cmd.exe as SYSTEM).'
    'Process-creation command-line logging is DISABLED' = 'Event 4688 records that a process started; without ProcessCreationIncludeCmdLine_Enabled it omits the command line, which is where an encoded PowerShell payload, a LOLBin argument or a download URL lives. Turning it on records arguments that can include secrets typed on a command line, so the log needs the same protection as the Security log.'
    'PS Script Block Logging NOT enabled' = 'Event 4104 is the record of what PowerShell actually ran. Without it a fileless or in-memory attack leaves nothing to read afterwards. The stage-1 remediation script sets EnableScriptBlockLogging=1; nothing else changes.'
    'account\(s\) are HIDDEN from the sign-in screen' = 'SpecialAccounts\UserList hides an account from the sign-in screen and from Settings. Covert access is the attacker shape; some sandboxes and service products hide their own accounts the same way. The line names the accounts: one you did not create, or whose name you do not recognise, is the finding -- check its group membership and last logon in Section 2.'
    'Key ASR rule not in Block mode' = 'Attack Surface Reduction rules stop the Office-macro, script and ransomware tradecraft Defender sees most. Stage 1 of the remediation puts the five key rules in Audit mode (logs, blocks nothing); review Event 1122 for a few days, then stage 2 switches them to Block.'
    'New root certificate'  = 'A new root CA cert was installed in the last 90 days. DPRK Ruby Sleet drops fake roots to MITM TLS-secured channels.'
    'KrbRelayUp|Kerberos RC4' = 'Kerberos misconfig that enables relay / ticket-forging attacks (Forest Blizzard / NTLM relay).'
    'AutoRun.*Default|NoDriveTypeAutoRun'  = 'AutoRun for removable media is not restricted to the safe default. USB worms (Lazarus DTrack, older banking trojans) abuse this.'
    'BitLocker.*[Dd]isabled|BitLocker.*OFF' = 'Disk encryption is off. Lost / stolen device exposes all data, and offline attacks against the OS are trivial.'
    '[Ss]ecure ?Boot.*[Dd]isabled|SecureBoot.*OFF' = 'Secure Boot is disabled. Bootkits and pre-OS rootkits can persist below Windows defenses.'
    'RDP enabled WITHOUT NLA|Network Level Authentication.*disabled' = 'RDP without NLA exposes the pre-auth attack surface to network-reachable adversaries (BlueKeep family).'
    'Defender (real-time protection|antivirus) is OFF|DisableRealtimeMonitoring is SET|Defender antimalware service is not enabled' = 'Microsoft Defender is not protecting this machine in real time and no other antivirus reported control of it: files are not scanned as they are written or run. If a third-party product is installed, Section 9 would say Defender is in passive mode instead. Otherwise re-enable it (Set-MpPreference -DisableRealtimeMonitoring $false) and find what turned it off -- malware disables real-time protection first.'
    'Tamper Protection is OFF' = 'Tamper Protection stops an attacker who gains admin from silently switching Defender and its logging off. Turn it on in Windows Security > Virus & threat protection settings; it is not scriptable by design.'
    'Defender signatures are \d+ day' = 'Defender definitions are stale, so recent malware families are not recognised. Run Update-MpSignature or check why Windows Update is not delivering them (Section 1 shows the last update run).'
    'Disable(BehaviorMonitoring|BlockAtFirstSeen|IOAVProtection|ScriptScanning) is set|Defender (antispyware|on-access) protection is off' = 'A Defender protection layer is switched off by policy: behaviour monitoring, cloud first-sight blocking, download scanning, script scanning, on-access or antispyware protection. Each is a documented defence-evasion step (T1562.001); re-enable it with Set-MpPreference and find who set it.'
    'Defender.*[Dd]isabled|RealTimeProtection.*[Ff]alse|MpPreference.*[Dd]isabled' = 'Microsoft Defender real-time protection is off. Hosts running without AV/EDR are far more likely to be compromised.'
    'PSReadLine .* history|ConsoleHost_history' = 'PowerShell command history file is readable. Often contains plaintext credentials accidentally typed into scripts.'
    'WinRM RUNNING' = 'WinRM is listening. Combined with low-priv credentials, enables lateral movement via PSRemoting and PowerShell over WinRM.'
    'sshd.*[Rr]unning|OpenSSH Server.*RUNNING' = 'OpenSSH Server is running on Windows. Verify authorized_keys lists are legit; check sshd_config for password-auth and root-login policy.'
    'cert-(invalid|expired|revoked)' = 'Authenticode signing cert failed validation. Stolen-cert malware (3CX, CCleaner) is the canonical scenario.'
    'unsigned bad-path|trusted-signer bad-path|unexpected-signer bad-path' = 'Service binary in an adversary-favored path (\Temp\, \AppData\, \Downloads\, \Public\). Investigate service install timestamp + parent process.'
    # Section 17 baseline diff. The reason in parentheses on the line says why
    # the change was or was not forgiven; the was/now lines beneath a CHANGED
    # item are the evidence.
    'NEW listening port since baseline' = 'A process accepts connections that was not listening when the baseline was saved. Read the owner and bind address after the arrow: a loopback-only bind (127.0.0.1 / ::1) is unreachable from the network; a bind to 0.0.0.0 or :: by a process you do not recognise is how an implant takes calls. Section 3 lists the connection.'
    'NEW (local administrator|root CA certificate) since baseline' = 'A new local administrator or root CA is never routine: one is a takeover, the other is how TLS interception is installed. Remove it unless you added it yourself.'
    'NEW (service|scheduled task|kernel driver|autorun/persistence value) since baseline' = 'Something registered to run since the baseline was saved. The reason in parentheses says why it was not forgiven (unsigned, staging path, suspicious argument, a COM-handler task outside the Windows paths). A validly signed install you recognise is noise; an unsigned binary, a staging path or a suspicious argument is persistence matching no signature.'
    'CHANGED (service|scheduled task|kernel driver|autorun/persistence value) since baseline' = 'A registered item points somewhere else than when the baseline was saved. Compare the was/now lines beneath it: a path that differs only in a version segment, with the new binary validly signed, is an update; a new directory, a new signer, an unsigned binary, a changed start mode or a changed argument is a replaced binary or a repointed command.'
    'CHANGED listening port since baseline' = 'A listener changed owner or moved from loopback to a network-reachable address. Read was/now: the same port now bound to 0.0.0.0 or :: is reachable from outside; a new owner outside the system RPC processes is a process taking over a port.'
    # Last on purpose: the table is ordered and the first match wins, so a
    # check's own 'produced no verdict' note above must be reached first.
    'produced no verdict -- NOT performed' = 'A helper script ran but did not hand back a verdict, so this check was not performed. This is missing coverage, not a pass; a security product blocking the helper is one cause.'
}

function Get-WhyMatters {
    param([string]$Line)
    foreach ($pat in $whyTable.Keys) {
        if ($Line -match $pat) { return $whyTable[$pat] }
    }
    return $null
}

# Walk the report and collect findings with their parent section context.
# Track BOTH the most recent main section header (`[N/18] TITLE` inside a
# `=====` box) and the most recent sub-section header (`--- Title ---`).
# Findings are tagged with `MainSection > SubSection` so the analyst sees
# both levels of context in the summary.
$currentMain = '(pre-section)'
$currentSub = $null
$findings = New-Object System.Collections.Generic.List[object]
$skipped = 0
for ($li = 0; $li -lt $lines.Count; $li++) {
    $L = $lines[$li]
    # Main section: a bracketed [N/18] or [INIT N/14] inside a ===== box
    if ($L -match '^\s*\[(\d+/18|INIT \d+/14)\]\s+(.+?)\s*$') {
        $currentMain = "[$($matches[1])] $($matches[2])"
        $currentSub = $null  # reset sub when entering a new main section
        continue
    }
    # Sub-section: --- Title ---
    if ($L -match '^---\s(.+?)\s---\s*$') {
        $currentSub = $matches[1]
        continue
    }
    if ($L -match '^\s*\[SKIPPED\]') {
        $skipped++
        continue
    }
    if ($L -match '^\s*\[(CRITICAL|WARNING)\]') {
        $sev = $matches[1]
        $sect = if ($currentSub) { "$currentMain > $currentSub" } else { $currentMain }
        # When the finding line ends in ':' it promises a list of the matched
        # items (tasks, registry hits, services, etc.). Capture up to 6 of the
        # immediately-following non-blank lines so the TOP FINDINGS summary
        # shows WHICH items matched, not just a dangling header. Stop at a
        # blank line, a divider, a Command: echo, or the next finding/section.
        $detail = New-Object System.Collections.Generic.List[string]
        if ($L.TrimEnd().EndsWith(':')) {
            for ($dj = $li + 1; $dj -lt $lines.Count -and $detail.Count -lt 6; $dj++) {
                $dl = $lines[$dj]
                if ($dl.Trim() -eq '') { break }
                if ($dl -match '^\s*\[(CRITICAL|WARNING|OK|INFO|SKIPPED)\]') { break }
                if ($dl -match '^={3,}') { break }
                if ($dl -match '^---\s.+\s---\s*$') { break }
                if ($dl -match '^\s*\[(\d+/18|INIT \d+/14)\]') { break }
                if ($dl -match '^\s*Command:') { break }
                $detail.Add($dl.TrimEnd())
            }
        }
        $findings.Add([pscustomobject]@{
            Severity = $sev
            Section  = $sect
            Line     = $L.Trim()
            Why      = (Get-WhyMatters -Line $L)
            Detail   = @($detail.ToArray())
        }) | Out-Null
    }
}

# Build TOP FINDINGS block (always emitted, even for clean reports)
$block = New-Object System.Collections.Generic.List[string]
$block.Add('====================================================================')

if ($findings.Count -eq 0) {
    $block.Add(' TOP FINDINGS: CLEAN')
    $block.Add('====================================================================')
    $block.Add('')
    $block.Add(' No CRITICAL or WARNING findings detected.')
    $block.Add(' No issues surfaced by the checks that ran. This is NOT a statement that the')
    $block.Add(' system is clean -- see READ THIS FIRST above. Recommendation: re-run monthly.')
    $block.Add('')
    $block.Add('====================================================================')
    $block.Add('')
} else {
    $block.Add(' TOP FINDINGS (highest severity first) -- review these first')
    $block.Add('====================================================================')
    $block.Add('')
    $sevOrder = @{ 'CRITICAL' = 0; 'WARNING' = 1 }
    $top = $findings | Sort-Object { $sevOrder[$_.Severity] } | Select-Object -First $MaxFindings
    $rank = 0
    $fallbackWhy = 'No specific analyst note mapped for this finding. Consult the full section body below for context.'
    foreach ($f in $top) {
        $rank++
        # Default truncation cap of 220 chars to keep the summary block scannable.
        # Skip truncation entirely for findings that contain a backslash -- these
        # are Windows file paths or registry paths, and cutting them mid-string
        # destroys the most actionable information the analyst needs (the exact
        # path to the artifact). HTML rendering wraps long lines via the
        # word-break CSS on `pre` and the severity divs, so a long path stays
        # visible without horizontal scrolling.
        $shortLine = $f.Line
        $hasPath = ($shortLine -match '\\')
        if (-not $hasPath -and $shortLine.Length -gt 220) {
            $shortLine = $shortLine.Substring(0,217) + '...'
        }
        $block.Add(" $rank. [$($f.Severity)] Section: $($f.Section)")
        $block.Add("    Finding: $shortLine")
        # Detail lines (the actual matched items) for list-style findings, so
        # the analyst sees WHICH tasks/keys/services matched without scrolling
        # to the full section body.
        if ($f.Detail -and @($f.Detail).Count -gt 0) {
            foreach ($d in @($f.Detail)) {
                $dd = $d.Trim()
                if ($dd -eq '') { continue }
                if ($dd.Length -gt 110) { $dd = $dd.Substring(0,107) + '...' }
                $block.Add("      - $dd")
            }
        }
        # Why-It-Matters text. Use the mapped explanation when present, otherwise
        # emit a generic fallback so the analyst is never left wondering whether
        # the absence of a note means "low severity" or "unmapped pattern".
        $why = if ($f.Why) { $f.Why } else { $fallbackWhy }
        $wrapped = New-Object System.Collections.Generic.List[string]
        while ($why.Length -gt 75) {
            $split = $why.LastIndexOf(' ', 75)
            if ($split -lt 1) { $split = 75 }
            $wrapped.Add($why.Substring(0, $split))
            $why = $why.Substring($split).TrimStart()
        }
        if ($why.Length -gt 0) { $wrapped.Add($why) }
        $first = $true
        foreach ($w in $wrapped) {
            if ($first) { $block.Add("    Why it matters: $w"); $first = $false }
            else        { $block.Add("                    $w") }
        }
        $block.Add('')
    }
    if ($findings.Count -gt $MaxFindings) {
        $block.Add(" ...$($findings.Count - $MaxFindings) more finding(s) below. Full detail in the per-section body.")
        $block.Add('')
    }
    $block.Add('====================================================================')
    $block.Add('')
}

# Coverage transparency: checks that could not run announce themselves with
# [SKIPPED] lines. Surface the count here so a "CLEAN" verdict is never read
# as full coverage when parts of the audit silently could not execute.
if ($skipped -gt 0) {
    $block.Add(" COVERAGE NOTE: $skipped check(s) reported [SKIPPED] and were NOT performed.")
    $block.Add(' The verdict above covers only the checks that ran. Search the report')
    $block.Add(' for [SKIPPED] to see which checks were missed and why.')
    $block.Add('')
    $block.Add('====================================================================')
    $block.Add('')
}

# Find insertion point: right before the [1/18] section header.
$prependIndex = 0
for ($i = 0; $i -lt $lines.Count; $i++) {
    if ($lines[$i] -match '^={5,}\s*$' -and $i + 1 -lt $lines.Count -and $lines[$i + 1] -match '^\s*\[1/18\]') {
        $prependIndex = $i
        break
    }
}

if ($prependIndex -eq 0) {
    # Fallback: append at the END if we can't find Section 1
    $newReport = New-Object System.Collections.Generic.List[string]
    foreach ($l in $lines) { $newReport.Add($l) }
    $newReport.Add('')
    foreach ($l in $block) { $newReport.Add($l) }
} else {
    $newReport = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $prependIndex; $i++) { $newReport.Add($lines[$i]) }
    foreach ($l in $block) { $newReport.Add($l) }
    for ($i = $prependIndex; $i -lt $lines.Count; $i++) { $newReport.Add($lines[$i]) }
}

# Write with preserved line endings (CRLF on Windows-generated reports).
$bytes = [System.Text.Encoding]::UTF8.GetBytes(($newReport -join $nl) + $nl)
[System.IO.File]::WriteAllBytes($Report, $bytes)
