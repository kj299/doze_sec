# doze_sec

Windows 10/11 security forensic audit tool with SENTINEL-X CTI integration.

**Version 7.3** | 18-section audit | 95 MITRE ATT&CK techniques detected | 10 IOC categories

Detection-and-response aid, not real-time protection — see [THREAT_MODEL.md](THREAT_MODEL.md) for exactly what is and is not covered.

## What It Does

Standalone batch script that audits a Windows workstation for nation-state TTPs, ransomware indicators, credential theft artifacts, persistence mechanisms, and misconfigurations. Produces a timestamped text report, a navigable HTML report with color-coded findings, and a color-coded terminal summary.

## Scripts

| Script | Requires Admin | Description |
|--------|:-:|-------------|
| `doze_sec.bat` | Yes | Full 18-section audit with all checks |
| `doze_sec_noAdmin.bat` | No | Adaptive audit. Admin-only checks marked `[DEFERRED]`. Run without elevation it needs the `-noAdmin` switch; without it the script stops with exit code 1 |

## Quick Start

> **Run it from the extracted release folder.** `doze_sec.bat` resolves its
> helpers and data by path *relative to itself* — it needs the `tools\`
> folder and (for Section 18) the `ThreatLists\` folder sitting next to it,
> exactly as they ship in the release archive. Extract the whole archive and
> run the `.bat` in place (`cd /d C:\path\to\doze_sec` first, or launch it
> from its own folder). Copying **only** the `.bat` somewhere else — or into
> `C:\Windows\System32` — breaks helper discovery and the audit aborts with
> exit code 1. You do not need to install anything or set any paths; the
> layout in the archive is the only requirement.

```
:: Full audit (right-click > Run as administrator)
doze_sec.bat

:: Non-admin audit
doze_sec_noAdmin.bat -noAdmin

:: Skip restore point + skip GitHub update
doze_sec.bat -nosrp -sdu

:: Refresh threat intel before audit
doze_sec.bat -updateTTP

:: Include VirusTotal lookups for priority files (requires ~/.vt_token)
doze_sec.bat -vt

:: All options
doze_sec.bat -help
```

## Switches

| Switch | Script | Description |
|--------|--------|-------------|
| `-dev` | Both | Bypass unsupported OS check (Server, Win8.1, unknown builds) |
| `-resume` | Both | Skip pre-flight steps 8-14 (used by RunOnce after reboot). One audit runs at a time: an audit started while another is running -- the resume entry firing mid-run, or a second one started by hand -- prints that it stands down and exits 1 without writing a report, because two audits share the temp folder and the output folder and would overwrite each other's results. A lock left by a crash or a reboot never blocks; one left by an audit interrupted in a Command Prompt that is still open blocks only from another window, and the message says to close that window or delete the named lock file |
| `-sdu` | Both | Skip threat intel list update from GitHub |
| `-nosrp` | Both | Skip System Restore Point creation |
| `-noAdmin` | noAdmin only | Run without elevation; defers admin-only checks |
| `-baseline` | Both | Capture/refresh a **baseline snapshot** of security-relevant state (drivers, services, scheduled tasks, autoruns, listening ports, local admins, root CAs). Once a baseline exists, every later run reports what is NEW, CHANGED or REMOVED — the strongest signal available against a targeted implant that matches no known signature. Capture it as early as possible: **a baseline taken on an already-compromised PC records the implant as normal** |
| `-noBaseline` | Both | Skip baseline capture and differential analysis |
| `-updateTTP` | Admin only | Refresh ThreatLists/ via SENTINEL-X CTI skill (requires Claude Code CLI) |
| `-resetTTP` | Admin only | Restore the runtime ThreatLists (`C:\SecurityAudit`) to the pristine shipped baseline before the audit, so a prior `-updateTTP` pull cannot leave stale indicators behind. Combine with `-updateTTP` for a clean slate then a fresh pull |
| `-importTTP <file>` | Admin only | Merge TTP rows from a pipe-delimited file (offline alternative to `-updateTTP`; no Claude CLI needed) |
| `-vt` | Both | Section 18j+18l: query VirusTotal for SHA256 of priority files + remote IP reputation. Requires `~/.vt_token` |
| `-dnsprobe` | Both | Section 3: active DNS integrity probe. Resolves a fixed list of **legitimate** update/security domains and flags DNS/HOSTS blackholing (T1562.001). Never resolves attacker/C2 domains. Off by default |
| `-noVtSelf` | Both | Skip the automatic pre-flight VT integrity check on script-critical binaries (default: runs whenever `~/.vt_token` exists and network is up) |
| `-ctiSkill <file>` | Admin only | Per-run override for the SENTINEL-X CTI skill file used by `-updateTTP` (1.2.0+: `standalone\cyber-threat-intel-prompt.md`; pre-1.2.0: `cyber_threat_skill.yaml`). Beats `DOZESEC_CTI_SKILL` env var and auto-discovery |
| `-noConsoleLog` | Both | Skip console-output capture (default ON). Without this switch, stdout+stderr are tee'd to `AuditConsole_<TS>.log` in the output folder (`C:\SecurityAudit\`, or `%USERPROFILE%\SecurityAudit\` with `-noAdmin`) so crashes leave a debuggable trace |
| `-readSignedOut` | Both | Section 5: also read the Run keys of accounts that are not signed in, from a copy of their registry taken from a Volume Shadow Copy (elevated only; refused with `-readonly`). **Warning:** if shadow-copy storage is full, Windows deletes the oldest restore point to make room, and on a work PC security software or IT may raise an intrusion alert (`esentutl /vss` is also how attackers copy locked files). Off by default |
| `-readonly` | Both | Inspect only: changes nothing on this machine outside the output folder and the temp folder, and makes no network connections. Skips the RunOnce resume key, the F8 boot-menu change, the restore point and the update checks; refuses `-vt`, `-dnsprobe`, `-updateTTP` and `-importTTP`. Used by `tests\field_test.ps1` for false-positive hunting on a real machine |
| `-selftest` | Both | Test-harness mode: writes every output under `C:\SecurityAudit\selftest\` (or `%USERPROFILE%\SecurityAudit\selftest\`) and stamps the report `*** TEST RUN -- every finding below was planted ***`, so a report of planted findings can never be mistaken for, or auto-diffed against, a real audit. Used by `tests\detection_selftest.ps1`; not for real audits |
| `-help` | Both | Show usage guide with section descriptions (`--help` and `/?` also work) |

## Output Files

Every run produces (timestamped, so multiple runs don't clobber each other):

| Path | Always | Description |
|------|:-:|-------------|
| `C:\SecurityAudit\SecurityReport_<TS>.txt` | yes | Text report (everything `>>`-redirected during the audit) |
| `C:\SecurityAudit\SecurityReport_<TS>.html` | yes | HTML report (color-coded, generated at end) |
| `C:\SecurityAudit\AuditConsole_<TS>.log` | yes (unless `-noConsoleLog`) | Full stdout+stderr console capture — primary debug source if the script crashes mid-run |
| `C:\SecurityAudit\ChangeLog_<TS>.txt` | yes | Auto-applied configuration changes |
| `C:\SecurityAudit\Undo_<TS>.bat` | yes | Rollback commands for the ChangeLog |
| `C:\SecurityAudit\Remediation_<TS>.ps1` | when findings exist | Stage 1 - the safe, reversible fixes (user must review + flip the gate) |
| `C:\SecurityAudit\Remediation_<TS>_enforce.ps1` | when stage-2 fixes exist | Stage 2 - changes worth observing in audit mode first (e.g. ASR Block). Run stage 1, leave it a few days, review what audit mode logged, then this |
| `C:\SecurityAudit\Remediation_<TS>_undo.ps1` | when findings exist | The reversals. Every fix in the two scripts above states its undo, and this collects them |
| `C:\SecurityAudit\SecurityReport_<TS>.ledger` | when findings exist | **The findings ledger** - `SEVERITY\|SECTION\|CODE\|MESSAGE`, one line per raised finding. Every verdict the tool produces derives from it: the per-section `CLEAN`/`ISSUES FOUND` lines, `FINDINGS COUNTED`, the summary header, the exit code, and which remediation commands are queued. If the report and the summary ever disagree, this file is the arbiter |
| `C:\SecurityAudit\SecurityReport_<TS>.txt.sha256` | yes | Tamper-evidence digest of the text and HTML reports. Record it somewhere off this device; verify later with `Get-FileHash <file> -Algorithm SHA256` |
| `C:\SecurityAudit\baseline.snapshot` | with `-baseline` | Saved system state; the next run compares against it automatically (skip with `-noBaseline`) |
| `C:\SecurityAudit\selftest\` | detection harness only | Quarantine for harness runs. A report of planted findings must never be mistaken for a real audit, so it never lands beside one |
| `C:\SecurityAudit\SmartData\` | yes | SMART disk-health snapshots |
| `C:\SecurityAudit\EventExports\` | yes | Windows event log exports |
| `C:\SecurityAudit\ThreatLists\` | yes | Local IOC lists + CTI manifest |
| `%TEMP%\dz_audit_running.lock`, and the same name in the output folder | while an audit runs | The run locks: one audit at a time. They name the cmd running the audit and are removed when it ends; one left behind by a reboot or crash is replaced by the next audit, which says so in its report |

`C:\SecurityAudit` can be written only by administrators (and Windows itself), and read only by them and by the account that ran the audit: `tools\outdir_guard.ps1` creates it that way. A folder an earlier version made was writable by every account on the PC; the first run renames it to `C:\SecurityAudit_open_<date>_<time>` (your earlier reports stay in it, nothing is deleted), starts a new folder, and says so once in the report. Leave the file `dz_outdir_made.txt` in the new folder: it is how the next run knows the folder is its own. If you elevate with another account's password, open the reports from an elevated window.

All artifacts from a single run share the same `<TS>`, so they group naturally when sorted by name.

## Audit Sections

### Pre-Flight (INIT 1-14)

Temp path check, admin detection, OS version, OS compatibility, Safe Mode, log directory creation, resume detection, RunOnce key, network connectivity, self-update, F8 boot menu, System Restore Point, disk config, SMART health.

### Security Audit (1-18)

"Partial" means the section runs on a standard-user token and grades what that token can read; the checks that need administrator print `[DEFERRED - ADMIN REQUIRED]` and are counted.

| # | Section | Admin Required | Key Detections |
|---|---------|:-:|----------------|
| 1 | System identity and patch level | No | Unpatched OS, CVE exposure |
| 2 | User accounts and privilege audit | No | Rogue accounts, SID anomalies |
| 3 | Network configuration and connections | Partial | C2 callbacks, DNS anomalies, open shares; web proxy in effect for any signed-in account and the machine-wide WinHTTP proxy (T1090) |
| 4 | Running processes | Partial | LOLBins, RMM tools, suspicious paths, system-process names outside their directory or started by the wrong parent (T1036), a system process that is a copy of its parent (an LSASS copy: T1003.001), loaded-module inspection (DLLs inside running processes: staging-path, unsigned, non-Microsoft in core security processes — T1055/T1574) |
| 5 | Startup and persistence | Partial | Run keys (this account's, the machine's, and every other signed-in account's), Startup folders, Winlogon, IFEO debuggers, AppInit/AppCert DLLs, logon/unlock vectors (Notify, Credential Providers, Network Provider DLLs), netsh helpers, print processors and port monitors, BITS jobs (including one queued to upload a file off the machine, T1048, and what BITS recorded about transfers that already finished), PowerShell profiles, time providers |
| 6 | Scheduled tasks | No | Malicious tasks, action-path detection (PS CSV, Task-To-Run column only) |
| 7 | Windows services | Partial | Every Win32 service's ImagePath through the shared command-line judgement (`boot_activesetup_check -Part Service`, T1543.003): what runs AND what it is handed, default-deny -- `[OK]` only for a line measured on a clean Windows, another vendor's signed program `[INFO]` only with plain switches, everything else named; a service inside `svchost.exe` or `lsass.exe` graded by the ServiceDll that host loads (`[OK]` only for a measured Windows DLL; an undefined svchost group, or one that does not list the service, is named); a program in a staging folder is CRITICAL, an unsigned one, a certificate past its end with no timestamp, or a program that could not be read is a WARNING; a network path is named, never opened; each service's failure command (`FailureCommand`, run as the service's account when a "run a program" recovery action fires) graded by the same judgement -- in full when a failure action runs it, capped at WARNING when none does, Windows' own measured unarmed texts `[OK]`; kernel drivers are left to Section 18's driver audit; unusual accounts; unquoted service paths read from each service's registry ImagePath and graded by exploitability (a file already where Windows looks first is CRITICAL, a folder a non-administrator can write is a WARNING, an admin-only folder is INFO) | MSIX/AppX packages under `C:\Program Files\WindowsApps\` are catalog-signed, so the inner binary reads as unsigned; the package's own `SignatureKind` is consulted instead (see "Catalog signing: what is covered" below)
| 8 | Firewall configuration | Partial | A disabled profile (the effective state, Group Policy included) or the firewall service not running; inbound and outbound rules are listed, not graded, and listing them needs administrator |
| 9 | Defender and AV status | Partial | Disabled Defender, exclusions, tamper; Defender's own detection history (a detection it did not remove is CRITICAL, one it removed a WARNING); ASR rules audit (per-rule mode + key-rule warnings); endpoint telemetry inventory (third-party EDR agents and Sysmon — an agent **installed but not running** is flagged, absence is reported as context) |
| 10 | SMB, RDP, remote access | Partial | SMBv1, NLA bypass, open RDP, WinRM running, OpenSSH Server (listed here, graded in Section 18), covert-monitoring check (accounts hidden from the sign-in screen, silent RDP shadowing, camera/mic/location consent inventory, consumer monitoring/spouseware products) |
| 11 | PowerShell security | Partial | Unrestricted execution, logging gaps, the PowerShell v2 engine (the AMSI downgrade path) |
| 12 | Credential and LSASS protection | Partial | PPL disabled, WDigest, the NTLM level (LmCompatibilityLevel), Credential Guard, a copy of LSASS in the Security log (Event 4688: lsass.exe created by lsass.exe, the record credential-dumping tools leave; needs process-creation auditing), programs Defender caught reading LSASS memory (its ASR events 1121/1122, and any program excluded from that rule), and the settings that would write LSASS's memory to a file (silent process exit, Windows Error Reporting) or a dump of it already on disk |
| 13 | System hardening | Partial | UAC, BitLocker, SecureBoot, test signing; who judges signatures for Windows (T1553.003: about 640 registrations compared with a clean Windows, and an altered copy of a file that must be refused); the Sticky Keys shortcut at the logon screen and debugger hijacks or replaced binaries (another Windows program swapped in included) behind the logon-screen accessibility tools (T1546.008); Office macro policy (VBAWarnings, MOTW macro block), Office Trusted Locations outside Office's defaults and macros enabled in downloaded documents (Trusted Documents), Mark-of-the-Web preservation, SmartScreen; boot-chain config audit (bcdedit nointegritychecks/bootdebug/kernel-debug, Secure Boot setup mode, dbx revocation-list population, HVCI state — T1542; config only, not a firmware scan) |
| 14 | Suspicious files | Partial | ADS streams, double extensions, programs, scripts and installers in user `%TEMP%`, `C:\Windows\Temp` and `C:\Windows\SystemTemp` (the last two need admin; newest first), programs in System32 dated in the last 14 days; a shell or script runner under another name in System32 or SysWOW64 (T1036); a program there that is unsigned, altered or not signed as part of Windows (T1554; every `.exe`, `.com` and `.scr`, not DLLs or subfolders); archives made on this machine (no Mark of the Web) in Downloads, temp folders, Public, ProgramData or a recycle bin that are password-protected, split into volumes or pack credential files (T1560; ZIP, RAR, 7z and CAB headers parsed from the format owners' specifications, a 7z's LZMA-compressed header decoded; a self-extracting program's appended archive read past its code, a validly signed installer left out; a forged mark does not clear the strongest shape outside Downloads) |
| 15 | Installed software and drivers | No | Unsigned drivers, vulnerable software; browser-extension inventory (T1176) — flags sideloaded/dev-mode, malware-favored permissions, policy force-installs across Chrome/Edge/Brave/Vivaldi/Firefox |
| 16 | Event log anomalies | Partial | Log clearing (1102), brute force (4625), lateral (4624); audit-policy visibility check (flags when process-creation/logon/account auditing or command-line logging is OFF, so clean event results are not misread as safe); event-log gap check (records missing from the middle of a log's numbering, a disabled or undersized log — the deletions that leave no 1102 behind) |
| 17 | Nation-state threat indicators | Partial | MDDR 2023-2025 TTPs, portproxy, WMI persistence (CommandLine + ActiveScript consumers; SCM defaults allowlisted by Name+Query); baseline differential analysis (NEW/CHANGED/REMOVED drivers, services, tasks, autoruns, ports, admins, root CAs vs a saved snapshot); cross-API consistency check (processes/services/tasks read via independent APIs — rootkit indicator T1014 — plus Tarrask hidden-task detection) |
| 18 | CTI-driven IOC sweep | Partial | SENTINEL-X file-based + inline CTI checks; kernel-driver audit (BYOVD by SHA256 + expanded name set + Authenticode catch-all over loaded and dropped drivers, so a renamed/relocated vulnerable driver cannot evade) |


### Catalog signing: what is covered, and what is not

Windows signs some binaries through a **catalog** rather than embedding an
Authenticode signature in the file. `Get-AuthenticodeSignature` does not consult
catalogs, so those files report `NotSigned` even though they are properly signed.

**Covered** — MSIX/AppX packages under `C:\Program Files\WindowsApps\`, in the
service check (`boot_activesetup_check -Part Service`). The package full name is
read from the path and its `SignatureKind` is queried with `Get-AppxPackage`:

| `SignatureKind` | treated as |
|---|---|
| `Store`, `System` | a signed vendor, naming the package: `[INFO]` only when handed nothing but plain switches |
| `Developer`, `Enterprise` | **still a finding** — signed, but not store-vetted, which is where an attacker-signed package would land |
| `None` | **still a finding** — a genuinely unsigned package (a dev/F5 layout) |
| package cannot be resolved | **still a finding** — this fails closed (on a standard-user token, which cannot list every account's packages, a counted deferral) |
| signature file's certificate does not chain, offline, to Microsoft Root CA 2010 or 2011 (pinned) as a code signer, or an expired one has no verified timestamp | **still a finding** — a certificate that merely names the publisher proves nothing, and neither does a root someone added (the chain is built by a private Windows engine given only the pinned roots, with cache-only retrieval, no issuer fetching and no root-list download -- offline by its documented flags, not by a measurement of the wire) |

A staging path (`\Temp\`, `\AppData\`, `\Downloads\`, `\Public\`) always
wins over a package signature, and only `%ProgramFiles%\WindowsApps` counts as a
package root — a directory merely *named* `WindowsApps` does not.

**NOT covered:**

- ~~**Driver catalogs.**~~ **This gap does not exist. Measured 2026-09-07:**
  `Get-AuthenticodeSignature` on Windows PowerShell 5.1 already resolves
  driver-store catalog signatures, returning `Status=Valid` with
  `SignatureType=Catalog`. On a clean runner all 457 drivers resolved; on the
  owner's machine 464 of 467 did. No `WinVerifyTrust` catalog-member lookup is
  needed, and `bthmodem.sys` reporting `NotSigned` there is **not** a false
  positive -- direct queries of that machine's catalog database (5,493 catalogs,
  both databases, SHA256 and SHA1) found no catalog covering the file at all.
- **Binaries dropped inside an already-signed package's directory.** The package
  signature does not cover them, which is why the result is reported as context
  naming the package rather than as a clean pass.
- **Other checks.** Module inspection and startup evaluation have not been
  measured the way the driver audit now has. Given the result above the same
  is likely true of them -- 5.1 reads catalogs -- but *likely* is not
  *measured*, and this file should not claim a second time that something is
  broken without checking.

## Section 18: CTI IOC Sweep

Reads structured IOC files from `ThreatLists/` and matches against the live system, then runs inline CTI checks for advanced threats. Both `doze_sec.bat` (admin) and `doze_sec_noAdmin.bat` execute the full 18a-18i file-based sweep; `IOC_HITS` increments per sub-check and rolls up into the live security scorecard verdict.

**File-based checks (18a-18i):**

| Sub | Check | Method |
|-----|-------|--------|
| 18a | Process name IOC match | `Get-CimInstance Win32_Process` vs `ioc_processes.txt` (`select_lines`) |
| 18b | Named pipe IOC match | PowerShell pipe enum vs `ioc_named_pipes.txt` |
| 18c | Service IOC match | PowerShell service enum vs `ioc_services.txt` |
| 18d | Malware staging paths | `Test-Path` vs `ioc_file_paths.txt` |
| 18e | Scheduled task IOC match | `Get-ScheduledTask` vs `ioc_scheduled_tasks.txt` -- task path and every action's full command line, the same in every Windows language |
| 18f | DNS cache C2 domains | `ipconfig /displaydns` vs `ioc_domains.txt` |
| 18g | LOLBin command patterns | `Get-CimInstance Win32_Process` command lines vs `ioc_lolbins.txt` (`select_lines`) |
| 18h | Registry IOC check | exact key and value name vs `ioc_registry.txt` |
| 18i | TTP coverage summary | `ttp_manifest.txt` dump |
| 18j | VirusTotal hash reputation (opt-in via `-vt`) | `Get-FileHash` SHA256 -> VT API; capped at 20 priority files; rate-limited for free tier |
| 18k | Local hash IOC match (always-on) | `Get-FileHash` SHA256 vs `ioc_hashes.txt`; offline complement to 18j |
| 18l | VirusTotal IP reputation (opt-in via `-vt`) | `Get-NetTCPConnection` (Established) -> VT API; capped at 10 public remote IPs; rate-limited for free tier |

A sub-check that cannot run prints `[WARNING] ... NOT performed` and raises it as a finding of its own. That covers a list that is missing or holds no entries, a listing Windows will not give, and a check that stops before reaching a verdict. A missing `ThreatLists` folder does the same for the whole sweep. None of these reads `[OK]`, and the Section 18 summary and the dashboard never call such a sweep an all-clear.

**Inline CTI checks:**
- Sliver / Havoc / Brute Ratel named pipes
- DLL search order hijacking (T1574.001)
- Browser credential store access via DPAPI (T1555.003)
- AiTM phishing token cache artifacts (T1557.001)
- Ransomware file extension survey (T1486)
- BYOVD vulnerable driver detection (T1562.001)
- COM object hijacking (T1546.015) -- vendor-allowlist with word-boundary anchors, plus Authenticode signature, revocation (Test-Certificate), and expiry checks; labels distinguish trusted-signer vs unexpected-signer when paired with bad-path. A registration whose DLL is not on disk cannot load anything, so it is reported as context rather than a finding -- unless the path is a staging directory, where a dangling registration is what pre-staging looks like. Paths are normalised (env vars, quotes, NT \??\, bare module names) before existence is judged
- Cloud CLI token theft (Azure/AWS/GCP)
- OpenSSH server lateral movement surface
- LOLBin download cradles in Event 4688 (admin only)
- AMSI bypass patterns in PowerShell logs
- Suspicious service installs from Event 7045
- Explicit credential logons from Event 4648 (admin only)

## ThreatLists/

Plain-text IOC files. One entry per line. `#` = comment.

| File | Entries | Format | Content |
|------|:-------:|--------|---------|
| `ioc_processes.txt` | 59 | Process name | Ransomware, C2, cred tools, recon, AI-built implants, a supply-chain stealer (FP-prone RMM/admin-tool entries removed) |
| `ioc_named_pipes.txt` | 33 | Pipe name | Cobalt Strike, Sliver, Havoc, Mythic, PsExec, an MCP-server stealer |
| `ioc_services.txt` | 24 | Service name | C2 implants, BYOVD, ransomware (legitimate RMM/HWMonitor entries removed) |
| `ioc_registry.txt` | 29 | `HIVE\Path\|Value\|BadVal` | Persistence, COM hijack, defense evasion (value-state entries gated on the malicious value) |
| `ioc_file_paths.txt` | 65 | File path | Staging dirs, webshells, driver drops, files AI-enabled malware, malicious MCP servers and supply-chain implants write |
| `ioc_scheduled_tasks.txt` | 24 | Task name/path | Fake updates, APT persistence, ransomware pre-staging |
| `ioc_domains.txt` | 93 | Domain fragment | C2 infra, tunneling, AI-enabled operations, malicious MCP servers, npm and update-channel supply chain (bare TLDs, legit DoH endpoints and shared services removed) |
| `ioc_hashes.txt` | 58 | `SHA256\|Family\|Source` | BYOVD drivers, CS loaders, ransomware, AI-enabled malware, tampered installers and supply-chain payloads (unsourced rows quarantined) |
| `ioc_lolbins.txt` | 64 | Command fragment | certutil, mshta, regsvr32, encoded PS, AI-built droppers, supply-chain implants (overbroad PS aliases removed) |
| `ttp_manifest.txt` | 110 | `TechID\|Tactic\|Name\|Actors\|Detection` | MITRE ATT&CK v14+ mapping |

Counts are for the shipped baseline (`-updateTTP` grows the runtime copies). `tests/ioc_list_twins.ps1` holds every entry, read and compared the way Section 18 does, against representative twins of the AI-agent software a developer runs (and, on Windows CI, against the runner's processes, command lines, DNS cache, tasks, services, pipes, registry and files, where one measured state, an explicit `RunAsPPL=0`, is named rather than failed), so an entry that would read a person's own Claude Code, Cursor or Ollama as an attack fails the build. The twins are representative, not measured on a developer's PC. Re-derive anytime: `grep -cv "^#" ThreatLists/<file>` (or PowerShell `(Get-Content <file> | Where-Object {$_ -notmatch '^\s*(#|$)'}).Count`).

## Threat Coverage

**Nation-State APT:** Volt Typhoon, Salt Typhoon, Midnight Blizzard, Forest Blizzard, Scattered Spider, Lazarus Group, Flax Typhoon, Linen Typhoon, Violet Typhoon, Peach Sandstorm, Mango Sandstorm, APT29

**Ransomware:** LockBit 3.0, BlackCat/ALPHV, Akira, Play, Royal, Black Basta, Rhysida, Medusa

**Credential Theft:** BYOVD drivers, Mimikatz variants, Kerberoasting, NTLM relay, LSASS dumping, Pass-the-Hash, DPAPI abuse

**C2 Frameworks:** Cobalt Strike, Sliver, Brute Ratel, Havoc, Mythic, Nighthawk, PoshC2, Merlin

**LOLBins:** certutil, mshta, regsvr32, rundll32, msiexec, bitsadmin, cmstp, installutil, wmic, forfiles, cscript

Full tactic-by-tactic and threat-class coverage matrices — including explicit non-goals, inherent limitations, and known gaps — are in [THREAT_MODEL.md](THREAT_MODEL.md).

## Exit Codes

| Code | Meaning | Script |
|:----:|---------|--------|
| 0 | Success - all checks passed | Both |
| 1 | Fatal pre-flight error - audit did not run (including `AUDIT NOT PERFORMED`: PowerShell will not run the audit's helper scripts on this machine -- a Group Policy execution policy or an AppLocker/WDAC language lockdown) | Both |
| 2 | Warning - issues found (review report) | Both |
| 3 | Unsupported OS (use `-dev` to override) | Both |
| 4 | Reboot pending (Section 1 lists what is queued and whether the flag predates the last boot) | Both |
| 5 | Running from TEMP directory (move script) | Both |
| 6 | Partial audit - non-admin, checks deferred | noAdmin only |
| 7 | Pre-flight VT integrity check FAILED (script-critical binary flagged) | Both |
| 8 | Audit complete - CRITICAL findings present (2 = warnings only) | Both |

Code 8 fires when a CRITICAL finding reaches the findings ledger (`SecurityReport_<TS>.ledger`), which is also what makes the summary verdict read ACTION REQUIRED - both derive from the same record, so they cannot disagree. It outranks 2, 4, and 6 — critical findings are the most actionable signal — but never the fatal/abort codes 1, 3, 5, 7. Automation can treat 0 as clean, 2/6 as review, 8 as incident-response trigger.

**Code 1** is a *pre-flight abort* — the audit never started, so there is no report to read (it prints `Exit code: 1 -- audit did not run` to the console). The one exception is `AUDIT NOT PERFORMED` (PowerShell would not run the audit's helper scripts on this machine): that run does write a short report, which says nothing was audited and why. It also fires when another doze_sec audit is already running with the same temp or output folder (the console says so, names it, and says how to clear a lock left by an audit interrupted in an open Command Prompt). Otherwise it fires when the environment can't support a run: the `tools\` helper folder is missing (you copied only the `.bat`, or the download is incomplete), Windows PowerShell cannot be located, or the admin script (`doze_sec.bat`) was launched without elevation. Fix the named cause and re-run from the release folder — code 1 is never a security finding, only "could not run here." (Contrast code 5, which specifically means the script was launched from a TEMP directory.)

Checks that cannot run (a missing IOC list, a failed process, pipe, service or scheduled-task enumeration, a log or registry key that did not answer) print `[WARNING] ... NOT performed` and are counted as findings instead of looking clean. On a standard-user token a check that needs administrator prints `[DEFERRED - ADMIN REQUIRED]` and is counted separately. `[SKIPPED]` is kept for gaps that raise nothing, and the TOP FINDINGS block carries a COVERAGE NOTE with the counts.

## Output

**Admin mode:**
```
C:\SecurityAudit\
  SecurityReport_YYYYMMDD_HHMMSS.txt    Plain text report
  SecurityReport_YYYYMMDD_HHMMSS.html   HTML report (dark theme, navigable)
  ChangeLog_YYYYMMDD_HHMMSS.txt         Changes made by the script
  Undo_YYYYMMDD_HHMMSS.bat              Reversal script
  SmartData\                             SMART disk health exports
  EventExports\                          Windows event log exports
  ThreatLists\                           IOC file copies
```

The HTML report features a navigation sidebar, color-coded findings (green/yellow/red), collapsible detail sections, and a dashboard with CRITICAL/WARNING/PASSED/INFO counts.

**Non-admin mode:** Same structure under `%USERPROFILE%\SecurityAudit\`, including `AuditConsole_<TS>.log`. A `-noAdmin` run writes nothing at the root of `C:` (until 2026-10 the console log went to `C:\SecurityAudit\` whatever the mode).

## Requirements

- Windows 10 or Windows 11 (client editions)
- PowerShell 5.1+ (included with Windows)
- cmd.exe or Windows Terminal with ANSI color support
- Administrator privileges for full audit (optional with `-noAdmin`)
- [smartmontools](https://www.smartmontools.org/wiki/Download) (optional, for detailed SMART data)
- [Claude Code CLI](https://docs.anthropic.com/en/docs/claude-code) (optional, for `-updateTTP`)
- [VirusTotal API key](https://www.virustotal.com/gui/my-apikey) (optional, for `-vt`)

## Running from a USB stick

The audit installs nothing. It needs only the Windows PowerShell 5.1 and
cmd.exe built into Windows 10 and 11, so it can travel on a USB stick to a PC
that cannot or should not install anything. The stick only **carries** the
files: the audit always runs inside that PC's own Windows. Nothing here makes
the stick bootable, and you should never boot a PC from it -- see
[Why the stick is not bootable](#why-the-stick-is-not-bootable).

If the PC is not yours, read [docs/second-machine.md](docs/second-machine.md)
first. It has the warnings (ask the owner; on a work PC get IT's written OK,
because its security software may alert them), a paste-in preflight that says
whether the PC will let the audit run, and every step below in more detail.

### 1. Make the stick, on your own laptop

Any USB stick works -- FAT32, exFAT or NTFS -- and the tool is a few MB. A
clean stick is best; avoid an old Windows install or recovery stick. You do not
need to format it. If it is brand new and Windows says it must be formatted:
File Explorer, right-click the drive, **Format**, choose **exFAT**, **Start**.
**Formatting erases every file on that drive. Check that the letter is the
stick and that it holds nothing you need -- a stick locked by BitLocker or
formatted on a Mac also looks unreadable -- before you click Start.**

Plug the stick in, open PowerShell as administrator (the script asks Windows
which bus each disk is on), go to your `doze_sec` checkout, and run:

```
powershell -NoProfile -ExecutionPolicy Bypass -File tools\make_usb_stick.ps1
```

It lists your drives. Only the USB sticks it accepts get a number; every other
drive is listed with the reason it is not offered (your Windows disk, a disk
not on the USB bus, a stick that already holds the tool). Type the number of
your stick, then type its letter to confirm. Nothing is written before that,
and a wrong answer or `Q` writes nothing. `-Drive E:` names the stick and skips
the questions; `-ListCandidates` only lists the drives.

**No git on this laptop, or the change you want is not merged yet?** The script
needs no git. On GitHub, open the branch, **Code**, **Download ZIP**, then in
File Explorer right-click the ZIP, **Extract All**, and set the destination to
the folder the ZIP is in (for example `C:\Users\<name>\Downloads`). The ZIP
holds a folder named `doze_sec-` plus the branch name with every `/` turned
into `-` -- for the branch `claude/code-review-3qcjyn` that is
`doze_sec-claude-code-review-3qcjyn` -- and Extract All's default destination
adds another, so with the default the files land one folder deeper than you
expect. Copy the folder name from File Explorer if unsure, check before you
run, and use the full path:

```
$t = "C:\Users\<name>\Downloads\doze_sec-claude-code-review-3qcjyn\tools\make_usb_stick.ps1"
Test-Path $t
powershell -NoProfile -ExecutionPolicy Bypass -File $t
```

The stick is the same either way: the script writes every text file with
Windows line endings. The repository now stores the batch files and the
threat lists that way (`.gitattributes`), so a downloaded ZIP or a raw
download carries them too and the audit runs straight from an extracted ZIP on
an unmanaged PC (on a managed one, use the stick: an extracted ZIP marks every
file as downloaded). A copy from an older ZIP has Unix line endings, which
cmd.exe cannot run reliably, and the bat stops at once and says so.

Whichever way you pick the stick, the script:

- accepts only a drive on the **USB bus** that is not the disk Windows started
  from and not the Windows drive. It **never formats, partitions or writes boot
  files**; a copy cannot erase the wrong disk;
- copies the tool into `E:\doze_sec` and leaves off `.git`, the **test
  harness** -- the scripts that plant fake malware (on a real laptop they once
  locked the owner out) and the one that creates a local user account, none of
  which belongs on someone else's PC -- and **itself**, so the checker you run
  later is never one that travelled. It names each file it leaves off;
- copies file **contents** only, so Mark of the Web never travels. A PC whose
  IT sets a RemoteSigned script policy would otherwise refuse the marked
  helpers, and an Unrestricted one would stop to ask about each; the audit
  detects either and stops with `AUDIT NOT PERFORMED` rather than read clean,
  naming the marked scripts, or counting them when the whole copy is marked.
  It
  also writes every text file with Windows line endings, as a Windows checkout
  has them (cmd.exe needs them in the batch files);
- reads every file back, records anything already at the stick's root that
  could run or boot, and keeps a SHA-256 manifest of the stick on your laptop
  (`%LOCALAPPDATA%\doze_sec\sticks\`), with a copy on the stick.

Then eject the stick, plug it back in, and run the `-Verify` command the
script prints at the end. It names the script's full path, so it works from any
folder. That reads the files back from the stick, so it proves the copy landed
intact. It does not test the stick's real capacity. The last lines it prints
also name the guide to follow on the other PC -- the copy on the stick, which
matches the tool on it.

Without the script, `robocopy C:\path\to\doze_sec E:\doze_sec /E /XD .git`
from your Windows checkout also works. But it carries the harness and any Mark
of the Web, and there is no manifest to check the stick against when it comes
back. Keep a plain folder name such as `E:\doze_sec` -- no `( ) ! % & ^`.

### 2. Run it on the other PC

**A. Straight from the stick** -- nothing of the tool is copied onto the PC:

```
powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File E:\doze_sec\tests\field_test.ps1
```

Run it once in PowerShell **as administrator** if you can, then once in a
normal window. Leave the stick in until it prints `OK` or `FAIL`; pulling it
out mid-run stops the audit. Take it out before that PC restarts. A
write-protected stick is fine for the run: the audit never writes into its own
folder.

**B. Copied onto the PC** -- if the stick cannot stay plugged in: copy
`E:\doze_sec` to `C:\Users\<name>\doze_sec`. Not into Documents, which
OneDrive may upload to the owner's cloud, and not into a Temp folder, where the
audit refuses to run (exit code 5). Run
`powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $env:USERPROFILE\doze_sec\tests\field_test.ps1`
the same way, and delete that folder when you are done.

Either way the results are written **on that PC**: `C:\SecurityAudit\` for the
administrator run and `C:\Users\<name>\SecurityAudit\` for the normal one.
Copy both folders to the stick, **outside** `E:\doze_sec` (for example
`E:\results\<PC name>\`), then delete them from the PC. Anything added
inside `E:\doze_sec` reads as tampering when you check the stick back home.

If it prints **AUDIT NOT PERFORMED**, that PC's IT policy does not let the
audit's scripts run. **Stop there, and do not try to work around it.** The
console output says which policy; send it.

### 3. Back home

- Before you open anything on the stick, check it with the script kept **on
  this laptop** -- the `-Verify` command the make run printed, or from your
  checkout as below -- never anything from the stick:

  ```
  cd C:\path\to\your\doze_sec
  powershell -NoProfile -ExecutionPolicy Bypass -File tools\make_usb_stick.ps1 -Verify
  ```

  With no drive named it lists the sticks that hold `doze_sec` and asks which
  one to check; that needs PowerShell **as administrator**, because it asks
  Windows which bus each disk is on. In a normal window, name the stick:
  `-Drive E: -Verify`.

  It compares the stick with the manifest kept on your laptop -- never the
  copy on the stick, which the visited PC could have rewritten -- and lists any
  tool file changed, added or removed, any link, and any new or changed file at
  the stick's root that could run or boot (`autorun.inf`, shortcuts,
  programs). A change means the PC you visited made it, and that is itself
  worth reporting: **keep that stick exactly as it is, as evidence, and use a
  new stick for the next PC.**

  The manifest is found by the stick's volume ID. Windows can give a stick a
  new one when it goes into another USB port; then the check matches the
  stick by its contents instead and says so. If something on the stick
  changed as well, it prints `[UNVERIFIED]` and lists the manifests this
  laptop holds, each with its difference count: run it again with
  `-Manifest "<the path it lists>"` to see exactly what changed.
- Move `E:\results\` to your laptop and delete it from the stick before the
  stick goes anywhere else: those reports are the visited PC's private data.
  If the tool verified unchanged, `-Refresh` (the same command with `-Refresh`
  in place of `-Verify`; it asks which stick too) then makes a fresh copy for
  the next PC. It deletes only files this laptop wrote, and refuses if
  anything in `E:\doze_sec` changed.
- Read the **.txt** report. The .html was written by the PC you were checking;
  if you suspect that PC, do not open its .html in your browser.
- **Never run anything from the stick on your own laptop.** That includes the
  `Remediation_*.ps1` scripts, which are for the audited PC, after review.

### Or: a read-only ISO image instead of a stick

```
powershell -NoProfile -ExecutionPolicy Bypass -File tools\make_usb_stick.ps1 -Iso C:\Users\<name>\doze_sec.iso
```

The same copy -- the same files left off, the same line endings, no Mark of
the Web -- built into an `.iso` file with Windows' own IMAPI2, so nothing is
installed. Carry the `.iso` on any stick (or burn it). On the other PC,
right-click it and choose **Mount** (a double-click does the same unless a
program such as 7-Zip owns `.iso` files -- do not extract it): Windows mounts
it **read-only** as a new drive, say `X:`, and
you run `X:\doze_sec\tests\field_test.ps1` from there exactly as from a stick;
right-click the drive and choose Eject when done. A CD file system cannot be
written, so nothing on that PC can change the tool while it runs, and back
home `-Iso <file> -Verify` checks the image's one SHA-256 against the manifest
kept on your laptop. Make the image on your laptop: Windows can pass a
downloaded `.iso`'s Mark of the Web to the files inside it, and a work PC's
script policy can then refuse the audit's helpers. If that PC will not mount
images (a policy can block it), carry a stick instead. **The image is not
bootable, on purpose** -- the script reads its own
output and fails if a boot record is there; see below.

### Why the stick is not bootable

- **It would audit the wrong Windows.** Booting from the stick starts a
  different Windows, and the audit checks whichever Windows is running. It
  would describe the stick, not the PC. Windows' own bootable stick, a recovery
  drive, does not include PowerShell, so the audit could not even start there.
  Auditing a PC's disk while that PC's Windows is not running would need a
  separate offline mode; it is on the backlog, and a bootable image will come
  with it, not before. The same holds for `-Iso`: its image has no boot record.
- **Do not boot the PC from the stick or change its boot settings, and take
  the stick out before the PC restarts.** On a PC with BitLocker or device
  encryption (on by default on many Windows 11 PCs), boot changes -- or bootable
  media left in during a restart -- can make it ask for the 48-digit recovery
  key at the next start. **Without the key, you cannot get to any file on that
  PC again.**
- **For a check from outside the running Windows,** Windows has one built in:
  Windows Security > Virus & threat protection > Scan options > **Microsoft
  Defender Offline scan**. It is a malware scan, not this audit, and it works
  only on an x64 PC (not ARM) where Microsoft Defender is the active antivirus
  and the recovery environment is enabled -- in an elevated window,
  `reagentc /info` must say `Windows RE status: Enabled`, or the scan silently
  does nothing. Have the BitLocker recovery key in hand before you start it
  (for a Microsoft account it is at account.microsoft.com/devices/recoverykey),
  and afterwards check Windows Security > Protection history for the result.

## CTI Skill Integration

The `-updateTTP` switch invokes the [SENTINEL-X CTI skill](https://github.com/kj299/threat-intel) via Claude Code CLI to pull current threat intelligence and auto-generate detection blocks.

```
doze_sec.bat -updateTTP
```

Requires:
1. Claude Code CLI installed (`npm install -g @anthropic-ai/claude-code`) and authenticated via `claude /login` — no extra session/file tokens needed
2. The [threat-intel](https://github.com/kj299/threat-intel) repo cloned somewhere the script can find the skill file: `standalone\cyber-threat-intel-prompt.md` (threat-intel 1.2.0+, preferred — self-contained with the full SKILL workflow and the 1.5.0 starter-first SIEM rules) or the legacy `cyber_threat_skill.yaml` (pre-1.2.0). Do **not** point the script at `spec.yaml` alone — it omits the workflow and SIEM rules.

The skill file + existing IOC list are piped to `claude -p` via stdin (the documented headless context path); no `--file` flag is used.

**Skill 1.5.0+ compatibility:** the skill's `delimited_batch_export` rows may carry two extra trailing fields (`Source`, `Confidence`) — the sanitizer accepts 8-field rows and trims them to the 6 fields the pipeline uses. Skill 1.5.0 also mandates concrete SIEM starter queries (at least one Splunk SPL and one Sentinel KQL, built on normalized schemas) in every response; the prompt channels them below a `==== SIEM QUERIES ====` marker and doze_sec saves that section verbatim to `<output dir>\ThreatLists\siem_queries_<yyyyMMdd>.txt` as an analyst artifact. The saved queries are never parsed or executed by the audit — SPL/KQL pipes and `<PLACEHOLDERS>` would be rejected by the row sanitizer in any case, so they cannot reach the IOC files or generated detection blocks.

### Skill path resolution

When `-updateTTP` runs, the script resolves the CTI skill file in this order (highest precedence first):

1. `-ctiSkill <path>` switch (per-run override, doesn't persist)
2. `DOZESEC_CTI_SKILL` env var (persists across runs via `setx`)
3. Auto-discovery across these layouts, relative to `doze_sec\` (first hit wins; the 1.2.0+ standalone prompt is preferred over the legacy yaml):
   - `..\threat-intel\standalone\cyber-threat-intel-prompt.md` (sibling)
   - `..\prompts\threat-intel\standalone\cyber-threat-intel-prompt.md`
   - `..\skills\threat-intel\standalone\cyber-threat-intel-prompt.md`
   - `.\threat-intel\standalone\cyber-threat-intel-prompt.md` (vendored)
   - the same four roots with the legacy `cyber_threat_skill.yaml` (pre-1.2.0 clones)
4. Interactive prompt — if all of the above miss, the script asks for a path on stdin; press ENTER to skip the update.

Whichever knob you use, point it at the prompt **file**, not the folder that contains it. A path that resolves to a directory is rejected with a clear message and the TTP update is skipped (rather than silently failing when the script tries to read the "file"). Example of the right value: `...\threat-intel\standalone\cyber-threat-intel-prompt.md`, not `...\threat-intel\standalone\`.

**Per-run override (won't touch anything else):**

```powershell
.\doze_sec.bat -updateTTP -ctiSkill 'C:\path\to\threat-intel\standalone\cyber-threat-intel-prompt.md'
```

**Persist for future shells:**

```powershell
setx DOZESEC_CTI_SKILL 'C:\path\to\threat-intel\standalone\cyber-threat-intel-prompt.md'
```

On success the script echoes `[OK] CTI skill: <resolved-path> (source: <where it came from>)` so you can see which knob fired. On failure it names the file, lists every path it tried, and tells you which switch/env var to use to fix it.

## Offline TTP Import (`-importTTP`)

If you can't run Claude Code (air-gapped network, policy restriction, etc.), maintain your own pipe-delimited TTP feed and import it directly:

```
doze_sec.bat -importTTP C:\path\to\my_ttps.txt
```

**File format** -- one row per line, no header, fields separated by `|`:

```
MITRE_ID|Name|Detection_Method|Detection_Value|Severity|Actor
T1059.001|PowerShell Encoded Cmd|process name|powershell.exe|WARNING|APT29
T1543.003|Sliver Pipe Persistence|named pipe|sliverpb_|CRITICAL|Sliver
T1547.001|HKCU Run Persistence|registry key|HKCU\Software\Microsoft\Windows\CurrentVersion\Run|INFO|Generic
```

**`Detection_Method` must be one of**: `registry key`, `event id`, `process name`, `file path`, `named pipe`, `wmi query`. Other values cause the row to be dropped during sanitization.

**`Detection_Value` is sanitized**: rows containing shell metacharacters (`"` `'` `` ` `` `$` `;` `|` `&` `<` `>` `(` `)` `{` `}` `^`), longer than 260 chars, or non-ASCII-printable are dropped before merge. Same sanitizer as `-updateTTP` -- both LLM-generated and user-supplied input is treated as untrusted.

**Where TTP rows go after import**: process names append to `ThreatLists/ioc_processes.txt`, named pipes to `ioc_named_pipes.txt`, and detection commands are emitted to `%OUTDIR%\ThreatLists\ttp_generated_checks.bat` (sourced by Section 18 on subsequent runs).

Source the file from any CTI feed: MISP exports, AlienVault OTX pulses, internal SOC enrichment, vendor feeds, etc. The sanitizer treats all input the same.

**Sample feed**: [`samples/sample_ttps.txt`](samples/sample_ttps.txt) has 15 example rows covering all six `Detection_Method` types. Use it as a smoke-test for the import pipeline:

```
doze_sec.bat -importTTP samples\sample_ttps.txt
```

Replace with your real feed before relying on the merged IOCs.

## VirusTotal Hash Reputation (`-vt`)

Section 18j queries the [VirusTotal v3 API](https://docs.virustotal.com/reference/file-info) for SHA256 hashes of priority files on disk and reports per-file engine consensus. Only the hash is sent — file contents are never uploaded.

**Setup:**

1. Get a free API key at [virustotal.com/gui/my-apikey](https://www.virustotal.com/gui/my-apikey).
2. Save it to `%USERPROFILE%\.vt_token` (single line, no quotes, no `Bearer` prefix):

   ```powershell
   Set-Content -Path "$env:USERPROFILE\.vt_token" -Value 'your_vt_api_key_here'
   icacls "$env:USERPROFILE\.vt_token" /inheritance:r /grant:r "$($env:USERNAME):F"
   ```

3. Run the audit with `-vt`:

   ```
   doze_sec.bat -vt
   ```

**What gets checked:**

`-vt` enables three sub-checks (each gated by the same `~/.vt_token` and rate-limit):

1. **Section 18j — file hash reputation:** SHA256 of recent (`<30d`) `.sys` drivers in `C:\Windows\System32\drivers\` (admin only) plus recent (`<7d`) `.exe` / `.dll` / `.ps1` / `.vbs` in `%TEMP%`, `~\Downloads`, `%LOCALAPPDATA%\Temp`, `C:\Windows\Temp`. Capped at 20 files. Per-file: `[CRITICAL] N/M engines flagged`, `[OK] 0/M clean`, `[INFO] not in VT corpus`.
2. **Section 18l — IP reputation:** All Established TCP connections via `Get-NetTCPConnection` (falls back to `netstat -ano`), filtered to public-routable IPs only (RFC1918 / link-local / loopback / multicast / CGNAT skipped). Capped at 10 unique remote IPs. Per-IP: `[CRITICAL] N malicious / S suspicious / M engines (AS owner, country)`, `[WARNING]` if suspicious-only, `[OK] 0/M clean`.
3. **Pre-flight binary integrity** (see "Automatic pre-flight integrity check" below): runs even without `-vt` whenever `~/.vt_token` exists and network is up.

Free-tier rate limit is 4 lookups/min — the script sleeps 16 s between calls. A full `-vt` run (20 hashes + 10 IPs + 4 self-check binaries = 34 lookups) takes ~9 minutes and uses 34 of your 500 daily free-tier lookups. Section 18k local hash match (always-on, offline) complements these without consuming any quota.

**Threat model note:** the API key is read at script start and held in process memory only. As with `DOZESEC_TOKEN`, prefer a token scoped narrowly (free-tier VT keys cannot be scoped further; create a dedicated VT account for incident-response use and rotate after).

### Automatic pre-flight integrity check

Whenever `~/.vt_token` exists **and** network is available, every audit run also performs a pre-flight VT lookup on the script-critical binaries (`%PWSH%`, `wmic.exe`, `wevtutil.exe`, `reg.exe`) before any audit data is collected. This adds ~50 seconds to startup and aborts the audit with `EXIT_CODE=7` if any of those binaries is flagged malicious by VT — a tampered system binary would invalidate every downstream finding (e.g. a backdoored `wmic.exe` could hide the attacker's process from the LOLBin scan).

To skip the pre-flight check (e.g. for fast iteration during development), pass `-noVtSelf`. The script will still run, just without the integrity gate.

This check runs on the SAME 4-lookups-per-minute free-tier rate limit as `-vt`, so combining `-vt` with the pre-flight check uses up to 34 of the 500 daily lookups per audit run (the pre-flight check alone uses 4).

## Self-Update and IOC Download from a Private Repo

What the download can do: the version check reads one number, and the list update merges new indicator lines into `C:\SecurityAudit\ThreatLists`. Both fetch only an `https://` address; a line is merged only when it is plain printable text of at most 400 characters; a GitHub token is sent only to `raw.githubusercontent.com`; and a list line that names a path anywhere but a local drive is never opened. `-sdu` skips the list update, and `-readonly` fetches nothing.

If the `doze_sec` repo is private, `raw.githubusercontent.com` returns 404 for anonymous requests and the INIT 10/14 update check reports:

```
[INFO] Update check: 404 (repo is private and no GitHub PAT found).
```

To enable self-update and the GitHub IOC-list download against a private repo, provide a GitHub Personal Access Token via one of:

### Option 1: Environment variable (recommended for one-off runs)

```powershell
$env:DOZESEC_TOKEN = 'github_pat_...'
.\doze_sec.bat
```

### Option 2: Token file (persistent, user-scoped)

```powershell
Set-Content -Path "$env:USERPROFILE\.dozesec_token" -Value 'github_pat_...'
icacls "$env:USERPROFILE\.dozesec_token" /inheritance:r /grant:r "$($env:USERNAME):F"
```

Env var wins over token file when both are set.

### Token requirements

Create a **fine-grained** PAT at [github.com/settings/personal-access-tokens](https://github.com/settings/personal-access-tokens) with:

| Setting | Value |
|---------|-------|
| Resource owner | Owner of the `doze_sec` repo |
| Repository access | Only select repositories → `doze_sec` |
| Repository permissions | **Contents: Read-only** (that is sufficient) |
| Expiration | Whatever fits your rotation cadence (30/60/90 days) |

**Do not use a classic token** with broad scopes. Fine-grained, single-repo, read-only is the minimum and the safest.

### Troubleshooting by error code

| HTTP | Meaning | Fix |
|------|---------|-----|
| 404 (no token) | Repo is private | Create a PAT and set `DOZESEC_TOKEN` |
| 404 (with token) | Token scope is wrong | PAT is not scoped to this repo; re-create it |
| 401 | Token invalid or expired | Rotate the PAT |
| 403 | Rate-limited or scope-restricted | Wait or narrow the request |

### Threat model note

Running a PAT-bearing script on a compromised endpoint exposes the token. Prefer:
- A token scoped to a *read-only* repo (e.g., a dedicated `doze_sec-mirror` repo that the org owns)
- Short expiration
- Revoke immediately after incident-response use

If those trade-offs are not acceptable, make the repo public or skip the update check entirely (the script works fine without it).

## Field testing vs detection proving

Two activities, two scripts, and they must not be mixed up:

| On | Run | What it does |
|----|-----|--------------|
| **The machine you are sitting at** | `.\tests\field_test.ps1` (any PowerShell; elevated is better) | Runs the audit with `-readonly` -- nothing changes outside `C:\SecurityAudit\` (`%USERPROFILE%\SecurityAudit\` when not elevated) and the temp folder, no network connections -- proves that before and after (RunOnce key, boot configuration, restore points), checks the report against `tests\benign_corpus.txt`, and prints every finding for you to adjudicate. Plants nothing. |
| **Someone else's machine, or a work PC** | `docs\second-machine.md` | The same `field_test.ps1`, carried over on a USB stick made by `tools\make_usb_stick.ps1` (see [Running from a USB stick](#running-from-a-usb-stick)): a paste-in preflight that says whether the machine will let the audit run, the warnings to read first (IT alerts, the owner's privacy), what to bring back, and how to leave nothing behind. |
| **A throwaway VM or CI only** | `.\tests\manual_ci.ps1` (elevated) | The detection harness: plants about 39 known-bad artifacts, runs the audit, asserts every one is detected, removes them. Never on a daily-driver machine -- see `docs\recovery.md`. |

**Reporting a false positive.** A finding that turns out to be something
legitimate on your machine is a bug in the tool. Record it in
`tests\benign_corpus.txt` (the file explains the format; `field_test.ps1`
prints a template) and open an issue or PR with the report line. Every entry
must name the test that proves the tool handles it; `tools\benign_corpus_check.ps1`
enforces that.

## Contributing

### Batch comment rule (enforced by lint)

Never use `::` comments inside parenthesized blocks (`if (...)`, `for ... do (...)`, `else (...)`) — cmd.exe parses `::` as a label there, not a comment, and a `)` in the comment text closes the block prematurely (issues #35, #36, #39, #108). Use `rem` inside blocks; `::` is fine at top level.

Run the lint before committing batch changes (built-in PowerShell, works on every Windows 10/11 build — no extra dependencies):

```
powershell -NoProfile -ExecutionPolicy Bypass -File tools\lint_batch_comments.ps1
```

CI runs the same check on every pull request and on every push to `main`. See `CLAUDE.md` for the full list of cmd.exe parsing traps this repo has hit.

## Roadmap

All 12 items surfaced by the multi-agent audit have been resolved (see closed [`audit-deferred`](https://github.com/kj299/doze_sec/issues?q=is%3Aclosed+label%3Aaudit-deferred) issues). New work is tracked via the regular [Issues](https://github.com/kj299/doze_sec/issues) tab.

## License

For personal and organizational security use. Not for redistribution without permission.
