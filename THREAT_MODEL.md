# Threat Model and Coverage

What this tool protects against, how, and — just as important — what it does
not. Read this before relying on doze_sec as part of a security posture.

## Protection model

doze_sec is a **point-in-time forensic audit**, not real-time protection. Its
goal is to make a compromise or a weak configuration *visible* and give the
user a safe, reviewable path to fix it. The protection chain it supports:

1. **Prevention** is delegated to the platform: Defender, firewall, UAC,
   Secure Boot, BitLocker, SmartScreen. doze_sec *audits that these are on
   and untampered* (Sections 8, 9, 13) rather than duplicating them.
2. **Detection** is doze_sec's core job: 14 pre-flight checks + 18 audit
   sections + a CTI-driven IOC sweep (Section 18) covering 95 MITRE ATT&CK
   techniques and 449 indicators across 10 IOC categories. (The manifest maps
   110 techniques; the 15-technique difference is documented-but-not-yet-
   detected, and `attack_matrix.ps1` lists it on every run so the gap between
   what is described and what is implemented stays visible.)
3. **Response** is user-gated by design: a severity-sorted report (text +
   HTML), a suggested remediation script behind an explicit
   I-read-and-understand gate, and an undo script for the few changes the
   audit itself makes (F8 boot menu; everything else is read-only).

## Coverage by MITRE ATT&CK tactic

Every endpoint-relevant tactic has at least partial coverage. "Where" lists
the primary audit sections.

The table below is written by hand for readability, but it is no longer the
source of truth. Every run emits an **auto-derived ATT&CK coverage matrix**
(`tools/attack_matrix.ps1`): it scans the actual `.bat`/`.ps1` sources for every
technique id they reference, maps each to its tactic via `ttp_manifest.txt`,
groups the result by tactic, marks which techniques fired on this machine, and
names the tactics with the least coverage as gaps. CI runs it in `-Strict` mode,
which fails the build if any technique the code references is missing a manifest
mapping -- so a new detection cannot quietly ship without appearing in the
coverage picture, and the numbers here cannot drift from what the tool does.

Coverage of *detections* is measured the same way. `tools/emulation_coverage.ps1`
cross-references the techniques the audit detects against the techniques a test
actually plants (the `Attack` tags on the detection harness, plus isolated CI
plants), and reports the emulation-coverage percentage of the testable surface,
the not-yet-emulated backlog, and the techniques declared untestable (with a
reason -- destructive to plant, or informational-only). CI runs it `-Strict`:
a core detection that loses its plant, or a test that references a technique the
audit no longer detects, fails the build. So a detection can neither silently
break untested nor drift out of sync with its test.

| Tactic | Coverage | Where |
|---|---|---|
| Initial Access | Partial — artifacts, not prevention | S1 (patch level), S13 (Office macro policy, MOTW, SmartScreen state), S14 (HTML smuggling, Downloads), S18 AiTM token cache |
| Execution | Yes | S4 (processes, LOLBins: T1218.005 mshta, T1218.010 regsvr32), S11 (PowerShell), S16 (4688), S18g |
| Persistence | Strong | S5 (Run/Winlogon/IFEO/AppInit/Active Setup), S6 (tasks), S7 (services), S17 (WMI subscriptions), S18 (COM hijack, registry IOCs) |
| Privilege Escalation | Yes | S13 (UAC, accessibility binaries T1546.008), S16 (4672/4732) |
| Defense Evasion | Strong | S4 (system-process name masquerading, T1036: by directory, and by parent -- svchost.exe not started by services.exe, lsass.exe not by wininit.exe), S14 (a shell or script runner in System32 or SysWOW64 under another program's name, T1036, by the name it was built under; a program there that is not signed as part of Windows, T1554: CRITICAL when Windows has a program of that name there, a WARNING when it is really Microsoft's, when Windows keeps that name elsewhere, or when it is validly signed under a driver program's name -- DLLs, subfolders and an older genuine version are not covered), S13 (who judges signatures for Windows, T1553.003: every registration compared with a clean Windows in both views, and Windows asked about an altered program and script; a judge that lies only about an attacker's own file while its registration and DLL are Windows' own is not seen, and the 32-bit view is compared but not tested), S9 (Defender tamper/exclusions, ASR rule state), S18 (AMSI bypass, BYOVD drivers), S16 (1102 log clear: CRITICAL when written under this PC's own name, more than 24 hours after the oldest install date this PC records, or on a PC renamed more than 24 hours after that date; a WARNING naming both names and the install date only when written under another name within that window -- the shape of image preparation. The oldest date spans feature updates, which reset the current install date: it reads each Source OS key too. Residual: an administrator-level intruder who rewrites every install-date record and the rename history can still make a clear read WARNING -- still a counted finding, with the dates printed; Event 104 names the log it cleared and follows the same test) |
| Credential Access | Strong | S12 (LSASS PPL, WDigest, NTLM, Credential Guard; a copy of LSASS recorded in the Security log as Event 4688, lsass.exe created by lsass.exe), S4 (a copy of LSASS running now), S16 (4769 and 4776 events are listed for the reader, not graded: Kerberoasting T1558.003 is in the not-yet-detected set), S18 (browser/cloud cred stores) |
| Discovery | Partial | S4 lists running processes and grades their paths, which is not detection of an adversary's discovery. S17 lists 4688 discovery commands (nltest, dsquery, ntdsutil) for the reader but does not grade them: T1087, T1082 and T1016 are in the not-yet-detected set |
| Lateral Movement | Yes | S10 (SMBv1, RDP/NLA, WinRM), S18 (OpenSSH Server running; Section 10 only lists the service), S17 (portproxy). PsExec-style pipes are matched only as C2 pipe names: SMB admin shares, T1021.002, are in the not-yet-detected set |
| Collection | Partial | S14 (staging dirs, ADS; an archive made on this machine -- no Mark of the Web -- in a staging folder that is password-protected, split into volumes, or packs credential files, T1560, with ZIP/RAR/7z/CAB headers parsed from the format owners' specifications) |
| Command & Control | Strong | S3 (connections, DNS cache, hosts), S18 (C2 pipes/domains, VT IP reputation). Tunneling tools are matched by name against the IOC lists (process, service, file path, domain), not by behaviour: protocol tunneling, T1572, is in the not-yet-detected set |
| Exfiltration | Partial | S5 (a BITS job queued to upload a local file off the machine, T1048), S3/S18l (connections + IP reputation); no DLP / content inspection |
| Impact | Strong (ransomware) | S18 (precursor commands T1490, extension survey T1486, encryptor hashes) |

Reconnaissance and Resource Development are attacker-side tactics with no
endpoint footprint to audit; they are out of scope by nature.

## Coverage by threat class

| Threat class | Coverage | Notes |
|---|---|---|
| Ransomware | Strong | Precursors, extensions, hashes, services, tasks for LockBit, BlackCat/ALPHV, Akira, RansomHub, Qilin, Play, Royal, Black Basta, Rhysida, Medusa, more |
| Nation-state APT | Strong | 12 named groups (Volt/Salt/Flax/Linen/Violet Typhoon, Forest/Midnight Blizzard, Sandstorms, Lazarus/DPRK Sleets, APT29, Scattered Spider) |
| C2 frameworks | Strong | Cobalt Strike, Sliver, Brute Ratel, Havoc, Mythic, Nighthawk, PoshC2, Merlin — pipes, domains, hashes, IP reputation |
| Credential theft | Strong | Mimikatz/LSASS/PtH/Kerberoast/NTLM-relay detection plus hardening-state audit |
| Infostealers / loaders | Good | Process IOCs (Lumma, StealC, Rhadamanthys, DarkGate, PikaBOT, Latrodectus, HijackLoader), browser cred-store access, malicious browser-extension inventory (T1176) |
| LOLBin abuse | Strong | 64 command-line patterns + Event 4688 download-cradle sweep |
| BYOVD / EDR killers | Strong | Known vulnerable drivers by name and SHA256 |
| Supply chain | Partial | Installed-software inventory, driver/service Authenticode gating, rogue root certs (judged by when Windows wrote each root; the AuthRoot store is not read, and an administrator can rewrite a key's write time), VT hash reputation, and Section 18 indicators of named 2024-2026 npm, PyPI and vendor-update compromises (paths, Run values, tasks, command lines, C2 hosts, Windows program hashes) — cannot vet vendor build pipelines; a payload with no fixed path (JavaScript in `node_modules`) is seen only by the few script names 18g lists, one that runs only from memory or talks only to an IP address leaves nothing these lists name, a C2 resolved through the payload's own resolver never reaches the DNS cache (node-ipc), and Open VSX / VS Code extension campaigns (GlassWorm) are not covered: their write-ups could not be read from the session that built the lists |
| Phishing / social engineering | Partial | Detects artifacts (HTML smuggling, AiTM token-cache touches, staged payloads) and audits the macro/MOTW/SmartScreen/ASR settings that blunt malicious attachments; cannot stop a user clicking |
| Cloud / identity token theft | Partial | Azure/AWS/GCP/kubectl credential-file presence and recency; tenant-side (Entra/M365) auditing is out of scope |
| Network MitM / rogue infra | Limited | hosts file (graded by effect: blackholed security/update domains, public and private redirects, local-only dev-tooling names), ARP table, portproxy, DNS cache; no traffic capture, no router/SOHO visibility |
| Rootkits / firmware | Partial | Secure Boot state, driver signing, known BYOVD by name+SHA256, cross-API rootkit discrepancy check, and a boot-chain CONFIG audit (Sec 13 `boot_chain_check.ps1`: bcdedit integrity flags nointegritychecks/bootdebug/kernel-debug, Secure Boot setup mode, dbx revocation-list population, HVCI state — T1542). Hard ceiling stated in the report: a user-mode tool audits boot-chain configuration and known-bad indicators, it cannot scan firmware or trust it — a kernel/firmware implant can defeat user-mode auditing |
| Zero-days / novel malware | Inherent limit | Detection is IOC- and configuration-based plus some behavioral signals (events, staging paths); unknown tooling with no known indicators can evade it |
| Stalkerware / intimate-partner surveillance | Good | Section 10 `tools/stalkerware_check.ps1`: accounts hidden from the sign-in screen (T1564.002), silent RDP shadowing (T1113), a camera/microphone/location consent inventory with last-used times (T1125/T1123), and known consumer monitoring/spouseware products by process, service, install entry and task. Models an attacker who wants the *person*, not the machine — usually signed, commercial software working as designed, which the rest of the audit walks past. Findings are worded as "present, do you know about this?" rather than as accusations, because these products are also sold legitimately for parental and workplace monitoring |
| Insider threat / DLP | Out of scope | No content inspection or user-behavior analytics |
| DoS / availability attacks | Out of scope | Nothing to audit at endpoint level |
| Mobile, IoT, macOS, Linux, Server | Out of scope | Windows 10/11 client editions only (Server is explicitly blocked, INIT 4) |

## Non-goals

doze_sec is **not** an antivirus, EDR, or firewall and does not block
anything in real time. It does not auto-remediate (remediation requires the
user to review and flip an explicit gate). It audits one endpoint at a time;
it is not fleet management. If you need real-time protection, keep Defender
(or another AV), the firewall, UAC, and SmartScreen enabled — Sections 8, 9,
and 13 verify exactly that.

## Inherent limitations

- **Point-in-time**: a clean audit means clean *now*; re-run on a schedule
  and after any suspicious event. Differential analysis narrows this
  considerably: `-baseline` captures a snapshot of security-relevant state
  (kernel drivers with hashes, services, scheduled tasks, autorun/persistence
  values, listening ports, local administrators, root CA certificates), and
  every later run automatically reports what is **NEW**, **CHANGED** or
  **REMOVED**. This is the tool's strongest answer to a targeted or
  state-level actor: static rules can only match tooling somebody has already
  catalogued, whereas a new driver, service, admin, listening port or
  persistence value that was not present last week is suspicious regardless
  of whether a signature exists for it. False positives are controlled by
  signature-gating new binaries (a validly Microsoft-signed addition is
  reported as an expected update, not raised) and by reporting removals as
  informational. **Limitation, stated in the report itself:** a baseline
  captured on an already-compromised machine records the implant as normal,
  so it detects change from the moment of capture forward and is not a
  clean-room reference -- capture it as early in the device's life as
  possible.
- **IOC freshness**: indicator lists age. INIT 10/14 warns when upstream
  lists are stale (>60 days); refresh with `-updateTTP` (or `-importTTP`
  offline). A stale list silently narrows detection.
- **Admin vs non-admin**: `doze_sec_noAdmin.bat` defers Security-event-log
  and several deep checks (`[DEFERRED]`, exit code 6). Full coverage
  requires the admin variant.
- **Graceful degradation can be silent outside Section 18**: Section 18's
  file-based IOC sub-checks print `[WARNING] ... NOT performed` and raise a
  gap row (counted in the TOP FINDINGS COVERAGE NOTE) when an IOC list is
  missing or an enumeration fails, but probes in other sections can still use
  `-ErrorAction SilentlyContinue` and can come back empty rather than
  failed on a locked-down host.
- **DNS check is cache-only**: a C2 domain never resolved on the host (or
  flushed) leaves no cache entry.
- **VirusTotal checks are opt-in** (`-vt` + API key) and rate-limited on
  the free tier.
- **User-profile path heuristic is signature-gated to cut false positives**:
  scheduled tasks and processes whose binary lives under `%AppData%` are
  flagged `[CRITICAL]` only when that binary is *not* validly
  Authenticode-signed; validly-signed per-user updaters (Brave, Chrome,
  Zoom, Teams) are reported `[INFO]` instead. `\Temp\`, `\Downloads\`,
  `\Users\Public\`, and `\ProgramData\update` stay `[CRITICAL]` regardless
  of signature. Trade-off: malware that runs validly-signed (stolen or
  abused cert) from `%AppData%` is downgraded to `[INFO]` — Section 18's
  IOC hash/name sweeps and the cert-validation checks remain the backstop
  for that case.
- **Trust anchor**: the audit runs on the host it inspects. INIT 9/14's
  VirusTotal self-integrity pre-flight hash-checks the binaries the audit
  depends on, but a sufficiently privileged implant can lie to any
  user-mode tool. The audit now at least TRIES to catch the lie:
  `tools/cross_api_check.ps1` (Section 17) reads processes, services and
  scheduled tasks through independent paths -- .NET/`NtQuerySystemInformation`
  vs WMI vs `tasklist.exe`; SCM vs WMI vs the raw `Services` registry;
  Task Scheduler vs the raw `TaskCache` hive -- and reports any persistent
  disagreement as a rootkit indicator (T1014). Hooking is applied per code
  path, so an implant that hides a process from one enumeration rarely hides
  it from all three. Every candidate is re-verified after a settle so ordinary
  process churn does not produce false positives. The same check detects
  Tarrask-style hidden scheduled tasks (HAFNIUM, T1053.005): a task whose
  `TaskCache\Tasks\{GUID}` entry has no `SD` value is invisible to
  `schtasks.exe` and the Task Scheduler UI while still running.
  `tools/module_inspect.ps1` (Section 4) closes the complementary blind spot
  -- an implant injected into a signed host process touches no registry key
  and no autorun, so the DLLs actually loaded inside running processes are
  inspected for staging-path origins, unsigned/invalid signatures, and
  non-Microsoft modules inside core security processes (lsass, winlogon,
  services, csrss, smss, wininit). Neither check can defeat a competent
  kernel implant that hooks every path consistently, but both raise the cost
  and catch the common cases. Because of the residual limit, a clean result
  is never presented as a safety guarantee: every report opens with a **READ THIS FIRST** block
  stating plainly that on-host user-mode auditing cannot be authoritative
  against a kernel-level implant, and closes with a **COVERAGE & CONFIDENCE**
  block reporting how many checks were skipped and whether Windows auditing
  was even enabled. At-risk users (journalists, activists, abuse survivors)
  are warned that running or remediating may alert an operator with remote
  access, told to preserve evidence before changing anything, and pointed to
  free expert help (Access Now Digital Security Helpline, Coalition Against
  Stalkerware, Citizen Lab). Protecting people means never letting the tool
  imply more assurance than it can deliver.
- **Detections depend on auditing being ON**: many Section 16 event checks
  read Security events (4688/4624/4720/1102) that stock Windows does not
  generate by default. Section 16 now runs `tools/audit_policy_check.ps1`,
  which reports (by locale-independent subcategory GUID, plus the
  command-line-inclusion registry key) when process-creation, logon, or
  account auditing is off -- so a clean event-log result is understood as
  "clean AND recorded", not "clean because nothing was watching".

- **What the parent rule cannot see.** Section 4 flags a Windows
  system-process name started by a parent Windows never uses (an
  svchost.exe started by anything but services.exe, an lsass.exe by
  anything but wininit.exe), a second wininit, services, lsass or LsaIso
  (or a second csrss or winlogon in one session), and a session-0 process
  outside session 0. Where the rightful parent cannot exit, anything else at
  its PID is a finding. A parent that is one process (System at PID 4,
  smss, wininit, services) is accepted on its name, a winlogon.exe only when
  it is the one in the child's session, and an svchost.exe only when it is
  older than the child; where a parent exits by design, a reused process ID
  is told from the real parent by creation time, as Microsoft documents for
  Win32_Process, and only while the clock is seen not to have moved backward
  since boot. csrss, wininit and winlogon are graded by count, never by the
  clock. Three things are out of reach:
  - an implant started with a forged parent process ID (T1134.004, parent PID
    spoofing) records services.exe as its parent, and nothing the audit
    reads afterwards can tell;
  - a dropper that starts taskhostw.exe or sihost.exe and exits leaves only
    a counted "parent is no longer running" line, because the service host
    that rightly starts those can restart;
  - process-isolated Windows containers run their own smss, csrss,
    wininit, services and lsass on the host. Where the kernel reports each
    process's server silo (Windows 11 22H2+ and Server 2025) they are graded
    inside their own container, and named in an `[INFO]` line; on older
    builds, or a token that cannot open them, they are graded as host
    processes and the rule can flag them (the report says the membership
    could not be read). The silo is a false-positive guard, not a barrier:
    an administrator can run a container, so a system-named process inside
    a process-isolated container is graded within it (one of each per
    container) and named, not flagged -- the path rule still applies to it,
    and LsaIso.exe is never credited. Sandboxie-Plus starts a
    sandbox's COM servers from its own DCOM launcher and the rule can flag
    those (both catalogued in `tests\benign_corpus.txt`). A child of a service host on
    a machine whose clock stepped backward after boot is counted as not
    graded rather than flagged.

- **A copy of LSASS.** Tools that dump credentials can copy LSASS (process
  snapshotting or reflection) and read the copy, so LSASS itself is never
  read. Section 4 names a running copy -- a system process whose parent has
  its own name and image; LSASS CRITICAL, any other WARNING (an error report,
  or code injection by forking). But such a copy lives for seconds, so the
  live snapshot will almost never see one. Section 12 reads the record the
  copy leaves: Security Event 4688 with lsass.exe created by lsass.exe. What
  it cannot see:
  - with process-creation auditing off there is no 4688 record at all; the
    check says so (`[SKIPPED]`) and Section 16 raises the auditing gap;
  - a copy older than the Security log's oldest record is gone with it; the
    OK line names the span the log covers, and a newest record more than an
    hour old is stated (nothing recorded since: auditing likely off now);
  - a copy made with the image reference released (PSS_CREATE_RELEASE_SECTION)
    has no image path to compare; Section 4 then needs the name alone, which
    it accepts only where a path is unreadable;
  - a standard-user token cannot read the Security log: deferred, counted.
  With LSA Protection on, a user-mode tool cannot copy LSASS at all.

- **The records that remain after an LSASS read, and what each cannot see.**
  Section 12 reads two more sources, because the live snapshot and the
  process-creation record can both miss a copy that lived for seconds:
  - **Defender's own events for its rule against reading LSASS memory**
    (1121 blocked, 1122 audited). Microsoft documents that this rule raises
    no alert and no notification, so this log is the only local record. It
    exists only while the rule is on, so with the rule off or not configured
    the check prints `[SKIPPED]` and raises nothing -- Section 9 raises the
    rule's state, and an empty log then means nothing. A program excluded
    from the rule can read LSASS leaving no event at all, so the per-rule
    exclusions are read and raised. A standard-user token is refused both
    the log and those exclusions (Defender's own settings deny it), and each
    refusal is a counted deferral there, never a row; elevated, each is its
    own raised gap, worded for what could not be read. Which of the event's two fields names
    the accessing program is not fixed (a real capture has them the reverse
    way round from the public detection rule), so whichever is not lsass.exe
    is reported, and when neither is, both are printed as unresolved.
  - **The settings that would have Windows write LSASS's memory to a file**
    (silent-process-exit monitoring, Windows Error Reporting local dumps) and
    any such file where they point. These persist whatever the auditing
    state. Values are graded, never the key: Microsoft documents an
    `AuditLevel` value under the same key for LSA protection's audit mode,
    on by default on Windows 11 22H2+. A program that dumps LSASS without
    asking Windows leaves none of these settings -- only, perhaps, the file,
    and only where this check looks, which its all-clear line names.
  - Out of reach, and deliberately not read: the Security log's object-access
    records (4656/4663) from the SACL Windows ships on LSASS. That
    subcategory is off by default, Microsoft describes the events as
    high-volume with "little to no security relevance and are hard to parse
    or analyze", and nothing establishes what a snapshot-based read leaves
    there. Section 16's audit-policy block names that subcategory as context,
    so a reader knows when this evidence is not being kept, and the audit
    does not pretend to read it.

## Getting full protection value

1. Run `doze_sec.bat` as Administrator (not the noAdmin variant) on a
   regular cadence and after anything suspicious.
2. Use `-vt` with a VirusTotal API key for hash and IP reputation.
3. Refresh threat intel with `-updateTTP` (or `-importTTP`) when INIT 10/14
   reports stale lists.
4. Read the TOP FINDINGS block first; treat `[CRITICAL]` entries as
   incident-response triggers, not chores.
5. Keep the platform protections the audit verifies (Defender, firewall,
   UAC, Secure Boot, BitLocker) enabled — they are the prevention layer.

## Known detection gaps (roadmap candidates)

Found during the v7.1 coverage review; tracked for future work:

- **Exfiltration beyond the BITS upload job.** Section 5 now grades a BITS
  job whose direction is Upload (T1048), which is this tactic's first real
  coverage, and three neighbours are deliberately still open. *Exfiltration
  to a web service* (T1567 -- a transfer to consumer cloud storage) is not
  attempted: it needs a list of cloud destinations, and there is no
  first-party source for one, so any list would be a guess that ages badly.
  *Archive Collected Data* (T1560) is now graded in Section 14
  (`tools/archive_staging.ps1`): an archive in a staging folder that carries
  no Mark of the Web -- so no browser fetched it; it was made or copied here
  -- and is password-protected, split into volumes, or packs a
  credential-class file. The headers of ZIP, RAR 4.x/5.0, 7z and CAB are
  parsed from the format owners' own layouts, nothing but a 7z's own header
  is decompressed, every count read from a file is bounded by the bytes that remain (a crafted
  header cannot hang the audit), and the judgement rests on the mark: a
  downloaded archive is context, a plain local zip is context, a password or
  (outside Downloads) a volume set made here raises, both together is
  CRITICAL -- and a mark does not clear the strongest shape where no browser
  saves a download, since anyone can write it. What it states rather than
  guesses: a 7z made with a password but without header encryption has a
  compressed header, which is decoded (LZMA, the 7-Zip default; capped at
  256 KiB of header, 10 seconds each and 30 seconds per run, smallest first,
  CRC-checked) to read its coders and names -- a header coded otherwise,
  larger than the cap, failing its CRC, not decoding or not reached in that
  time, or naming a coder this audit cannot place, is named as not
  determinable (never clean); an
  archive the OneDrive sync client, curl or a torrent client fetched carries
  no mark and so reads as made here (the corpus names those twins); entry
  names are read from ZIP, RAR and 7z headers, contents never;
  a renamed archive is found by signature up to a declared probe cap; a
  self-extracting program is read when its archive sits in the first 64 KiB
  past its code (the PE overlay, per Microsoft's PE format) or in padding
  inside its certificate table, every candidate graded and the most severe
  kept (a cabinet or ZIP must pass its own structure check; a 7z or RAR CRC
  only breaks ties, since a zeroed CRC must not hide one); it is left out when it is
  validly signed by its publisher and the archive is not in the certificate
  table (an installer; appending an archive after signing breaks the
  signature, and a signature that cannot be checked counts as unsigned); a
  program whose header cannot be read is declared NOT checked; files deeper
  than the stated depth,
  an SFX whose archive lies further in or inside its resources (IExpress),
  and archives inside archives are not examined, and the report says so.
  The records BITS leaves BEHIND a job are now read (Section 5,
  `tools/bits_history.ps1`), and the disagreement among the write-ups was
  answered by not depending on any of them: the field names come from the
  machine's own provider schema and the roles from the values' shapes. What is
  still not read there is the BITS **job-store database**
  (`%ALLUSERSPROFILE%\Microsoft\Network\Downloader\qmgr.db`), which forensic
  tooling parses for jobs the log no longer mentions. Its format is
  undocumented, so parsing it from Windows PowerShell 5.1 would be a guess
  about a binary layout -- exactly the kind of thing this check was built to
  avoid -- and it stays out until there is a first-party description of it.

- ~~Attack Surface Reduction (ASR) rule state and Office macro policy
  (`VBAWarnings`, Mark-of-the-Web handling) are not explicitly audited.~~
  **Closed:** Section 9 now audits all 19 documented ASR rules by name and
  mode and warns when key rules are not in Block mode; Section 13 audits
  per-app `VBAWarnings` and `blockcontentexecutionfrominternet`,
  `SaveZoneInformation` (MOTW preservation), and SmartScreen state.
- ~~Exit code does not distinguish `[CRITICAL]` from `[WARNING]` (both
  roll up to 2); calling automation cannot triage on exit code alone.~~
  **Closed:** exit code 8 = audit complete with CRITICAL findings
  (the dashboard's ACTION REQUIRED verdict); 2 remains warnings-only.
  Until 2026-09-20 this held only with `-noConsoleLog`: the default
  console-log re-exec handed the code back through a file written as
  `echo %EXIT_CODE%>file`, which cmd reads as a handle redirect, so every
  such run exited 0. The full-run CI job now compares the process exit
  code with the `EXIT CODE:` line the report prints.
- ~~Browser extensions are not inventoried (only credential-store access
  times).~~ **Closed:** Section 15 runs `tools/browser_extensions.ps1`
  (MITRE T1176) — inventories Chrome/Edge/Brave/Vivaldi/Firefox extensions
  for the current user and flags sideloaded/developer-mode/non-store
  add-ons, malware-favored permissions (nativeMessaging, debugger, proxy,
  *Capture), broad host access combined with interception permissions, and
  policy force-installs; a locked/corrupt profile reports `[SKIPPED]`.
- **Active DNS probing — split into a safe half (shipped) and a risky half
  (still deferred by design).**
  - *Cache-only baseline:* Section 18f checks for known-bad C2 domains by
    reading the machine's local DNS resolver cache (`ipconfig /displaydns`).
    It only sees domains the host has *already* looked up recently; cache
    entries expire (TTL) and a reboot/flush clears them — so a C2 domain
    never resolved, or aged out, leaves no cache evidence.
  - *Safe active probe — SHIPPED behind `-dnsprobe` (Section 3,
    `tools/dns_probe.ps1`):* the audit actively resolves a fixed list of
    *legitimate* Windows/Defender/connectivity domains and flags any that
    fail to resolve or resolve to a non-public IP — the signature of malware
    blackholing update/AV traffic via a DNS or HOSTS hijack (T1562.001). It
    queries only known-good infrastructure, so it sends **no** outbound
    lookups to attacker domains. Off by default; opt-in like `-vt`. A probe
    in which *nothing* resolves (offline, VPN down, resolver unreachable)
    is reported `[SKIPPED]` / NOT VERIFIED rather than as nine blackholes;
    only selective failure, or a null-route/loopback/private answer, is
    the hijack signature and raises.
  - *Risky active probe — still DEFERRED by design:* resolving the
    `ioc_domains.txt` C2 entries themselves would generate outbound DNS
    queries *from the audited host to attacker-controlled infrastructure*.
    That can tip off an operator that the host is being investigated and
    trips the organization's own network IDS/DNS-monitoring (the audit would
    manufacture the very "host contacted C2" alert it is supposed to find).
    Not implemented; if ever built it must be its own explicit opt-in,
    ideally resolved only against a trusted internal resolver or restricted
    to sinkhole-safe lookups. Until then, C2-domain detection stays
    cache-only (18f) by design.
- ~~Sub-check failures suppressed by `-ErrorAction SilentlyContinue` could
  be surfaced as `[SKIPPED]` instead of appearing clean.~~
  **Closed for Section 18 and the highest-severity Section 1-17 sites:**
  Section 18's missing-IOC-list and failed process/pipe/service/DNS
  enumerations emit `[SKIPPED]` with a TOP FINDINGS COVERAGE NOTE;
  Section 4 (process/LOLBin/RMM) now enumerates via CIM with `[SKIPPED]`
  on failure (no longer wmic-dependent — removed in Win11 24H2+, the
  same false-clean class); Section 9 Defender exclusion checks report
  `[SKIPPED]` when `Get-MpPreference` fails (Defender off / third-party
  AV) instead of "no exclusions". A follow-up extended `[SKIPPED]` to the
  genuine false-cleans in the rest of the audit body: Section 5 IFEO
  debugger-hijack scan, Section 7 unquoted-service-path scan, Section 14
  Temp ADS scan, the Cobalt-Strike and next-gen-C2 named-pipe checks
  (catch now emits `[SKIPPED]` so it counts in the COVERAGE NOTE), and
  the three Section 17 WMI permanent-subscription checks (which also
  fail closed if `Get-WMIObject` is unavailable, e.g. under PowerShell
  7). Since 2026-10-03 the checks that are tools print `[WARNING] ... NOT
  performed` and raise their own gap row; `[SKIPPED]` is kept for gaps that
  raise nothing. The last six inline lines that printed an unraised
  `[SKIPPED] ... NOT performed` (Section 4's suspicious-path, LOLBin and
  masquerading checks when the process list or the matcher failed, and
  Section 17's VPN-client listing) raise a gap row since 2026-11-21, and so
  does a scheduled-task list that could not be read. Three checks were once listed here as "intentionally left
  as plain `[OK]`", and each was wrong -- a silenced read printed an
  all-clear: the Section 5 HKEY_USERS Run-key walk (now
  `tools/persistence_eval.ps1 -Part OtherAccounts`), the Section 3 proxy
  block (now `tools/proxy_check.ps1`, below) and the Section 17 RMM checks
  (now `tools/rmm_check.ps1`, below).
  Probes elsewhere may still degrade silently, but
  the high-value verdict checks across Sections 4-18 now fail visibly.
- ~~The Section 18 ransomware-extension walk, and the browser credential-store
  and token-cache listings, silenced their errors and printed `[OK]` past
  folders they could not read.~~ **Closed:** `tools/file_walk_check.ps1
  -Check RansomExt|TokenCache|CredStores`. Residual: the ransomware walk
  looks three folder levels into the profile, Public and TEMP (the line says
  so), matches a fixed list of extensions, and does not see ransomware that
  keeps the original extension or encrypts other drives.
- ~~Section 5 listed other accounts' Run/RunOnce values as `[INFO]` and
  graded none of them, printed `[OK]` when HKEY_USERS or a key could not be
  read, hid any value named PS*, and never saw an account that was not signed
  in.~~ **Closed:** `tools/persistence_eval.ps1 -Part OtherAccounts` grades
  every other account's Run keys with the same rule as HKCU and raises an
  unreadable key as a gap (a deferral on a standard-user token, which
  another account's registry denies by design). With `-readSignedOut`
  (opt-in, elevated, never `-readonly`) it reads a signed-out account from a copy of its `NTUSER.DAT`
  taken from a Volume Shadow Copy, mounted under `HKU\dz_sec_*` and
  unmounted again; the account's own file is never opened. With VSS
  disabled that account is a raised gap. The same tool's HKCU/HKLM loop no longer skips a key it
  could not read. Residual: Run and RunOnce only, not every per-user
  persistence location (Startup folder, scheduled tasks and services are
  read elsewhere; a signed-out account's Startup folder and per-user COM
  hijacks are not); a run without `-readSignedOut`, a `-readonly` or a standard-user run names signed-out
  accounts without reading them.
- ~~Section 13's Sticky Keys check graded only the signed-in user's setting
  while saying "activates at login screen", and printed `[INFO] ... not set
  in registry` for a read that failed; Section 18's system-DLL check counted
  a signature it could not read as unsigned and passed any valid signer whose
  name contained "Microsoft".~~ **Closed:** `tools/sticky_keys_check.ps1`
  grades the logon screen's own setting (`HKEY_USERS\.DEFAULT`; absent is
  Windows' default, on) and lists the user's as INFO; an unread key is a gap.
  `tools/system_dll_sig_check.ps1` requires a valid `O=Microsoft Corporation`
  signature, lists every other status as the WARNING with the file's
  details, and raises a signature it could not read as a gap. Residual: nine
  names in four folders only, not every directory a program searches; and a
  valid chain to an attacker-installed root CA with that organisation name
  would pass (the old check had the same weakness).
- ~~Section 13's Secure Boot check printed `[INFO] Secure Boot query not
  supported (may be legacy BIOS)` for any failure, on any token, and the
  no-admin bat skipped it; Section 17's password-spray check printed `[INFO]
  No 4625 events or insufficient privileges` for a Security log it could not
  read, and its standard-user deferral was never counted.~~ **Closed:**
  `tools/secure_boot_check.ps1` reads the firmware type (GetFirmwareType),
  `Confirm-SecureBootUEFI` when elevated and the boot-time registry record
  `UEFISecureBootEnabled` on any token; off is the WARNING, legacy BIOS the
  INFO it was, and a state nobody could read a raised gap.
  `event_scan_check -Check Spray` reads 4625 account names from each
  record's own fields, raises an unreadable log as a gap and counts a
  standard-user refusal as a deferral. Residual: the spray rule still looks
  at the newest 200 failures whatever their age (the line states the span),
  and a spray that stays under eleven names is not graded. On a
  standard-user token Secure Boot is read from the registry record alone,
  which an administrator can rewrite; elevated, the firmware's own setting
  decides and a disagreement is printed.
- ~~Section 7's unquoted-service-path scan printed a bare table with no
  severity and raised nothing, matched a space anywhere in the command line
  (arguments included), read Win32_Service (which leaves out a service whose
  DACL denies the token), and printed an unraised `[SKIPPED]` when the query
  failed -- the `[SKIPPED]` listed as a fix earlier in this file was not
  one.~~ **Closed:** `tools/unquoted_service_check.ps1` reads each process
  service's ImagePath from the registry, finds the places Windows tries before
  the real program (`<prefix>.exe` for each space in the program's own path),
  and grades by exploitability: a file already at one of them is CRITICAL
  (T1574.009), a folder whose permissions let a non-administrator create a
  file is a WARNING, an admin-only folder is INFO. A Services key that could
  not be listed is a raised gap; a service key refused to a standard-user
  token is a counted deferral. The search order is Microsoft's documented
  one (a prefix is tried as-is when its last component has a dot, with .exe
  appended when not), so a service path with no .exe and arguments never
  reads its own program as planted. Any principal other than SYSTEM,
  Administrators, TrustedInstaller and the per-service NT SERVICE accounts
  that may create a file, rewrite the folder's permissions or owns the
  folder counts; a folder that does not exist yet is judged by the nearest
  one that does, where creating a subfolder counts. A folder whose
  permissions could not be read is a gap, never "only administrators".
  Residual: deny entries are not subtracted (the safe direction, said in the
  line); an NT SERVICE account with write access is not counted; a \??\ or
  relative service path is counted as not graded; and a scheduled task's or
  Run key's unquoted path is not graded here.
- ~~Section 17 decided whether portproxy rules exist by finding the English
  column header "Listen" in netsh's output, so a rule on a non-English Windows,
  or a netsh that failed, printed `[OK] No netsh portproxy rules.`; the
  no-admin bat skipped the check on a standard-user token.~~ **Closed:**
  `tools/portproxy_check.ps1` reads the rules from
  `HKLM\SYSTEM\CurrentControlSet\Services\PortProxy\<kind>\tcp`, where netsh
  stores them (CI adds and deletes a real rule with netsh and finds it there),
  for all four kinds. Any rule is the counted WARNING (T1090), each listed
  listen -> connect with whether its port is listening; an empty leftover key
  is no rule; a key that could not be read is a raised gap, or a counted
  deferral when a standard-user token is refused. The dashboard tile states
  that verdict (WARN, as the section) instead of re-running netsh and grading
  CRIT. Residual: other ways to relay traffic (an SSH or RDP tunnel, a
  third-party relay, a `netsh interface portproxy` rule added and removed
  between audits) are not seen by this check.
- ~~Section 3 listed the proxy settings with no severity, printed `[OK] No
  proxy settings in registry` when the Internet Settings read failed, read
  only the audit's own account, and never read the machine-wide WinHTTP
  proxy.~~ **Closed:** `tools/proxy_check.ps1`. A proxy server or
  auto-config script in effect, for the audit's account or any other
  signed-in account, is a counted WARNING (T1090) naming the account and the
  store; for the audit's own account Windows is asked what is in force. A
  Group Policy machine-wide setting (ProxySettingsPerUser=0) is graded in its
  place. The WinHTTP proxy (64-bit and WOW6432Node) is a WARNING of its own.
  A key or record that could not be read is a raised gap; another account's
  registry refused to a standard-user token is a deferral. Residual: a proxy
  set inside a browser's own settings (Firefox keeps its own), a per-app
  proxy, an environment-variable proxy (`HTTP_PROXY`), and the proxy of a
  signed-out account are not read; for other accounts only the default
  connection's record is read, so a proxy set only on a VPN or dial-up
  connection of theirs is not seen; automatic detection (WPAD) is reported,
  not followed, so a hostile WPAD answer on the network is not seen. Section
  18h no longer lists `AutoConfigURL`: it raised the same value a second
  time, and contradicted Section 3 under a machine-wide policy.
- ~~Section 18h, the registry IOC match, wrapped every lookup in an empty
  `catch{}`, so a listed key this account could not read, or an entry under
  a hive it cannot read, was dropped and the block printed `[OK]`.~~
  **Closed:** each such entry is named and raised as `NOT performed in
  full`, beside any match, on every token. A missing key is an answer.
  Values are matched by exact name, no longer through `Get-ItemProperty`'s wildcards. Residual: the list
  names keys under HKLM and HKCU only; another user's hive is not read.
- ~~The Section 13 Office macro policy check silenced every read and skipped
  an Office version whose key it could not see, so a key it could not read
  printed "[INFO] ... defaults apply"; it read two of the three places Office
  takes the setting from, and not Project or Visio.~~ **Closed:**
  `tools/office_macro_check.ps1` reads Cloud Policy, Group Policy and the
  user's own setting in the order Office applies them, grades the one in
  force, and raises an unread source above it as a gap. It reads the audit
  account's own settings and, when elevated, those of every other account
  signed in at the PC. Residual: an account that is not signed in is not read
  (its registry is not loaded); a standard-user token cannot read other
  accounts at all (it says how many sessions it saw). Outlook's own macro
  setting is not graded. (Trusted Locations, once named here, are now read:
  below.)
- ~~Office Trusted Locations, folders whose macros Office runs with no prompt
  even in files from the internet, were not checked, nor Office's record of
  documents whose macros a person enabled.~~ **Closed:**
  `tools/office_macro_check.ps1 -Part Trust` reads every Trusted Location from
  Cloud Policy, Group Policy (per app and for all apps), the user's setting and
  the machine-wide keys, for the audit's account and every other signed-in
  account. Any entry that is not one of Office's own defaults (Microsoft's
  published tables) is a counted WARNING naming the path, the source and a
  risky shape (Downloads, Temp, a share, the profile, a drive). A network entry
  Office ignores, and every entry under a policy that disables all trusted
  locations, are said and not graded. Each Trusted Documents record whose
  macros were enabled is listed; one for a file in Downloads, Temp or an email
  attachment cache is a WARNING. Residual: the record layout is documented by
  forensic practice, not by Microsoft; a Trusted Publisher certificate, an
  add-in, and the contents of XLSTART and Word Startup are not read; a
  signed-out account's settings are not read. A default is recognised only
  under the account's own AppData and this PC's Program Files (never another
  profile, another drive or a `..` path), so an 8.3 short path or an AppData
  redirected where neither is read raises as non-default. The three policy
  switches are read under the value names the DISA Office STIG checks quote
  from the ADMX (allownetworklocations, alllocationsdisabled, and "allow user
  locations" for the policy-only setting); Microsoft's page names the
  policies but not their values. Two things that can put an entry out of
  force are not read, so such an entry is still graded (the safe direction):
  the user's own "disable all Trusted Locations" checkbox, and a mapped drive
  (a network location Office may ignore). Under the policy-only setting, a
  machine-setting entry is still graded, as Microsoft does not say whether
  Office honours it.
- ~~A running or installed remote-access tool (AnyDesk, TeamViewer,
  ScreenConnect and others) was printed and counted nowhere: three checks
  (Sections 4 and 17) used tags outside the severity vocabulary, a substring
  match ("Atera" inside "Lateral"), product names that are not process names,
  and a silenced registry read.~~ **Closed:** `tools/rmm_check.ps1`, in
  Section 4, from that section's own process snapshot and the Uninstall
  keys. Running and installed are each a counted WARNING (owner's decision)
  that names the file and its signer. Residual: the product table is names,
  not proof -- a renamed binary or an unlisted product is not caught, and a
  portable copy that was never installed is seen only while it runs.
- ~~The AMSI-bypass and Event 7045 checks (Section 18), the Script Block
  listing (Section 16), the accessibility IFEO checks (Sections 13 and 17)
  and the OpenSSH Server check (Sections 10 and 18) printed `[OK]` when the
  event log, registry key or service manager did not answer.~~ **Closed:**
  `tools/event_scan_check.ps1`, `tools/accessibility_backdoor_check.ps1` and
  `tools/sshd_check.ps1` separate "answered: nothing there" from "did not
  answer" and raise the second. Residual: the AMSI check matches text
  patterns in Script Block events, so it sees only what PowerShell logged
  (little, when Script Block Logging is off -- the line says so). The nine
  further blocks of the same class listed then have all been closed since
  (`docs/design/backlog.md`, "The per-block search").
- ~~On a standard-user token the ASR check graded the rule list Defender
  showed that token, so a masked (empty) answer read as "No ASR rules
  configured" and raised a row.~~ **Closed:** `tools/asr_rules_check.ps1`
  grades a rule only where a store shows it and defers a rule no readable
  store shows. Residual: the MDM value's registry name comes from the
  Policy CSP's setting name, not a first-party registry reference; if it is
  wrong, an MDM-managed standard-user run defers the rule rather than
  grading it. Elevated runs read the effective rules from Defender.
- ~~Section 9 printed Defender's detection history as a raw table, with no
  verdict and no row, so a Severe detection, or malware Defender failed to
  remove, raised nothing.~~ **Closed:** `tools/defender_detections_check.ps1`
  grades it. Not removed is CRITICAL, removed is a WARNING, unreadable is a
  raised gap, and refused on a standard-user token is a counted deferral.
  Residual: Defender keeps this history for a limited time, so an old
  detection can age out; a third-party antivirus's own history is not
  read; and Defender's verdict is only as good as its signatures.
- ~~A line in a downloaded indicator list could name a network path, and
  Section 18d and the generated CTI checks opened it: an elevated audit
  connecting to a host the list chose, offering it the signed-in account's
  credentials. A feed value could also name a cmd variable that expands to a
  quote and a command inside a generated batch line.~~ **Closed:** a path is
  opened only on a local drive, the generated line doubles `%` and refuses
  `!`, and the download merges only plain printable lines over HTTPS.
  `tools/lint_repo_integrity.ps1` keeps the repository to text files a
  reviewer can read, pinned read-only workflows, and network or run-text
  calls only in listed files. Residual: `main` is only as protected as the
  owner's GitHub account and branch settings; nothing a person downloads is
  signed, so a copy is checked against the laptop's manifest
  (`make_usb_stick`) or not at all; and a list line can still name a wrong
  indicator, which costs a false match or a missed one, never a command.
  `C:\SecurityAudit`, where the elevated audit keeps its lists, its baseline
  and the scripts its owner runs elevated, was writable by every account
  (measured: a folder made under `C:\` inherits Authenticated Users: Modify).
  `tools/outdir_guard.ps1` creates it with its rules before the audit
  touches it: only SYSTEM and Administrators write, the account that ran the
  audit reads. A folder that is there and not safe is renamed aside, as it
  is, and a new one made; so is one that reads safe but was not made by
  this tool, because what it holds cannot be vouched for. Residual: a standard user who keeps the open
  folder in use blocks the audit (it stops and says so); the renamed folder
  stays open to every account; an account that may read the new folder can
  hold a list file open so a check cannot read it (that check says so); the
  rules on `C:\` itself are not read.
- ~~On a PC with Defender real-time protection on, `tools/event_scan_check.ps1`
  was blocked by the AMSI scanner as a Trojan (its source held the bypass
  words and a textbook bypass as test data), so its four checks never ran
  on a real machine.~~ **Closed:** the text is assembled at run time,
  `tools/lint_amsi_text.ps1` keeps the contiguous form out of every file,
  and the helpers job asks AMSI to scan every `.ps1`. Residual: Defender's
  signatures change, so a file that scans clean today can be flagged
  later. The CI scan runs only when the runner's scanner detects
  Microsoft's test sample (a declared SKIP otherwise), and a field run
  still declares the miss: the tool's no-verdict backstop row, and
  Section 16's Defender event listing.
- ~~Section 10 (RDP/NLA) fell through a failed read to `[OK] RDP enabled
  with NLA.` and read only the local setting; the Section 14 and 17 file
  walks (alternate data streams, large HTML/HTA, Outlook `.msg`/`.oft`)
  silenced their errors and printed `[OK]` past folders they could not
  read.~~ **Closed:** `tools/reg_policy_check.ps1 -Check Rdp` grades the
  Group Policy value over the local one and raises an unreadable key as a
  NOT-performed gap; `tools/file_walk_check.ps1` counts and names what it
  could not read and raises it. Residual: the walks cover the current
  user's TEMP and Outlook folder only, do not follow junctions or symbolic
  links (each is named in an `[INFO]` line), and stop at a time budget (a
  raised gap when it runs out).
- ~~Section 5 (Winlogon Userinit/Shell, AppInit_DLLs), Section 11 (Script
  Block Logging) and Section 13 (UAC) read their registry values with
  `-EA SilentlyContinue`: a failed read printed `[OK]` for AppInit_DLLs and
  UAC, an unraised `[SKIPPED]` for Winlogon, and an unobserved "NOT enabled"
  for logging.~~ **Closed:** `tools/reg_policy_check.ps1` grades each from a
  four-state read, decides per value what an absent value means, and raises
  an unreadable key as a NOT-performed gap. Residual: a set `AppInit_DLLs` is
  reported whether or not Windows would load it (`LoadAppInit_DLLs`, Secure
  Boot); the line says which, and the finding stands either way.
- ~~The Section 12 WDigest and NTLM-level verdicts read their registry value
  with `-EA SilentlyContinue`, so a read that failed printed the same `[OK]`
  as a value that was absent; the dashboard re-read both and graded the
  default NTLM level as a warning.~~ **Closed:**
  `tools/cred_settings_check.ps1` separates value present, value absent, key
  missing and key unreadable. Absent is the Windows default and is said; an
  unreadable key is a raised NOT-performed gap. Residual: the audit reads the
  setting, not whether a logon since the change has already cached plaintext
  credentials.
- ~~The Section 10 WinRM verdict read `Get-Service WinRM -EA SilentlyContinue`,
  so a query that failed printed `[OK] WinRM not running.`~~ **Closed:**
  `tools/winrm_check.ps1` grades `Get-Service`. When that fails, it asks the
  service manager by name and reads only the exit code: 1060 is "not
  present", 5 on a standard-user token is a deferral, and anything else is a
  raised NOT-performed gap. Listeners on 5985/5986 are context only.
- ~~The Section 8 firewall and Section 10 SMBv1 verdicts read their cmdlet
  with `-EA SilentlyContinue`, so a query that failed printed an unraised
  `[SKIPPED]` (for SMBv1, on every standard-user run). The firewall verdict
  also read the LOCAL policy store, so a Group Policy that turned a profile
  off was not seen.~~ **Closed:**
  - `tools/firewall_state_check.ps1` grades the EFFECTIVE state from
    `Get-NetFirewallProfile -PolicyStore ActiveStore`. The `HNetCfg.FwPolicy2`
    COM API reads only the local setting, so it decides only when ActiveStore
    cannot be read. A stopped `mpssvc` service is its own finding.
  - `tools/smb1_check.ps1` lets the SMB server configuration decide, with the
    optional feature as a fallback. An installed component whose setting
    could not be read is a WARNING. The `LanmanServer` `SMB1` value is printed
    as intent and never decides.

  In both tools:
  - a state no source could read is a raised NOT-performed gap, or a counted
    deferral when an access-denied standard-user token explains it;
  - the dashboard tiles read the sections' verdicts, and the fixes trigger
    off the ledger.

  Residual: a firewall that is ON but carries an allow-all inbound rule
  reads ON here. The rule dump above it in Section 8 is where that shows.
- ~~Section 5 raw-dumped the Run/RunOnce keys and printed a bare
  `[IFEO HIT]` with no verdict, and Section 2 raw-dumped `net user guest`
  with no verdict — an encoded-PowerShell autorun, an IFEO Debugger on a
  non-accessibility binary, and an enabled Guest account all scrolled past
  as clean (issue #138, confirmed by the detection harness).~~
  **Closed:** Section 5 grades every Run and RunOnce command with
  `tools/boot_activesetup_check.ps1 -Part Run` (since 2026-12-12; before
  that `tools/persistence_eval.ps1` flagged only encoded-PowerShell /
  hidden-window / LOLBin-download content and three staging folders), and
  `tools/persistence_eval.ps1` escalates *any* IFEO Debugger value (not only the accessibility binaries
  Section 13 already escalates to CRITICAL). Section 2 evaluates the Guest
  account by well-known SID (`-501`, locale-independent) and warns when it
  is enabled. All three are `required` cases in the detection harness.
- ~~Section 5 raw-dumped the per-user and common Startup folders with `dir`
  and never evaluated them (a dropped `.lnk`/`.vbs`/`.exe` scrolled past with
  no verdict -- the same dump-without-verdict class as issue #138), and
  `AppCertDlls` was not audited at all even though its sibling `AppInit_DLLs`
  was.~~ **Closed:** Section 5 grades the Startup folders with
  `tools/boot_activesetup_check.ps1 -Part Startup` (since 2026-12-12, see the
  stored-command-lines item below) and AppCert DLLs (T1546.009) with
  `tools/startup_eval.ps1`. What follows describes startup_eval's Startup
  rule before that move.
  Startup folders are resolved via `Environment.GetFolderPath` so localized
  Windows installs work. Severity is tiered to keep false positives near zero
  (legitimate installers drop items here): CRITICAL for items -- or `.lnk`
  targets, resolved read-only via the Shell API -- under a staging path or
  carrying encoded-PowerShell / LOLBin-download content; WARNING for
  auto-running script types (`.vbs .js .hta .ps1 .bat .cmd .scr .pif` ...) or
  an unsigned/invalid-signature binary; validly-signed executables and their
  shortcuts stay `[OK]`. Any AppCert DLL is reported (it loads into every
  process that calls `CreateProcess*`, and unlike AppInit it is not disabled
  by Secure Boot), with the same Authenticode gate used for Credential
  Provider DLLs so a signed enterprise agent degrades to WARNING instead of
  CRITICAL. Two `required` harness cases plant each vector, plus a
  false-positive guard asserting a benign signed Startup shortcut is not
  flagged.
- ~~Section 7 graded a service only by its program's signature
  (`service_signature_check`): any Microsoft-signed program was clean, so
  `cmd.exe /c <payload>`, `rundll32 x.dll,Entry`, `powershell -enc` or
  `mshta <url>` registered as a service read clean; a service hosted in
  `svchost.exe` was graded as svchost, never by the ServiceDll it loads; and
  the path the registry named was opened whatever it was, so a network path
  made the elevated audit connect to it.~~ **Closed (2026-12-20):** Section 7
  runs `tools/boot_activesetup_check.ps1 -Part Service` (T1543.003), the
  judgement the Run keys and Startup folders use: every Win32 service's
  ImagePath is graded by what runs AND what it is handed (the retrospective's
  ten hostile lines are all raised), and a service that runs inside
  `svchost.exe` or `lsass.exe` by the DLL that host loads -- `[OK]` only for
  one of 194 DLLs measured on a clean Windows, at its place, signed
  "Microsoft Windows", built under its name; a svchost group Windows does not
  define, or one that does not list the service, is named. `[OK]` for a
  program needs a row measured on the runner; another vendor's signed program
  is `[INFO]` only when handed nothing but plain switches. Variables are
  filled in from the machine's environment, as Windows does for a service,
  never from the auditing account's, and the Windows folder from Windows
  itself; svchost.exe itself must be Windows' own; a driver's NT-form path
  on a Win32 service is named.
  Carried over: an MSIX package's own signature (Store/System) for a program
  inside it -- only for a file the package's block map vouches for, block by
  block -- and a certificate past its end with no timestamp counts as
  unsigned. A Windows program not on the table (the runner is a Server
  image) is `[INFO]` when signed "Microsoft Windows", built under its own
  name, directly in System32, not a host or a launcher, handed nothing at
  all, and only while every folder on the machine's search path
  is an administrator's. Not closed: (1) a service whose program sits
  directly in System32 is trusted to be Windows' own by its signature and
  built name alone, so a Windows program an administrator-level attacker
  copies there beside a DLL it loads reads `[INFO]`, listed -- visible,
  never cleared. (Closed 2026-12-21: a service's failure command --
  FailureCommand, run as the service's account when a "run a program"
  failure action fires -- was not graded. It is graded by the same
  judgement, in full when a failure action runs it, capped at WARNING and
  said when none does; Windows' own three unarmed texts, measured, are
  [OK]; a %variable% in one is read by hand AND graded as the machine's
  variables fill it in, the higher grade standing. Measured on a runner:
  the service manager does not fill a variable in -- the program is looked
  for as written -- and runs the command as SYSTEM with its environment
  from boot; a host the command starts still fills in its arguments.) (Closed 2026-12-21: an MSIX package's
  signature file was checked without its certificate chain, so a block map
  re-signed with a self-made certificate naming the publisher read
  `[INFO]`. The signer's chain is now built offline by a private Windows chain
  engine whose only roots are Microsoft Root CA 2010 and 2011, pinned by
  thumbprint (an administrator can add a root to the machine store), with
  the code-signing usage requested (a certificate with no usage list
  counts, as in Windows' own check); an expired signer is accepted only
  through a VERIFIED RFC 3161 timestamp, the chain then built as at its
  time; the chain must be seen to end at a pinned thumbprint, never by
  peer trust. Measured on the runner: all 50 installed packages chain
  cleanly, every timestamp verifying. Residuals: a package signed, or
  timestamped, under a root Microsoft introduced later (the 2020 Identity
  Verification root behind its newer timestamping authorities) reads as
  not signed by its package -- a loud false WARNING until it is measured
  and pinned, never a silent pass; and that the chain engine makes no
  network connection follows from its documented flags (cache-only URL
  retrieval, no AIA, no root auto-update, an exclusive root store), not
  from a measurement of the wire.) Not carried
  over: asking the issuer whether a certificate is revoked -- that is a
  network connection, which `-readonly` forbids; a certificate Windows itself
  distrusts already fails its signature check. Kernel drivers stay with the
  driver audit (Section 18), and the closing line counts them. Not yet: rows
  from a real PC's Section 7, so a Windows-client service the runner (a
  Server image) lacks reads `[INFO]` listed, not `[OK]`, until they are
  pinned.
- ~~Section 5 printed BootExecute under the heading "SAFE: autocheck autochk *
  only" and dumped every Active Setup StubPath, and compared neither with
  anything, so neither could raise a row; the Active Setup coverage claimed
  in the Persistence row above did not exist.~~ **Closed (2026-11-26,
  reworked three times 2026-11-28):** Section 5 runs
  `tools/boot_activesetup_check.ps1`, default-deny.
  - **BootExecute and the six sibling values Session Manager also reads**
    (`BootExecuteNoPnpSync`, `SetupExecute`, `SetupExecuteNoPnpSync`,
    `PlatformExecute`, `Execute`, `S0InitialCommand`; T1547.001): autochk
    with only switches, `*` and `\??\<volume>` arguments is the only `[OK]`,
    and only while `autochk.exe` is Microsoft's own and not another of its
    tools under that name. Any other entry is raised on the native image it
    runs: CRITICAL unsigned or staged; WARNING for any signed image,
    Microsoft's own included, and for one not on disk.
  - **Active Setup** (T1547.014), three tiers. `[OK]` only for a line
    Windows, Edge or Chrome is known to keep, and only when the file is the
    program its place and name say (full path, own location, the signer's
    whole name, the name it was built under, known arguments). `[INFO]`,
    listed and not cleared, for any other validly signed line from an
    administrator-only folder that carries nothing able to hold a payload --
    for another vendor's program that means plain switches only. CRITICAL for
    attack-shaped content or a staging path in the line, in the program's
    real path or in a file it is handed. WARNING for everything else.
  - The program is found the way CreateProcess finds it (every reading of an
    unquoted line). Paths are normalised the way Windows documents, and the
    part of a path that exists is named the way the disk names it. Every
    comparison of registry text is by character code.
  - An unreadable key or component, a folder on the search path that could
    not be looked into, and the check stopping at its limit are raised gaps.
    A search-path folder that only a standard-user token is refused is a
    deferral on that token, counted and never a row.
  - The check opens only a plain file on a drive Windows reports as local
    and fixed, after looking at every folder on the way; it does not follow
    a link.

  **Limits:**
  - How Windows starts a StubPath is not measured. The rules are
    CreateProcess's. If it goes through the shell, a `.com` or `.bat` beside
    the `.exe`, or an App Paths entry, could answer to the same line; that
    is why `[OK]` needs the full path at the first reading.
  - Per-user (HKCU) Installed Components are not read (they hold version
    stamps, not commands).
  - A name without a folder is looked up on the auditing account's search
    path: System32, the 16-bit System folder, the Windows folder, PATH. The
    folder of the program that starts the command (searched first), the
    folder it starts in, and another account's own PATH folders are not seen.
  - "Administrator-only folder" is judged by name; folder permissions are
    not read.
  - "A local fixed drive" is Windows' own word for it: an external USB disk,
    a mounted disk image and a SUBST drive can report as fixed.
  - A folder turned into a link between the check's look at it and its read
    is not caught.
  - What a signed program does with plain switches is not known: a signed
    remote-access tool with plain switches, or with a host named as the
    value of a switch, is `[INFO]` (`rmm_check` is what raises such tools).
    The same goes for a signed DLL's entry point with nothing after it
    (`rundll32 user32.dll,LockWorkStation` is `[INFO]`), for the package an
    msiexec product code names, and for files a known line reads on its own.
  - A file placed beside a known program for it to load is not looked for.
  - "Validly signed" is Windows' answer. A root certificate an attacker
    installed makes their file read as signed under any name; the
    root-certificate check is what covers that. Checking a signature can
    make Windows fetch a revocation list.
  - Edge's, Chrome's and Windows Mail's files are identified by location,
    signer and built-in name; Chrome's installer carries no built-in name.
  - The stock Windows 10/11 desktop entries are recalled; the Windows Server
    ones were measured on the CI runner. A desktop entry the tables do not
    hold reads `[INFO]` or WARNING until it is measured and added. The
    Windows Update entry in SetupExecute is recalled too.
- **OPEN (2026-12-05): persistence through an AI agent's own configuration
  is not checked.** Of the agentic attacks on developer PCs in the 2026
  reports read for this audit, it is the one most of them describe, and it is
  not something an indicator list can hold:
  - a suspected MIDNIGHT NEPTUNE cluster (DPRK-nexus, Google GTIG,
    2026-11-16) edited
    `.claude/settings.json` in internal repositories so that starting Claude
    Code downloaded the SOMBERMEME backdoor;
  - three malicious npm packages installed Claude Code `SessionStart` hooks
    (MAL-2026-3648, cited by Datadog Security Labs);
  - npm worms commit them into every repository they reach: Mini
    Shai-Hulud (Microsoft, 2026-05-13 update) writes `.claude/settings.json`
    with a `SessionStart` hook, `.claude/setup.mjs` and
    `.claude/router_runtime.js` (a 2.3 MB copy of itself), so "every future
    Claude Code session on this machine re-executes the payload"; ChainDrop
    (Microsoft, 2026-08-04) adds `.vscode/tasks.json` and
    `.vscode/setup.mjs`. These sit in repositories, at no fixed path a list
    can name;
  - project-scoped MCP servers, skills with dynamic-context commands, and
    project environment settings (`PATH`, `NODE_OPTIONS`) run code once a
    folder is trusted, before the first prompt (Datadog Security Labs, 2026).
  Section 18 now carries the Windows indicators these sources published for
  AI-enabled malware (PROMPTFLUX, PROMPTSTEAL, SesameOp, FRUITSHELL,
  PROMPTLOCK; GTG-20006, GTG-30006 and GTG-50014 from Anthropic's September
  2026 report; MIOU's trojanized MCP servers and crypto tools from Apiiro;
  ChainDrop's C2 domains from Microsoft), but a hook, MCP entry or skill that runs a
  downloader is invisible to it: those name no fixed file, task or domain.
  GTG-20006's agents were designed to rebuild its tools until they were
  undetected, so its names and hashes are exactly what it changes. Planned: a check that
  reads the user-level and project-level agent configurations (Claude Code,
  Codex, Cursor, VS Code, Claude Desktop) and grades the commands they run
  by the stored-command-line judgement (`docs/design/backlog.md`). Measured
  first: hooks and MCP servers are ordinary on a developer's PC.
  **Also not covered:** AI-CLI-abusing supply-chain worms (s1ngularity,
  QUIETVAULT): the write-ups that could be read here give no Windows host
  artifact this audit can match (several vendors' reports could not be read
  from this session), and QUIETVAULT's hash is a JavaScript file Section 18k
  never hashes. Section 18f matches a domain as a substring of every
  `ipconfig /displaydns` line, so an entry also names every longer name that
  contains it, and a C2 domain a person blocked in HOSTS is reported too
  (`docs/design/backlog.md`). A long-switch hidden PowerShell download cradle
  (`-ExecutionPolicy Bypass -NoProfile -WindowStyle Hidden`) is not matched
  by Section 18g: the entry that caught it also caught installers.
- **OPEN (measured 2026-11-28): scheduled-task actions, service command
  lines, and other accounts' Run keys and Startup folders are graded on
  narrow signals, or not read.** They look for attack-shaped content and a
  handful of staging folders; services also check the signature of the
  FIRST program only. A script host, rundll32 or msiexec handed a script,
  DLL or installer from any other folder is not flagged on a first run: 9
  of 10 task actions read clean when the check's own functions were run on
  them, and other accounts' Startup folders are not read at all. `baseline_diff` flags such entries only
  when they are new since a baseline. Several of these checks also
  sign-check whatever path an entry names without first requiring it to be
  local. **This account's and the machine's Run and RunOnce keys, and Group
  Policy's Run keys, are closed (2026-12-12)** -- "this account" is the one
  the audit runs as, so a person who elevates with someone else's password
  has their own Run key read by the older rule for other accounts; RunOnceEx
  is not read: `tools/boot_activesetup_check.ps1 -Part Run` grades them
  with the Active Setup rule above -- which program runs (found the way
  Windows finds it), who signed it, and what it is handed -- so the ten
  census lines, 9 of which read clean before, are all raised; a validly
  signed program handed only plain switches is `[INFO]` (from this account's
  own AppData too, in its own key), `[OK]` is only Windows' own
  SecurityHealth line, and a Run value can now be CRITICAL. **This
  account's and the all-users Startup folders are closed too (2026-12-12):**
  `-Part Startup` grades a shortcut as the command it starts (target AND
  arguments), names a program or script placed directly in a folder and an
  Internet shortcut (the owner's rules), and opens a folder only when it is a
  plain local folder (a redirected Start Menu is named, never contacted); 8
  of 10 census shortcuts read clean before. Next: tasks, services, other
  accounts, one source at a time (`docs/design/backlog.md`).
- ~~The logon/unlock screen (`LogonUI`/`Winlogon`) path was under-covered:
  Winlogon Notify packages, malicious Credential Providers, and rogue Network
  Provider DLLs (NPPSPY) all run at logon/unlock and can harvest credentials,
  but nothing evaluated them.~~ **Closed (Tier 1):** Section 5 runs
  `tools/logon_persistence.ps1`, which flags (a) any `Winlogon\Notify` subkey
  (T1547.004 — fires on logon/lock/unlock; deprecated on modern Windows),
  (b) non-default Network Provider entries and their `ProviderPath` DLLs
  (T1556.008 / NPPSPY cleartext credential capture; legit order is only
  `RDPNP,LanmanWorkstation,webclient`), and (c) registered Credential
  Providers/Filters whose CLSID `InprocServer32` DLL fails Authenticode gating
  (T1547 — LogonUI at logon **and unlock**). Severity is tiered to avoid false
  positives on legitimate third-party MFA/VPN providers: CRITICAL for
  unsigned/invalid/staging-path/missing DLLs, WARNING for validly-but-non-
  Microsoft-signed. Three `required` detection-harness cases plant each vector.
  **Tier 2 (also closed):** the same helper now also evaluates LSA
  Notification/Authentication packages (T1556.002 password-filter DLLs /
  T1547.002 auth packages loaded by lsass as SYSTEM -- the signature gate is
  the allowlist, so a planted non-Microsoft/missing package DLL is flagged),
  the screensaver (T1546.002 -- `SCRNSAVE.EXE` gated the same way, plus
  `ScreenSaverIsSecure=0` flagged as an unlock-without-password bypass), and
  `UserInitMprLogonScript` (T1037.001). Three more `required` harness cases
  plant each.
- ~~Six subsystem load points had no coverage at all: netsh helper DLLs,
  print processors, print port monitors, BITS jobs, PowerShell profile
  scripts, and W32Time time providers. Each is a documented ATT&CK
  persistence technique in which a Windows subsystem loads an
  attacker-chosen DLL or runs an attacker-chosen command; being less common
  than a Run key is precisely what makes them attractive once the obvious
  locations are audited.~~ **Closed:** Section 5 runs
  `tools/persistence_extra.ps1`, covering netsh helpers (T1546.007, loaded
  on every `netsh.exe` run), print processors (T1547.012) and port monitors
  (T1547.010) (loaded by the SYSTEM spooler at boot), BITS jobs (T1197 --
  notify command lines, plus jobs approaching the 90-day max lifetime),
  PowerShell profiles (T1546.013) and time providers (T1547.003).
  Section 5 also reads what BITS RECORDED about transfers that are already
  over (`tools/bits_history.ps1`): a completed or cancelled job is gone from
  the queue above, so a transfer that already happened leaves only what
  Windows wrote in `Microsoft-Windows-Bits-Client/Operational`. No account of
  those events is hard-coded, because every third-party one disagrees with the
  others and Microsoft publishes no schema for them: the check reads each
  record's data items by name out of the record itself, falls back to the
  **provider's own manifest template** on the machine being audited
  (`ProviderMetadata.Events`), and decides what each value is from its shape --
  `http://` is a remote, a drive-rooted or UNC value is a local path,
  upload/download is a direction. It grades a transfer to a bare IP address
  with no name behind it, a file written straight into an autostart folder, a
  transfer driven by a program running from a staging folder, and a recorded
  upload (its own **T1048** row: a file that has already left). The all-clear
  names the span of records it read and the newest transfer in it, because
  these logs roll over and an absence older than the oldest record proves
  nothing; a channel that is disabled or absent is `[SKIPPED]`, since nothing
  is being written there and an empty log then means nothing.
  **Measured on a real Windows build (2026-10-15), not assumed:** that
  provider defines 126 events, 94 of them with data templates; the requesting
  program really is in the job-created event (`jobTitle, jobId, jobOwner,
  processPath, processId`), a completion event carries `fileCount,
  bytesTransferred, bytesTransferredFromPeer`, the start event names the job
  and its URL, and **no event carries a transfer direction at all**. So the
  upload row below can be raised by the queued-job check but not by this
  history on that build, and the report says so in as many words every run
  rather than leaving an absence to be read as an all-clear.
  A BITS job also runs the other way: one whose `TransferType` is `Upload`
  is a file queued to LEAVE the machine over HTTP, by a Windows service,
  under its owner's account -- so Section 5 grades that direction on its own
  terms and raises it as **T1048**, which is this audit's first Exfiltration
  row. The severity follows the evidence: a collector that is a bare public
  IP address with no name behind it (IPv4 or IPv6), or a source file that is
  one of the person's own (their Documents/Desktop/Downloads/OneDrive --
  `C:\Users\Public` and `C:\Users\Default` are excluded, being shared
  locations), a browser profile, a mail store, a password database or a private
  key, a hive copy out of `\Windows\System32\config\` or `ntds.dit`, or
  anything read out of a volume shadow copy, is CRITICAL; a named or private-LAN collector
  with an ordinary file is WARNING, because a ConfigMgr management point
  receives client uploads this way and diagnostics collectors ship a `.cab`
  the same way. The destination rule is no longer gated on a job's age
  either: it used to be, so a job created minutes ago -- which is what an
  exfiltration job and a next-stage ingress job both are -- was graded on
  nothing at all.
  The four DLL-backed points are judged by Authenticode rather than by a
  name allowlist: printer vendors and some VPN products legitimately add
  entries (validly-signed non-Microsoft degrades to WARNING), and judging by
  signature also closes the bypass where an attacker overwrites the DLL
  behind a *default* entry name such as `winprint.dll` or `w32time.dll`.
  PowerShell-profile *existence* is never a finding -- only cradle/encoded
  content is -- and a BITS job existing is not either, since Windows Update
  uses BITS. Two `required` harness cases plant the time-provider and
  PowerShell-profile vectors end-to-end; the netsh/print-processor/port-monitor
  plants live in the isolated `helpers-ps51` step instead, because a bogus
  netsh helper makes `netsh.exe` emit load errors that would contaminate the
  firewall and portproxy cases in the same full-audit run. BITS is covered by
  the clean-runner false-positive gate only (planting a job with a notify
  command line is not worth the runner-state risk).
