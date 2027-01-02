# doze_sec backlog

Ideas evaluated and deferred, kept here so they are not lost. Nothing here is a
commitment; each entry records enough context to pick it up later.

## Firmware / boot-chain coverage  -- SHIPPED (Sec 13 `boot_chain_check.ps1`)

**Status:** the config-audit slice below is implemented. What remains genuinely out of reach (firmware image scanning, SPI flash) stays out of scope by the stated ceiling.


**Idea.** Extend the audit below the OS: DBX (UEFI revocation list) freshness,
UEFI variable inspection, Secure Boot depth beyond the current on/off check, and
known bootkit indicators (BlackLotus, CosmicStrand and similar abuse the boot
chain to persist below Windows).

**Why it is worth doing.** State-level actors and the most capable ransomware
crews increasingly persist in firmware and the boot chain precisely because a
user-mode audit -- and most EDR -- cannot see there. It is the last major
coverage frontier for this tool.

**The honest ceiling, which must be stated in the report if this ships.** A
user-mode tool sits *above* the layer where bootkits live. This can audit the
*configuration and known-bad indicators* the OS exposes (Secure Boot state, DBX
contents via `Get-SecureBootUEFI`, the boot-order variables, moklist), but it
cannot scan the firmware image itself or trust that firmware is telling it the
truth. Framing it as "boot-chain configuration audit" rather than "firmware
scan" is essential -- overclaiming here would be the same
false-sense-of-safety failure Tier 0 exists to prevent.

**Concrete first checks.** `Get-SecureBootUEFI db`/`dbx` present and DBX not
suspiciously old (a stale DBX means known-bad bootloaders are not revoked);
`Confirm-SecureBootUEFI`; boot order and any non-Microsoft boot entries; MOK
enrollment on machines that use shim. All read-only, all PowerShell 5.1
capable, all with a clear "this cannot see a firmware implant" caveat.

## Adversary-emulation corpus

Being built now (see `tools/emulation_coverage.ps1`, `tests/emulation_corpus.txt`).

## Deferred by the retrospective (recorded, not silently dropped)

The three-pass retrospective flagged seven items as "not delivered". On review
they are unbuilt *capability*, not broken code — but leaving them undocumented
is how a gap becomes an implicit claim. Each is recorded here with what it would
take, so the difference between "decided against" and "forgotten" stays visible.

### Confidence-calibrated section verdicts in the admin script -- DONE (`tools/section_coverage.ps1`, a post-pass over the finished report, called from `doze_sec.bat` after Section 18)

*Status checked 2026-11-21. The text below is the original entry, kept as the record of why.*

`doze_sec_noAdmin.bat` prints a `PARTIAL` verdict when a section deferred checks
it could not run without elevation. `doze_sec.bat` has no equivalent: every
section prints the literal `CLEAN -- no issues detected` regardless of how many
of its checks were skipped (`grep -c PARTIAL doze_sec.bat` returns 0).

**Why it matters.** A section whose three checks all `[SKIPPED]` reads exactly
like a section whose three checks all passed. The Tier 0 COVERAGE & CONFIDENCE
block reports skips in aggregate, but the per-section line — the thing a reader
actually scans — does not.

**What it needs.** A per-section skip tally alongside the existing ledger query
in `:dz_section_clean`, and a third verdict state between CLEAN and ISSUES
FOUND. The ledger already carries the raises; the skips would need their own
counter.

### Per-section PARTIAL in the admin script — measured, and not worth building yet (superseded: `tools/section_coverage.ps1` now calibrates each section's verdict; status checked 2026-11-21)

Recorded with evidence rather than built. Across five real reports from the
owner's machine (three 09-05, two 08-30), every admin run contained exactly
**one** section-level `[SKIPPED]`, always the PSv2 check, and two of the five
did print `CLEAN` for Section 11 despite it. So the gap was real but its whole
population was one check — and the dashboard already declared it
(`[ INFO ] PSv2 state unavailable -- see Section 11`).

Fixing the PSv2 check itself (`tools/psv2_check.ps1`) removes that one skip.
Building a 40-site skip counter plus a lint for a population of zero is
disproportionate. Revisit if a real run ever shows several section-level skips
— the noAdmin `DEFERRED_COUNT` / `SEC<N>_PREV_DEF` pattern is the model.

### Catalog-signed binaries read as unsigned (two confirmed instances)

`Get-AuthenticodeSignature` returns `NotSigned` for files whose signature lives
in a security catalog rather than embedded in the file. Two confirmed on the
owner's machine:

- `C:\WINDOWS\system32\drivers\bthmodem.sys` — a Microsoft inbox driver,
  reported by the Section 18 driver audit as "unsigned or invalid Authenticode
  signature (NotSigned) on a kernel driver".
- **DONE for services (2026-09-06).** MSIX/Store packages under
  `C:\Program Files\WindowsApps\...` are resolved through `Get-AppxPackage`
  `SignatureKind` (in `tools/service_signature_check.ps1` until 2026-12-20,
  now in `boot_activesetup_check -Part Service`). Microsoft guarantees
  any kind other than `None` means a trusted certificate, so `None` and an
  unresolvable package both stay findings, and `Developer`/`Enterprise` stay
  findings because they are signed but not store-vetted. Confirmed instance:
  `IntelGraphicsSoftwareService`. The driver audit needed no equivalent -- see
  the resolution below. Module inspection and startup evaluation are unmeasured.

- Modules loaded from an application-virtualization package
  (Office Click-to-Run, MSIX) that `module_inspect` resolves through the VFS.
  The signature is now verified at the REAL path, so the resolved case is
  correct; but a package whose layout the VFS mapping does not cover would
  fall through to the "not visible on disk" wording rather than to a signature
  verdict. A catalog-aware check would not fix that on its own — the file has
  to be located first — but the two land on the same set of files.

**RESOLVED 2026-09-07, and not the way this entry assumed.**

The premise above — that `Get-AuthenticodeSignature` cannot consult the catalog
store — is **false**, and it was never measured before being written down.

Measured on a clean runner (Windows Server 2025 26100, PowerShell 5.1.26100):
all 457 drivers in `System32\drivers` returned `Status=Valid`, and every one
sampled returned `SignatureType=Catalog`. Measured again on the owner's machine
(Windows 11 26200): 464 of 467 `Valid/Catalog`, 2 `Valid/Authenticode`, and
exactly one `NotSigned`. **5.1 reads driver catalogs.** The planned
`WinVerifyTrust` / `CryptCATAdmin` P/Invoke would have solved a problem that
does not exist.

Worse, it would have solved it in the dangerous direction. The one file is
`bthmodem.sys`, and it is **not** a false positive: on a machine with 5,493
catalogs where the catalog subsystem demonstrably works, direct queries of both
catalog databases with SHA256 and SHA1 all report *no catalog covers this file*.
Catalogs are keyed by file hash and they accumulate, so a
legitimately-shipped-but-superseded Microsoft driver would very likely still
match one of the 5,493. Matching none means those bytes are not a version
Microsoft shipped to that machine. Shipping the "fix" would have suppressed a
true finding.

**What actually needed doing**, and is done: the driver audit's signature grade
had no injection point at all, so the rule most likely to be wrong was the only
one no test could exercise. It is now a pure `Get-DriverVerdict` behind
injectable probes with an eight-case `-SelfTest` covering both directions.

**ANSWERED 2026-09-07, same day: the file was CORRUPT, and Windows agrees.**

`sfc /VERIFYFILE` on that machine returned *Windows Resource Protection found
integrity violations*, and `CBS.log` names it in Microsoft's own words:

```
15:24:17  DEPLOY [Pnp] Corrupt file:  C:\WINDOWS\system32\drivers\bthmodem.sys
   ... six such entries across roughly an hour ...
16:17:40  DEPLOY [Pnp] Corrupt file:  C:\WINDOWS\System32\drivers\bthmodem.sys
16:17:40  DEPLOY [Pnp] Repaired file: C:\WINDOWS\System32\drivers\bthmodem.sys
```

After the repair the same file reports `Status=Valid`, `SignatureType=Catalog`,
`IsOSBinary=True`.

**The size never changed: 114,688 bytes before and after, with a different
SHA256** (`896899d1819e08ed...` corrupt, `B4DD5BDF4119C92A...` repaired). Equal
length with different content is the shape of IN-PLACE corruption -- a damaged
extent -- rather than a file substituted for another. Consistent with the rest
of the evidence, and with the machine carrying an Intel RAID 0 volume, which
has no parity to reconstruct a bad block from.

**Exposure throughout was nil, and the audit could have said so.** That machine
runs HVCI / Memory Integrity with Secure Boot in user mode and
`nointegritychecks` unset, so an unsigned kernel driver cannot load at all; the
BTHMODEM service was `STOPPED` with exit code 1077 (never started).

**So the driver audit was correct on every count**, and the three documents
that called it a false positive were wrong. It detected genuine corruption of a
system binary hours before anything else on the machine acted on it.

**FOLLOW-UP SHIPPED:** the answer took five rounds of hand-written diagnostics
against the owner's machine, and it was in a log file the whole time.
`tools/cbs_integrity_check.ps1` (Section 13, T1554) now reads
`%WINDIR%\Logs\CBS\CBS.log` directly, so the next machine gets this answer in
the report instead of a debugging session.

**Its limit, measured 2026-09-13:** CBS logs rotate, and the `bthmodem.sys`
records were gone from that machine's retained logs **six days** after the
event -- `Corrupt file` lines in the retained set counted zero. So this check
catches recent corruption only. It would have answered the 2026-09-07 question
the same day; a week later there was nothing left to read. Every run now states
the window it covers rather than implying it can see everything. **DONE:** the follow-up from that day -- surfacing HVCI state alongside an
unsigned-driver finding -- is shipped. `tools/driver_audit.ps1` prints one
`[INFO]` Memory Integrity line beside a signature finding and points at Section
13 for the rest of the boot chain. It never changes the grade: the file is
still wrong and the mitigation can be switched off, so downgrading on its
presence would be false reassurance. All three states print, including
*unknown* -- that tool is not admin-gated in the non-admin bat, so unelevated
runs are real.

**The lesson worth keeping:** this entry asserted a mechanism, three documents
repeated it, and a fix was designed against it -- and one measurement on a real
runner refuted it in under two minutes. Measure the mechanism before designing
against it.

### A coverage percentage with a denominator

`report_safety.ps1 -Mode Coverage` reports a raw count of skipped checks. There
is no denominator anywhere, so "3 skipped" cannot be read as 3-of-12 or 3-of-200.

**What it needs.** A total-checks-attempted counter. There is currently no
central register of how many checks a run *tried*, so this is a real piece of
plumbing rather than a formatting change.

### Timestamps on persistence findings -- DONE (`Get-RegKeyLastWrite` and file times in `persistence_eval`, `startup_eval` and `logon_persistence`; status checked 2026-11-21)

*The text below is the original entry.*

No persistence detector surfaces the registry key's last-write time or the
backing file's timestamps. For someone reconstructing *when* a device was
compromised — the question that matters in an abuse or legal context — that is
the single most useful field the tool could add and does not.

**What it needs.** `(Get-Item $key).LastWriteTime` on the registry side is easy;
file timestamps are already available where a path is resolved. Mostly a matter
of threading them through the finding strings in `persistence_eval.ps1`,
`startup_eval.ps1`, `logon_persistence.ps1` and `persistence_extra.ps1`.

### Log-gap detection

Section 16 detects explicit clear events (Security 1102, System 104). It never
inspects retention settings, configured vs actual log size, record counts, or
the age of the oldest surviving record.

**Why it matters.** Selective deletion leaves no 1102. An attacker who trims
individual records, or who lets a deliberately undersized log roll over, defeats
every event-based check in the tool while this section reports clean.

**What it needs.** Compare `MaximumSizeInBytes` and `RecordCount` against the
oldest record's timestamp per log; a Security log whose oldest record is two
hours old on a machine that has been up for weeks is the signal.

### Sysmon / EDR presence and configuration quality

The string "Sysmon" does not appear anywhere in this repository. The tool checks
whether Defender is healthy but never asks whether any richer telemetry exists,
or whether an installed EDR agent is actually running and reporting.

**What it needs.** Service and driver presence checks for the common agents, and
for Sysmon specifically a config-quality read (is it installed with a
schema-versioned config, or the bare default that logs almost nothing).

### Tamper-evident reports

The report is written and finalized with no integrity digest and no off-host
copy guidance.

**Why it matters.** If the machine is compromised, the report on it can be
edited by whoever compromised it — and for an at-risk user the report may
eventually need to be evidence.

**What it needs.** Emit a SHA256 of the finished report (and print it to the
console, where it is harder to alter after the fact), plus explicit guidance to
copy the report off the device before remediating. Small change, meaningful for
the at-risk-user case the tool already speaks to.

### `attack_matrix` defines "detected" as "the id appears in the source"

`attack_matrix.ps1` and `emulation_coverage.ps1` both derive their technique set
by regex-scanning `.bat`/`.ps1` for `T1234` strings. That over-claims for ids
that appear only in prose or a comment, and under-claims for real detections
whose technique id is never written down in the code.

**Why it is deferred rather than fixed.** The alternative — an explicit
technique registry each check declares itself into — is more accurate but adds a
second source of truth that can itself drift, which is exactly the failure the
live scan was built to avoid. The current approximation is honest as long as it
is documented, which is what this entry does. Revisit if the drift becomes real
rather than theoretical.

---

## Status of the entries above (2026-09-02)

Shipped since this file was written: **Sysmon / EDR presence** (#183, with
the config-quality read deliberately left out — grading it would mean
executing the vendor binary on a machine under suspicion), **tamper-evident
reports** (#180), **event-log gaps** (#181). The `attack_matrix` "detected"
semantics entry stands as a documented non-decision. The coverage-denominator
item remains deferred.

## Recommendations from the 2026-08 field-testing retrospective

Source and reasoning: `docs/design/retrospective-2026-08-field-testing.md`.
The systemic finding is that the verification strategy tested the tool on an
environment (ephemeral Server 2022 runners) that is not its deployment target
(a person's Windows 10/11 laptop). Every real bug of the period, and the
lockout incident, lived in that gap. Priorities reflect harm to the tool's
audience, not effort.

### P0 — safety and trust

1. **Quarantine test output** (done, #189). Harness runs write to
   `C:\SecurityAudit\selftest\` and stamp a `*** TEST RUN ***` banner on the
   report's first lines and the HTML header. A test report must never be
   mistakable for a real one — the owner opened one and asked how to fix
   their computer.
2. **Read-only field-test mode + benign-baseline corpus** (done: `-readonly`,
   `tests/field_test.ps1`, `tests/benign_corpus.txt`, `lint_readonly`). False-positive
   hunting (read-only, safe on any real machine) separated from detection
   proving (the plant harness, VM/CI only). `tests/benign_corpus.txt`
   catalogs known-benign look-alikes (`P9NP`, never-onboarded `Sense`,
   `WudfUsbccidDriver` Event 104, Codex sandbox accounts, …) and they are
   regression-tested.
3. **Blast-radius manifest for the harness** (done). Every plant declares
   what it touches and whether it can affect logon, boot, network, or
   defense; `safety_invariants` fails on any plant without a declaration,
   infers the axes from the plant body, and self-tests against mutations.

### P1 — detection quality

4. **False-positive parity** — every must-fire case names its benign twin;
   the emulation-corpus lint enforces it (32 must-fire vs ~12 must-not-fire
   today).
5. **Provider-qualified event queries as a lint** — any `Get-WinEvent` /
   `wevtutil` query by bare event ID fails.
6. **Apply "Microsoft-signed under System32 is context" consistently** —
   audit every DLL-path verdict for the allowlist-overrides-signature
   pattern.

### P2 — engineering hygiene

7. **Non-vacuity as a lint over `tests/*.ps1`** — every test asserts a
   minimum examined count.
8. **`docs/recovery.md`** — shipped with the retrospective.
9. **CI economics** — keep the trigger diet; decide between a public repo, a
   self-hosted Windows runner, or manual PR gating.
10. **Agent working rule in `CLAUDE.md`** — audit the full space before
    shipping a fix; never say "verified" without a test that fails when the
    claim is false.

### Explicitly not recommended

- Collapsing the twelve `Write-Marker` copies into a shared file (a
  missing-file failure mode that breaks every tool at once; the lint is the
  propagation mechanism).
- The two older deferred items above.
- Any further plant-harness runs on a daily-driver machine until item 2
  exists.

## Status of the 2026-08 recommendations (2026-09-23)

P0 1-3 done (#189, #190, #191). P1 4 done by the seam sweep (#213, #215):
every severity-emitting tool now has a pure verdict function, a self-test and
pinned benign twins. P2 8 and 10 done. Open: 5 (provider-qualified event
queries as a lint), 6 (the signed-under-System32 audit), 7 (non-vacuity as a
lint over `tests/*.ps1`), 9 (CI economics). None caused a defect this period.

## Recommendations from the 2026-09 retrospective

Source and reasoning: `docs/design/retrospective-2026-09-seams-and-field-runs.md`.
The systemic finding is that the verification gap moved rather than closed:
every field run has been on the owner's laptop, elevated, read-only. The
tool has never run on the machine of the person it exists for, never as a
standard user, and its two strongest capable-actor detections (baseline diff,
the DNS probe) have never run in the field.

### P0 -- reach the target

1. **A second real machine, read-only** (`tests\field_test.ps1`, nothing to
   undo; predictions written in advance; every finding adjudicated).
2. **The same laptop as a standard user** (`doze_sec_noAdmin.bat`, CI-only so
   far).

### P1 -- exercise the strongest detections

3. **Capture a baseline and run the DNS probe once** on the owner's machine
   (`-baseline save -dnsprobe`); every later field run then diffs, and the
   October Patch Tuesday tests the churn rule #215 pinned.
4. **Close T1036 masquerading** (system-process names outside their canonical
   directory) and **relabel T1219/T1218** on the RMM and LOLBin checks that
   already exist. *DONE: `tools/masquerade_check.ps1` (T1036) and
   `tools/rmm_check.ps1` (T1219); status checked 2026-11-21.*

### P2 -- hygiene

5. Stop layering gates until a field run demands one.
6. Keep the prediction-before-run discipline, misses reported first.
7. The four open 2026-08 items above, none ahead of P0.

### Explicitly not recommended

- A second retrospective-driven fix cycle.
- Any plant-harness run on a machine a person depends on.
- Building the twenty-two unlabelled manifest ids into detections: most are
  not host-observable; relabel the ones that exist and note the rest.

## Masquerading by parent, not only by path (deferred 2026-09-23, DONE 2026-10-13)

Done. Microsoft documents the exited-parent case (Win32_Process: a reused PID is told apart by CreationDate), and its critical-process list says which parents never exit. See the CHANGELOG entry. The original reasoning follows.

`masquerade_check.ps1` grades a system-process NAME by its directory. The
second classic signal is the PARENT: every svchost.exe is a child of
services.exe, lsass/services/winlogon are children of wininit or smss, and a
svchost.exe whose parent is explorer.exe or a browser is an impostor even when
it was copied into System32 itself.

**Why deferred.** The Section 4 snapshot carries Name, PID and Path only;
adding ParentProcessId is cheap, but a correct rule also needs creation-time
ordering (a PID is reused once its owner exits, so "parent is not services.exe"
is also what a parent that has since exited looks like) and a benign twin for
that case pinned in the self-test. Build it when a field run or the harness
can show the exited-parent shape; do not build it on the assumption.

## The RunOnce resume entry can fire while the audit is still running (seen 2026-10-15; DONE 2026-10-16)

DONE: one audit at a time. `tools/run_lock.ps1` takes a lock in %TEMP% AND in
the output folder before either is written (ahead of the threat-list handlers,
the seed, the ChangeLog/Undo files and the admin check); it names the live cmd
running the audit by PID, creation time and image, so a second invocation
stands down (exit 1, no report) and a lock left by a reboot or crash is
replaced. Mapping it showed the double run was worse than two reports: both
runs write the same fixed %TEMP%\dz_* names and the same output folder, so the
second could overwrite the first's markers and lists mid-run -- and in the CI
incident it was the output folder they shared, because that job points TEMP
elsewhere. Still open, deliberately: the resumed run re-runs every
section from scratch (nothing marks how far the interrupted one got), and it
carries none of the original run's switches -- Microsoft documents that
Windows deletes a RunOnce value before running it, so carrying more state in
it would not survive a mid-run firing either. The original note follows.

INIT 8 writes `HKCU\...\RunOnce\*WIN11_SecurityAudit_resume` so an interrupted
run restarts at the next logon, and `:end_script` removes it on every exit. On
a CI runner the full-run job's report assertions twice read a report that was
not the one under test: an 11,718-byte file headed `Dev=0 Resume=1` ending at
`STATUS: Unsupported OS`, written six seconds into the main run. That is the
resume entry being executed by the runner's own session while the first audit
was still going -- so a logon during a run starts a second, redundant audit.

Harmless as seen (the second run stops at the OS check on a Server image, and
both runs are read-only but for their own output), and the CI side is fixed:
the assertions now take the report THIS run started and declare any other
rather than silently testing it. What is unresolved is the product question --
on a real Windows 10/11 machine a logon during a long audit would start a
second full audit, leaving the owner two reports, one of them partial. Options
if it is ever worth closing: write the entry only once the run is past the
point where resuming helps, or have the bat notice an audit already running
(a lock file beside the report) and exit early saying so. Not worth building on
one CI observation; recorded so the next person who sees two reports knows why.

## Exfiltration: what is covered and what is next (opened 2026-10-15)

Section 5 now grades a BITS job whose direction is Upload as T1048, which is
the Exfiltration tactic's first coverage; the ATT&CK matrix no longer lists
that tactic as empty. Three neighbours are open, in this order of value:

1. ~~**The records BITS leaves behind a job.**~~ **DONE 2026-10-15**, and the
   schema question is ANSWERED BY MEASUREMENT rather than by the write-ups: on
   a real Windows build the provider defines 126 events, 94 with data
   templates; the job-created event carries `jobTitle, jobId, jobOwner,
   processPath, processId`, a completion event carries `fileCount,
   bytesTransferred, bytesTransferredFromPeer`, the start event names the job
   and its URL (parsed from a REAL record in CI), and **nothing carries a
   transfer direction**. So the community claim that the requesting process
   lives in the job-created event is right, and the claim that these events can
   tell an upload from a download is wrong on that build -- a completed upload
   cannot be identified from this channel there, and if that ever matters the
   next sources are the job-store database below or the process-creation record
   for whatever created the job.
   (`tools/bits_history.ps1`, Section 5). The disagreement among the write-ups
   was answered by not depending on any of them: field names come from the
   record's own data items and, failing that, from the provider's manifest
   template on the audited machine; what each value is comes from its shape.
   Graded: a bare-IP remote, an autostart write, a staging-folder program, and
   a recorded upload (its own T1048 row). A real record is parsed in CI by
   resuming an upload job against a dead local port, so nothing leaves the
   runner. STILL OPEN here: the job-store database
   (`%ALLUSERSPROFILE%\Microsoft\Network\Downloader\qmgr.db`), which holds
   jobs the log no longer mentions; its format is undocumented, so it stays out
   until there is a first-party description rather than a reverse-engineered
   one.
2. ~~**Archive Collected Data (T1560).**~~ **DONE 2026-10-15**
   (`tools/archive_staging.ps1`, Section 14). The judgement was the whole
   piece, and it rests on two facts rather than on a folder: a browser
   download carries the Mark of the Web and an archive made here never does
   (Microsoft documents the stream, who writes it, and that a OneDrive-synced
   file lacks it), and a password or volume splitting is readable from the
   archive's own header by the format owners' layouts (APPNOTE, UnRAR's
   source, 7zFormat.txt). So a downloaded archive is context whatever it
   holds, a plain local zip is context, a password or a volume set made here
   raises, both together is CRITICAL, and a credential-class entry name
   escalates. Limits stated in the report: a 7z header that is not LZMA, is
   larger than the decode cap or fails its CRC reads "not determinable"; contents are
   never read, only entry names; a renamed archive is found by signature up
   to a declared probe cap; a OneDrive-synced archive reads as made here.
   The review before the push found a crafted 7z that hung the audit, a
   `.tmp` rename that evaded it, and a global file cap that blinded later
   folders while the all-clear named them; all fixed and pinned (CHANGELOG).
   DONE (2026-10-16): a 7z's compressed header is decompressed (a pure
   PowerShell LZMA decoder in `tools/archive_staging.ps1`, checked against
   liblzma-made vectors and a real 7-Zip `-p` archive in CI), so the `-p`
   without `-mhe` case reads WARNING with its names, and a plain 7z in Public
   no longer reads "may be password-protected". DONE (2026-10-17):
   self-extracting programs -- the archive in the PE overlay (first 64 KiB
   past the code) is read at its own offset and graded like any archive; a
   validly signed one is left out as an installer (CHANGELOG). STILL OPEN
   here: other users' redirected Downloads folders are not examined, and the
   report says so; and
   the harness plants only the hand-built shape, while the real-archiver
   plants (`7z a -p -mhe -v`) run in the helpers job when the image carries
   7-Zip and are declared `[ SKIP ]` otherwise -- whether windows-latest
   carries it is measured by that step, not assumed.
3. **Exfil Over Web Service (T1567).** A transfer to consumer cloud storage.
   Deliberately not attempted: it needs a list of cloud destinations and there
   is no first-party source for one, so the list would be a guess that ages
   badly and would flag whatever sync client the person legitimately uses.

Also noted while building (1): `Start-BitsTransfer -HttpMethod` lets a job use
a method other than GET, which is how an upload reaches a server with no BITS
Server Extension, and `-CustomHeadersWriteOnly` makes a job's HTTP headers
unreadable to other programs on the machine. Whether a BitsJob surfaces either
to `Get-BitsTransfer` is unknown; the measurement step above prints the
property list, so the answer will arrive with it.

## The LSASS SACL's object-access records (open, 2026-10-14; deliberately not read)

Windows ships a SACL on LSASS that records attempts to read its memory
(Security 4656/4663), and the audit does not read it. Three reasons, all
current: the Kernel Object subcategory it needs is off by default, Microsoft
describes those events as high-volume with "little to no security relevance
and are hard to parse or analyze", and the research for PR #249 could not
establish what a snapshot-based read leaves there at all -- the copy is a
different process object, with no such SACL on it.

What exists instead: Section 16's audit-policy block now names that
subcategory as a context row, so a reader knows when this evidence is not
being kept, and Section 12 reads the two records that do persist (Defender's
ASR events, and the dump-on-exit settings).

Revisit if a field run shows the subcategory on, or if a machine turns out to
record a read that Defender's events miss. The work would be: read 4656/4663
filtered to ObjectType Process and an ObjectName ending in lsass.exe, keep
only access masks that include 0x10 (read process memory, ignoring
query-only masks), and grade the accessor by signature rather than by path --
plus a benign-accessor list, which is the part with no first-party source and
the reason this is not a half-day's work.

## The container false positive, planted -- DONE 2026-10-17 (measured on a runner, then graded by the kernel's server-silo ID; see CHANGELOG)

`[system-process-parent-in-a-container]` in the corpus is `field:` only. A
process-isolated Windows container shows its own smss, csrss, wininit,
services and svchost tree on the host, so the parent rule's one-of-each and
session lines can fire on a container host. GitHub's Windows images have
carried Docker Engine (verify against the current windows-latest image notes
before building: it has changed between images), so the shape could be
produced on a runner: `docker run --isolation=process` with a Nano Server
image whose build matches the host's (process isolation requires it). The
cost is the image pull on every run, a few hundred MB for Nano Server. Worth
doing if the parent rule is ever tightened, so the judgement is tested in
both directions: the container's tree advised, an impostor beside it still
flagged. Sandboxie-Plus (`[system-process-parent-in-sandboxie]`) is a product
install and stays field-only.

## Raised gaps: DECIDED 2026-10-03 -- a raised gap prints `[WARNING]`

Option (a) was chosen: a check that could not run and raises that as a
finding prints `[WARNING] ... NOT performed`; `[SKIPPED]` is reserved for
gaps that raise nothing, `[DEFERRED - ADMIN REQUIRED]` for standard-user
deferrals. 27 sites in ten tools changed; the coverage block gained a "Gaps
RAISED" count by phrase; `lint_unraised_findings` fails on a raised
`[SKIPPED]`. See CLAUDE.md, "One severity vocabulary".

## The ledger row of a raised gap names the hypothetical finding, not the gap -- DONE 2026-10-03 (`dz_<name>_gap.txt` + a gap-worded row in both bats; `lint_unraised_findings` enforces it)

Deferred from the same decision. When `log_gap_check` cannot read a log
while elevated, the row reads "Event-log records missing with no clear
event"; when `cross_api_check` cannot enumerate the Task Scheduler, the row
reads "Cross-API disagreement or hidden task - rootkit indicator". The
printed `[WARNING]` line now names the gap, but the adjudication worksheet
and the HTML findings index show the row. Fix shape: the tool writes a
second marker (`dz_<name>_gap.txt`) when its raise is a gap, and the bat's
`:dz_finding` call site picks a gap wording for that row. Sites (tool:line
as of 2026-10-03): audit_policy_check 92/220; baseline_diff 483;
cbs_integrity_check 350/421/423; cross_api_check 352/422/523/577/595;
driver_audit 372; hosts_check 492/498; log_gap_check 129/274/315;
module_inspect 579/592; persistence_extra 478/548/591/614/776; startup_eval
223/235/303; doze_sec.bat / doze_sec_noAdmin.bat (defender_core_check not found).

## A shipped list whose content changes should bump its `# Last verified` date -- DONE 2026-10-03 (`tools/lint_threat_list_dates.ps1`: a digest of the entries in the header; `-Stamp` re-verifies)

The elevated field run of 2026-09-25 12:51 replaced the runtime copy of
`ttp_manifest.txt` "same date, content differs": the release changed the
file's content without moving its `# Last verified by doze_sec:` header, so
the seed step's tie rule (ties go to the shipped file) did the right thing
only by luck of the rule's direction. A content change to a shipped list is a
new verification and should carry a new date, and a lint (`lint_docs_drift`
or a small check beside `threat_list_seed`) could compare each shipped list's
header date against its last content-changing commit. (Written before the
lint existed; it is built now, as the heading says.) At the time: the
rule as it stands is safe (the shipped file wins a tie), and the cost is one
`replaced` line in the provenance paragraph the first run after a release.

## module_inspect raises the lsass-denied gap on a standard-user token (found 2026-10-03, FIXED the same day)

Fixed in the PR after #227: `Get-LsassDenialVerdict` grades by token, the
deferral is counted through `dz_module_deferred.txt`, the standard-user CI
job asserts the WARNING never prints there, and `RunAsPPL=2` counts as ON.
The original note follows for the record.

Follow-up (DONE 2026-10-03, the PR after #228): Microsoft Learn ("Configure
added LSA protection") says a clean install of Windows 11 22H2+ that is
enterprise-joined and HVCI-capable runs LSASS protected BY DEFAULT with no
`RunAsPPL` value in the registry, so the registry-only rule in Section 12
and in `Get-LsassDenialVerdict` reported that machine class as unprotected.
`tools/lsa_protection_check.ps1` now decides on WinInit Event 12 since this
boot first and the registry second, measured once in Section 4 for both
consumers and the tile; the helpers job's experiment step reports whether a
synthetic WinInit Event 12 can be written on a runner (promote the corpus
entry to a `ci:` plant if it can).

`tools/module_inspect.ps1` prints `[WARNING] lsass module enumeration denied
while LSA Protection is OFF -- lsass injection NOT checked` and raises
WARNING whenever it cannot open lsass and `RunAsPPL` is not 1. A standard
user can NEVER open lsass, so on that token the denial is the token, not the
machine -- the deferral class CLAUDE.md names (a needs-admin skip on a
standard-user token is `[DEFERRED - ADMIN REQUIRED]`, counted through a
`dz_<name>_deferred.txt` marker, never a ledger row). The owner's laptop has
`RunAsPPL=1`, so its standard-user runs take the `[OK] ... consistent with LSA
Protection` branch and have not shown it; a laptop with LSA Protection off
would carry a T1055 row for something the token cannot see. Fix: the
`-Elevated` idiom (cross_api), deferral + count unelevated, unchanged
elevated, self-test both ways, and the standard-user CI job asserts no T1055
row from it. Found while checking which lines PR #226 retagged could print
on the standard-user path; not fixed there to keep that PR to its decision.

## Defender passive mode: extracted and self-tested; the experiment is a declared CI step

The Section 9 Defender core block now lives in `tools/defender_core_check.ps1`
with the passive-mode judgement in a pure function and a self-test, so
`[defender-passive-mode]` carries a `ci:` proof. Microsoft's documentation
(read 2026-09-27) says passive mode is available only on devices onboarded to
Defender for Endpoint, so the `ForceDefenderPassiveMode` policy value is not
expected to flip an un-onboarded runner. The helpers job runs the experiment
anyway and declares the outcome: a flip promotes the entry to a plant and is
asserted; no flip prints `[ SKIP ]` with the reason. Check the step's output
on any run for the actual `AMRunningMode` before/after.

Every Defender tile now reads the Section 9 state line
(`mode|realtime|graded|tamper|sigage`), and since 2026-10-03 the exclusion
tiles read `graded|paths|processes|extensions` from
`tools/defender_exclusions_check.ps1` too (the old tile re-measured, printed
no tile when the query failed, and never showed extension exclusions). No
Defender tile re-measures. First experiment run (2026-10-02): `AMRunningMode`
read `Normal` before and after the policy value; the runner image already
carried a `ForceDefenderPassiveMode` value of its own.

## Offline audit mode (proposed 2026-10-09, not started)

The owner asked for a bootable USB stick. That is out for now: the audit checks
the running Windows, so a booted stick would audit itself, Windows' own
bootable stick (a recovery drive) has no PowerShell, and boot changes can push a
BitLocker PC into recovery. What a bootable stick would really buy is a view a
kernel implant cannot falsify: the report's own READ THIS FIRST says on-host
auditing cannot be authoritative against that adversary. The way to get it is an
offline mode, and a research pass (wf_a41f91ca-3fd) sized it.

- v1 scope: the target disk attached to a second, healthy Windows 10/11 machine.
  That means no boot media, no ADK, no WinPE licensing and no Get-WinEvent limit
  in WinPE.
- A new entry point, for example `tools\offline_audit.ps1`, never the bat. It
  copies the target's hives (with their logs) and its .evtx files, loads only
  the copies, verifies every hive is non-empty (RegLoadKey creates an empty
  hive for a wrong path), and ships a standalone cold unload.
- Roughly 65 checks re-root to files, about 66 need a new data source (task
  XML, hive-based service/firewall/Defender reads, .evtx), and 38 are live-only.
  The live-only checks and the 7 SAM-based ones are declared NOT performed.
- Catalog-signed inbox files read "signature not verifiable offline", never
  "unsigned".
- Time windows anchor to the target's last shutdown.
- The headline output is a diff of the live report against the offline one,
  the RootkitRevealer principle.
- Estimate: 3,000-5,000 new lines plus changes across about 21 tools, over
  several PRs.
- 2026-10-24: the owner asked for "a usb stick or a bootable iso image" and
  chose a READ-ONLY ISO now (`make_usb_stick.ps1 -Iso`, done) and the bootable
  one later, with this mode. A bootable image needs WinPE with its PowerShell
  components (the Windows ADK on the laptop that builds it) and is only useful
  once the audit can read the PC's own disk. When it is built, the BitLocker
  recovery-key warning comes first, in the imperative, before anything boots.

## exec_probe: partial Mark of the Web (found 2026-10-09, DONE 2026-10-10)

Under a Group Policy RemoteSigned execution policy, a checkout extracted from a
downloaded ZIP carries Mark of the Web on some files. exec_probe tests only
itself, so it can pass while a marked helper is refused, and a refused helper
writes no marker, so its check reads OK. A stick made by `make_usb_stick.ps1`
carries file contents only and is immune. A checkout is not.

Done, and wider than proposed. The probe reads every helper's Zone.Identifier
against the Group Policy (RemoteSigned refuses, Unrestricted stops to ask) and
blocks with the names. The question Unrestricted asks could hang the audit
unseen, first at `threat_list_seed`, which runs before the probe; the probe and
every helper before it now run `-NonInteractive`. The zones are measured on a
runner under both policies (windows-smoke, readonly-field-test).

`-NonInteractive` on every helper call after the probe was first recorded as
not taken. DONE 2026-10-10, at the owner's request: every PowerShell either
bat starts (133 and 127 launches) runs `-NonInteractive` before
`-File`/`-Command`, enforced by `tools\lint_noninteractive.ps1`, and so do
the CTI checks `ttp_merge.ps1` generates (`threat_list_seed.ps1` gives lines
an earlier run wrote the flag). A question from any other cause now fails at
once instead of waiting: a cmdlet's confirmation, a provider bootstrap, a
`Read-Host` in a future helper. The printed `Command:` lines a person pastes
are unchanged.

## A user name with an apostrophe silently breaks staged PowerShell (found 2026-10-10, DONE 2026-10-10)

Done: every code site reads its path from the environment, the printed `Command:` lines double the apostrophe with `%X:'=''%`, `tools\lint_quoted_paths.ps1` keeps it that way, and CI runs the audit as a user named `dz o'smoke` and under an apostrophe `TEMP` and `APPDATA`. The sweep also found the end-of-run `[CRITICAL]` census had never counted (a `for /f` backtick beginning with a quote); it now reads through a file. What was found:


The batch files build PowerShell by echoing lines into `%PSRUN%`, and some of
those lines paste a folder path between single quotes: `$x='%VAR%'`. A
Windows user named `O'Brien` has `C:\Users\O'Brien`, so the pasted line is a
parse error. The whole block then prints no verdict and raises nothing.
Section 18's five blocks were fixed on 2026-10-10: they read `$env:IOCDIR`,
and a done marker turns any block that stops early into a raised gap. Seven
lines per script are still exposed, in both scripts:
- **The end-of-run dashboard script:** `$scf='%SUMCODE%'`,
  `$scnt='%SUMCOUNT%'`, `$rem` / `$enf` / `$und` (the remediation paths) and
  `$lgp='%LEDGER%'`. `SUMCODE` and `SUMCOUNT` live in `%TEMP%`, which is under
  the user's profile even on an elevated run. An affected user gets no
  dashboard, and a remediation script holding only the header cmd writes
  before the dashboard runs, from either script.
- **Section 11's PowerShell history check:**
  `Get-Content '%APPDATA%\...\ConsoleHost_history.txt'`.

The printed `Command:` lines that embed `'%IOCDIR%...'` (18a, 18e, 18f, 18g)
are display text, but a reader pasting one hits the same parse error.

Fix: read each path from the environment (`$env:SUMCODE` and so on; cmd's
variables are the child's environment). Prove it with a CI run of the whole
audit under a `TEMP` whose name holds an apostrophe, which will also surface
any site that reading missed. The CI run is the test this needs: only a run
where the path really contains an apostrophe can show what breaks.

## IOC process and DNS-cache matches have never fired in a test (found 2026-10-09; DONE 2026-10-10)

Done: Sections 18a, 18f and 18g now match with `tools\select_lines.ps1` (a list
with nothing to match is NOT performed, never `[OK]`), and the plant harness
fires 18a (a chisel-named process) and 18f (a HOSTS-loaded ngrok.io name),
each with a benign twin and a ledger-row assertion. The follow-up is done too
(2026-10-10): every Section 18 matcher that cannot run (a list missing or
empty, a listing Windows refuses) prints NOT performed and raises a gap row,
18e reads tasks with `Get-ScheduledTask` instead of schtasks' localized CSV
columns, and `tests\section18_gaps.ps1` runs the gap branches. The note that
stood here was wrong twice: it named 18b and 18e when 18c, 18d, 18h and 18k
had the same shape, and it said the summary counted their lines as gaps, which
was false for 18e and 18k. Since 2026-10-10 the plant harness also fires 18c (a
PSEXESVC-named service), 18d (%TEMP%\beacon.bin) and 18h (a HKCU Run value named
ChromeUpdate), each beside a look-alike that must stay out, with a ledger-row
assertion each; 18b and 18e are matched on a planted pipe and tasks in the
helpers job, through the rendered blocks. Not planted, on purpose: 18h's
Defender-policy, UAC, LSA, COM-hijack and proxy entries, which would change how
the machine behaves (the full-run job pins the bad-value judgement on the
runner's real EnableLUA=1 instead). What was found:


While checking the stick's line endings, a search found no test that plants a
process name from `ioc_processes.txt` or puts a domain from `ioc_domains.txt`
in the DNS cache (threat_list_seed's self-test only uses `ioc_domains.txt` as a
seeding fixture). Section 18a (a running process whose name is on the list) and
Section 18f (a C2 domain in the DNS cache) have never been exercised with a
positive match, by CI or by the plant harness. Both read their list with `findstr /i /g:`, which is sensitive to
line endings and has documented quirks with several search strings, so "it
should match" is a claim nobody has checked. Next piece: plant a process
started from a copy of a harmless binary renamed to a listed name, and a DNS
cache entry for a listed domain (HOSTS-free, e.g. a resolver-side record), on
the CI runner only. Each gets a benign twin that must not raise. Assert that
each reaches the ledger under its own section and technique.

### A Ctrl+C in the console-log window leaves the wrapper's variables set (DONE, 2026-10-17)
Fixed: both bats trust the wrapper's variables only with the `-dzTeeChild`
token the wrapper passes its child, and never reuse a timestamp another run's
ChangeLog, Undo file or report carries. The helpers job proves both with real
runs on both bats (CHANGELOG). The original note follows.

Found by the read-only review of the inherited-OUTDIR fix; it predates that
change. At the time neither bat had fixed it. The console-log wrapper sets `DOZE_TEED`,
`DOZE_LOG_TS`, `DOZE_CONSOLE_LOG` and `DOZE_EXIT_FILE` before `setlocal`, so
the child it re-runs can see them, and clears them only after the child
returns. If a person presses Ctrl+C and answers Y to "Terminate batch job",
those lines never run and the values stay in that Command Prompt. The next
audit started in the same window then:
- reads `DOZE_TEED` and skips the console capture;
- takes `TIMESTAMP` from the old `DOZE_LOG_TS`;
- creates `ChangeLog_<TS>.txt` and `Undo_<TS>.bat` with `>`, overwriting the
  interrupted run's record of the changes it made and of how to undo them;
- says the console was captured when it was not.

Proposed fix: the child accepts `DOZE_LOG_TS` only when no `SecurityReport_`,
`ChangeLog_` or `Undo_` file with that timestamp exists yet. Otherwise it
treats the variables as stale, clears them and starts its own capture. Prove
it with a CI step that leaves the variables set in a cmd and checks that the
next run's ChangeLog has a new name.

## Silent all-clears: what the sweep has NOT reached (opened 2026-11-10 by the retrospective)

Seven checks whose failed query read as clean were replaced by tools (Guest,
the two pipe checks, WMI subscriptions, account events, firewall, SMBv1,
WinRM -- CHANGELOG, CLAUDE.md). The sweep was then called done. It was not:
it had only looked for lines that printed `[SKIPPED]` or wrapped a cmdlet in a
dead `try/catch`. Grepping for the shape itself -- an inline line that
silences errors and can print `[OK]` -- finds these, all still as they were.
**None of them is fixed.** Line numbers are at 035bf13.

Section lines (`doze_sec.bat` / `doze_sec_noAdmin.bat`):

| Check | Lines | What a failed read prints today |
|---|---|---|
| ~~RDP enabled / NLA (T1021.001)~~ | DONE 2026-11-11 | `tools/reg_policy_check.ps1 -Check Rdp`; the Group Policy value outranks the local one |
| ~~WDigest (T1003.001)~~ | DONE 2026-11-10 | `tools/cred_settings_check.ps1` |
| ~~NTLM `LmCompatibilityLevel`~~ | DONE 2026-11-10 | `tools/cred_settings_check.ps1`; the raw `reg query ... if errorlevel 1 echo [OK]` above it had the same hole and went with it |
| ~~Alternate data streams in TEMP (T1564.004)~~ | DONE 2026-11-11 | `tools/file_walk_check.ps1 -Check TempAds` |
| ~~Large HTML/HTA in TEMP (HTML smuggling)~~ | DONE 2026-11-11 | `tools/file_walk_check.ps1 -Check TempHtml` |
| ~~Outlook `.msg`/`.oft`~~ | DONE 2026-11-11 | `tools/file_walk_check.ps1 -Check OutlookMsg` |

Dashboard tiles that re-measure instead of reading their section's verdict
(the "a tile that re-measures is a second opinion" class), `doze_sec.bat`
5729-5764 / `doze_sec_noAdmin.bat` 5626-5674: ~~WDigest, NTLM~~ (DONE 2026-11-10: they read `CRED_STATE`), ~~RDP~~ (DONE 2026-11-11: it reads `RDP_STATE`),
~~UAC (`EnableLUA`), Script Block Logging, Winlogon `Userinit`, Winlogon
`Shell`, `AppInit_DLLs`~~ (DONE 2026-11-10: `tools/reg_policy_check.ps1`).

**This list was itself incomplete.** Fixing those five tiles showed that the
SECTION lines behind them had the same hole -- AppInit_DLLs and UAC printed
`[OK]` on a failed read, Winlogon printed an unraised `[SKIPPED]` -- and none
was in the table above. The search that built the table looked for a
silenced read and an `[OK]` on the SAME line; these are two-line blocks
(read on one line, verdict on the next). They are fixed with their tiles.
Before calling the remaining rows the whole list, search per PSRUN BLOCK:
any staged block that contains `-EA SilentlyContinue` and can print `[OK]`.

One caution before any of these is touched: **for a registry VALUE, absent is
a real answer.** `UseLogonCredential` not set means WDigest is off on every
supported Windows; `LmCompatibilityLevel` not set means the default. So the
fix is not "empty is a gap". It is to separate three states -- value present,
value absent under a key that was read, key unreadable -- and only the third
is NOT performed. The file walks (ADS, HTML, Outlook) need the per-directory
idiom `archive_staging` already uses: grade what is readable, name and count
what is not.

Suggested order, by what a miss costs: WDigest and NTLM (credential theft,
and their tiles), then the Winlogon/AppInit tiles (persistence), then RDP,
then the three TEMP/Outlook walks.

**Every row above is done (2026-11-11).** That closes this table, not the
class: the table was built by a per-line search and was already found
incomplete once. The per-PSRUN-block search described above has still not
been run. Two things the last four rows left open, on purpose:

- DONE 2026-11-21 (found by the review of the documentation PR): six inline
  lines printed `[SKIPPED] ... NOT performed` and raised nothing -- Section
  4's suspicious-path, LOLBin and masquerading checks when the process list
  or `select_lines` failed, and Section 17's VPN-client listing. Each is now
  `[WARNING] ... NOT performed` with its own gap row.
- DONE 2026-11-21: the Downloads HTML listing in Section 14 is
  `file_walk_check -Check DownloadsHtml`. It is still a listing (a hit is
  `[INFO]`), but a folder it could not read is a raised gap, and it reads
  Downloads where Windows says it is, so a redirected folder is the one read.
- The three walks do not follow junctions or symbolic links (a link can loop
  or lead to a whole drive). Each link skipped is counted and named in an
  `[INFO]` line. The old inline walk followed them on Windows PowerShell 5.1.

### The per-block search (run 2026-11-11)

The search the paragraph above asked for: every staged PowerShell block (lines
echoed into `%PSRUN%`) that silences an error (`-EA SilentlyContinue`, an empty
`catch{}`, `2>$null`) AND can print `[OK]`. `doze_sec.bat` had 54 staged
blocks on 2026-11-11 (31 on 2026-11-21, as blocks moved into tools); 22 matched. Each was read and classed by one question: **if the
silenced call fails, which line prints?**

Class A -- a failed read reaches `[OK]` (15 blocks):

| Block | What a failed read printed | State |
|---|---|---|
| AMSI-bypass traces in Script Block events (Section 18) | `[OK] No AMSI bypass patterns` | DONE 2026-11-12, `tools/event_scan_check.ps1` |
| Event 7045 service installs (Section 18) | `[OK] No suspicious service installations` | DONE 2026-11-12, `tools/event_scan_check.ps1` |
| Script Block event listing (Section 16) | `[OK] No PS Script Block events found.` | DONE 2026-11-12, `tools/event_scan_check.ps1` |
| Accessibility IFEO debugger (Section 13) | `[OK] No IFEO Debugger hijacks` | DONE 2026-11-12, `tools/accessibility_backdoor_check.ps1` |
| Accessibility backdoor (Section 17): the same registry read again, Defender history, binary signatures | `[OK]` for the registry and for Defender; nothing for a missing binary | DONE 2026-11-12, same tool; Section 17 states Section 13's verdict |
| OpenSSH Server (Section 18, and the cmd dump in Section 10) | `[OK] OpenSSH Server not installed.` | DONE 2026-11-12, `tools/sshd_check.ps1` |
| Ransomware extensions (Section 18, CRITICAL finding) | `[OK] No files with known ransomware extensions` | DONE 2026-11-13, `tools/file_walk_check.ps1 -Check RansomExt` |
| Office macro policy (Section 13) | `[INFO] No explicit per-app macro settings ... defaults apply` | DONE 2026-11-14, `tools/office_macro_check.ps1` |
| Proxy settings, two blocks (Section 3) | `[OK] No proxy settings in registry` / `Not configured` | DONE 2026-11-14, `tools/proxy_check.ps1` (graded: a proxy in effect is a WARNING; WinHTTP read too) |
| RMM software installed (Section 17) | `[OK] No unexpected RMM software found.` | DONE 2026-11-13, `tools/rmm_check.ps1` (Section 4) |
| Run/RunOnce in other users' hives (Section 5) | `[OK] No Run/RunOnce entries in other-user hives.` | DONE 2026-11-14, `tools/persistence_eval.ps1 -Part OtherAccounts` (graded; signed-out accounts read from a copy) |
| Browser credential stores; token cache (Section 18) | `[OK] No unusual recent access` / `modifications` | DONE 2026-11-13, `tools/file_walk_check.ps1 -Check CredStores` / `TokenCache` |
| Registry IOC match (Section 18h) | has a NOT-performed branch, but one entry whose key is denied is swallowed by `catch{}` and not named | DONE 2026-11-14, same staged block: named and raised as `NOT performed in full` |

Class B -- fails loud or to `[INFO]` (2): unsigned DLLs in system paths (a
failed signature read counts as unsigned); Sticky Keys (a failed read prints
`[INFO] ... not set`). DONE 2026-11-16: `tools/system_dll_sig_check.ps1`
(an unread signature is a gap, never "unsigned") and `tools/sticky_keys_check.ps1`
(the logon screen's setting decides; an unread key is a gap).

Class C -- not a defect (5): the named-pipe, service and scheduled-task IOC
matches (each already has a NOT-performed branch); module logging and
transcription (prints `[OK]` either way; no judgement rests on it); RMM
processes (`Get-Process -Name` not finding a name IS the answer).

**RMM tools reach no ledger row (DONE 2026-11-13: `tools/rmm_check.ps1`).** The same search showed that Section 17
prints `[RMM RUNNING] <tool> PID:<n>` and `[RMM INSTALLED] <name>` under tags
outside the severity vocabulary, with no raise: a running remote-access tool
is counted nowhere. The owner decided 2026-11-11: both running and installed
become a counted WARNING. Done in `tools/rmm_check.ps1`, which matches names
on word boundaries (`Atera` no longer matches inside "Lateral").

**DONE 2026-12-28: a valid Microsoft signature does not say which program.**
`cmd.exe` over `utilman.exe` read `[OK]` in Section 17. The program's built-in
name, read from its own bytes, must now be one known for that file. The
rest of System32 and SysWOW64: DONE 2026-12-28, `tools/system_swap_check.ps1`
(Section 14): a shell or script runner under another name is CRITICAL, other
mismatches not measured on a clean Windows are listed. **Open there:** no
client Windows was measured; subfolders are not read; another
build of `pcalua.exe` or `ssh.exe` (no built-in name) is only listed; the
300 s budget was not tried on a slow PC with Defender on.

**DONE 2026-12-28: every program's signature in System32 and SysWOW64**
(`tools/system_sig_check.ps1`, Section 14, T1554). A program that is not
signed as part of Windows (`IsOSBinary`) is CRITICAL when the component store
holds a program of that name and does not keep it in another folder (a fixed
list of sixteen measured names, such as setup.exe), else a WARNING when it has no valid
signature. A validly signed file under the name of a driver program Windows
brings is a WARNING too. A validly signed program of another maker under the
name of a Windows feature that is switched off (telnet.exe) reads CRITICAL. The
three-quarters rule for "the catalogs did not answer" was not tried against a
real catalog failure, and a store listed only in part can grade a name as a
driver's (WARNING) without saying that the store was incomplete.
MEASURED: 994 of 1,004 programs are part of Windows; the other ten are Docker
and Microsoft's own tools, and the store holds none of their names. A signer
made up as `CN=Microsoft Windows` reads Valid once its root is trusted, and is
NOT marked as part of Windows; Section 17's check of the sign-in programs now
reads that mark too. Windows' catalog functions were no faster than
`Get-AuthenticodeSignature` in a way that matters: the time is the first read
from the disk (53 s against 67-83 s, 9 s once in memory). **Open there:** the 5,730
DLLs in the two folders (MEASURED: 90 s through the catalogs; two on the
runner are not validly signed, `azihsmksp.dll` and `D2D1Debug2.dll`), of which
only nine names are checked; subfolders; an older genuine version; client
Windows, preview builds and a slow PC were not measured (420 s budget); a
made-up signer through a signature catalog (the attempt on the runner did not
take).
**DONE 2027-01-02: who judges signatures for Windows** (T1553.003).
`tools/sig_provider_check.ps1` (Section 13) compares every registration in
both views with the table measured on the runner, and asks Windows about an
altered program and an altered script. MEASURED there: the one entry for
programs pointed at `ntdll!DbgUiContinue` made altered copies of seven Windows
programs read Valid. Server 2022 (20348) and Windows 11 ARM64 (26200) hold only
entries of that table, and read clean. **Open there:** Windows 10 and an
x64 client were not measured; a Windows Sandbox or container may keep these
DLLs behind a link, which reads CRITICAL (Section 14 does the same); MEASURED:
with Cryptographic Services stopped the check still reads clean, and a damaged
catalog was not tried; an entry of Windows that names a product's DLL is
CRITICAL even when that file is gone (no such leftover is known); with the
signature catalogs silent a replaced judge DLL cannot be told from a genuine
one (one raised gap says so); the 32-bit view is
compared, not tested with an altered file; installers, catalogs and cabinets
are compared, not tested either; what Windows does with a list, `CryptFlags`
or a bare DLL name where a clean PC has none was not measured, so each is
raised (`CryptFlags` only where Windows has an answer of its own); which judge
Windows picks for a file by its type is not tested; entries that rename an
algorithm (`CryptDllFindOIDInfo`, which name no DLL) are not read; a judge that
never answers holds the check up, as it would every other signature check; an antivirus on a client PC was not tried against the altered copy; a judge patched only in another
process is not seen; the per-user `WinTrust\Trust Providers\Software
Publishing` `State` value (146432 on a clean runner), which can relax the
ordinary check for one account, is not read.

Open, from the review of
Section 17's check: an older genuine version of the same program reads
`[OK]`; a deleted `EaseOfAccessDialog.exe` is only `[INFO]` even where `utilman.exe`
names it; and Windows Sandbox and containers, which may store system files
through other reparse points, were not measured (a link reads CRITICAL).

**DONE 2026-11-21: one measurement.** Section 13's "Accessibility Binary File
Signature Check" block read the same seven signatures that
`accessibility_backdoor_check -Part Binaries` reads in Section 17, so a
replaced `sethc.exe` raised two rows. The Section 13 block is gone; the
section says the signatures are graded in Section 17. Both had accepted any
valid signer whose subject merely contained "Microsoft"; the tool now
requires the organisation `O=Microsoft Corporation` exactly.

## The no-admin bat's standard-user jumps (searched 2026-11-15)
Its 38 staged blocks matched `doze_sec.bat`'s on that date (31 each on 2026-11-21), so the per-block results above carry over. Its 22 `if "%IS_ADMIN%"=="0" goto` jumps (18 remain on 2026-11-21) were read one by one. Most are true deferrals: the Security log, bcdedit, BitLocker, `C:\Windows\Temp`, Get-MpThreatDetection. The others:

| Jump or line | What it hid | State |
|---|---|---|
| Section 9, the whole section | Defender status, disable flags, EDR agents, exclusions, ASR | DONE 2026-11-15: the section runs. Since 2026-11-21 no gate is left in it: the detection history and the ASR rules are tools that defer by themselves |
| Section 17 portproxy (both bats) | the rule check matches the English word "Listen", so a non-English Windows, or a failed `netsh`, prints `[OK]`; the no-admin bat defers it although the PortProxy registry key is readable | DONE: `tools/portproxy_check.ps1` reads the PortProxy key (all four kinds) on both tokens; the tile states its verdict |
| Section 13 Secure Boot | deferred on a standard user; `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State` (written at boot) is readable | DONE: `tools/secure_boot_check.ps1` grades it on both tokens; a failed query is a gap, never "may be legacy BIOS" |
| Section 17 password spray | the deferral line is printed but not added to `DEFERRED_COUNT` | DONE: `event_scan_check -Check Spray` counts the deferral, and its silenced read (an unreadable log printed INFO) is a gap |
| Section 7 unquoted service paths (both bats) | a failed `Get-CimInstance Win32_Service` prints `[SKIPPED] ... NOT performed` and raises nothing | DONE: `tools/unquoted_service_check.ps1` reads the registry ImagePaths and grades by exploitability; a finding now reaches the ledger, which it never did |


## Silent all-clears: the 2026-11-22 survey (open; one PR per group)

The per-block search this section kept asking for, run read-only across both
halves of `doze_sec.bat` and every `tools/*.ps1` on 2026-11-22 (three
searches; the top findings checked against the code by hand). About 40
instances remain of the shape "a query that failed reads as clean": a silenced
read whose empty result reaches `[OK]`, `if errorlevel 1 echo [OK]` after a
command that also exits 1 on failure, `Test-Path` as proof of absence, English
output parsed for a verdict, and a tile that re-measures. Groups, worst first:

| Group | What | Status |
|---|---|---|
| C | `stalkerware_check`: every source (UserList, Shadow, consent stores, processes, services, Uninstall keys, tasks) read silenced; each printed `[OK]` | DONE 2026-11-22: each source asked with `-EA Stop`, a source that did not answer is named in a raised gap, a hit and a gap are both raised, a missing tool and a run that never finished are rows |
| D | `select_lines` exits 1 ("no match") on a missing input and on any crash, so every caller's `else if errorlevel 1 echo [OK]` passes on a failure (Section 4 suspicious paths and LOLBins, 18a/18f/18g) | DONE 2026-11-22: exit 2 for a missing input and for any error (a `trap` and a `catch`); a locked input is pinned on Windows. The five Event 4688 listings that ignore the exit code are in group H |
| E | nine helpers whose death reads as a CLEAN section (no done marker, missing tool `[INFO]`): `persistence_eval` default part, `startup_eval`, `persistence_extra`, `logon_persistence`, `module_inspect`, `service_signature_check`, `edr_presence`, `hosts_check`, `bits_history` | DONE 2026-11-23: each writes a done marker last (and at the early returns after a raised gap); both bats raise a missing helper and "produced no verdict"; a lint step checks all 18 call sites and fails on a removed backstop |
| F1 | DONE 2026-11-23: `logon_persistence` (six checks: a key that could not be read is a named gap, `dz_logon_gap`; a credential provider with no COM registration is counted, one that could not be read is named), `persistence_extra` (an unreadable PS profile is a gap, `dz_psprofile_gap`; unreadable print-processor entries raise the gap they used to only print; the BITS all-clear says "for this user" on a standard-user token), `com_clsid_check` (unreadable root or entries are a gap, `dz_com_gap`, and it now writes a done marker) | DONE |
| F2 | DONE 2026-11-24: `edr_presence` (Sysmon asked of the service manager, only its 1060 is "not installed"; first `-SelfTest`), `service_signature_check` (a service list that could not be read is a raised gap, `dz_svcgate_gap`; a certificate check that throws is "could not verify", never valid; the `[OK]` says how many it could verify), `cross_api_check` (a service key or task node that could not be read is named: a gap elevated, a deferral on a standard-user token; the closing `[OK]` decided by a pure `Get-TaskSummary`). Was: tools that grade a failed read clean: `edr_presence` Sysmon (absence decided by `Get-Service` in an empty catch), `service_signature_check` (WMI failure, `CertProbe` returns valid on an exception, `[OK] All pass` over unread binaries), `cross_api_check` (unreadable tasks counted under an `[OK]`, a service whose `Type` could not be read dropped) | done |
| G1 | DONE 2026-11-24: Section 16's Event 7045 listing reads each record's fields by position (`event_scan_check -Check ServiceInstallList`), never the English `/f:text` labels, and a log it could not read is a raised gap; 18d asks each staging path by name and calls it absent only when its folder answers without it (a path that could not be checked is named and raised; on a standard-user token a folder outside the profile is a counted deferral); 18e queries with `-ErrorAction Stop` and says how many tasks it read; 18a/18g use `tools\ioc_proc_snapshot.ps1`, which counts the processes whose path or command line this token could not see (an `[INFO]` elevated, a counted deferral on a standard-user token); ADFS and Azure AD Connect are "not installed" only on the service manager's 1060. Was: Sections 13-18 inline: 18d `Test-Path`, Event 7045 English labels, 18g/18a empty command lines on a standard-user token, 18e scope, ADFS/AADC `sc query` | done |
| G2 | DONE 2026-11-24: driver signing is asked of the running kernel (`tools\code_integrity_check.ps1`, `NtQuerySystemInformation` code-integrity options: test signing, enforcement off, an attached debugger; readable by a standard user, so no longer deferred), and the tile states its `CODEINT_STATE`; `boot_chain_check` reads the boot configuration by element ID (bcdedit's text only in English), and a configuration it could not read is its own raised row; `smart_health -Mode State` (a drive-health query that did not answer is a gap, read with `set /p`, and the tile reads NOT graded). Was: driver signing by localized `bcdedit` (and its tile re-measures; `boot_chain_check` has the same localization), the SMART tile (`SMART_WARN` starts at 0, so a failed helper reads PASS) | done |
| H1 | DONE 2026-11-24: the Mark-of-the-Web, PowerShell module/transcription logging, LsaCfgFlags, AutoRun, Windows Script Host, SmartScreen and Kerberos encryption-type reads go through `tools\policy_value_check.ps1` (four-state `Read-RegValueState`: a key that could not be read is a raised gap, never `not set` and never `[OK]`; the SmartScreen-off test no longer prints nothing when both reads fail); the five elevated Event 4688 listings say why they are empty (`:dz_evt_verdict`: a Security log that could not be read is a raised gap); INIT Safe Mode says when it could not read the boot mode (`SAFEBOOT_OPTION` as the second source); `-resetTTP` checks that its deletes happened and `-updateTTP` says `[OK]` only when the merge finished. Was: Mark-of-the-Web and logging policy reads, six `[INFO] ... not set` lines on any `reg.exe` failure, Event 4688 listings, INIT Safe Mode and the `-resetTTP`/`-updateTTP` `[OK]` lines | done |
| H2a | DONE 2026-11-24: the `-updateTTP` generated checks call `tools\ttp_detect.ps1` (asked with `-ErrorAction Stop`; hit, clear, not performed or deferred; rows raised by the bat after `call "%TTP_BLOCKS%"`; a file written by an older version is said); `driver_audit` raises a missing or empty hash list, a driver it could not hash and a drop folder it could not list, and reads the runtime list in `IOCDIR`; `ioc_hash_check` (18k) names a folder that refused to list and a file it could not hash; root certificates are judged by when Windows wrote their registry key (`tools\root_cert_check.ps1`), not by `NotBefore`. Was: the `ttp_merge` blocks, `driver_audit` without its hash list, the hash walk, the root-certificate `NotBefore` filter | done |
| H2b | DONE 2026-11-24: the VirusTotal lookups (`vt_check`, `vt_ip_check`, `vt_self_check`) raise every candidate not looked up and a missing key, and say `[OK]` only when all were answered; 18l's connection list no longer falls to an English-only netstat parse; `baseline_diff` names and raises a category it could not read, records it in the baseline and compares it in neither direction, parses its fallbacks by column, and reads Administrators by SID; Section 4 states its path scope (a counted deferral on a standard-user token); the PowerShell history and cloud CLI files go through `tools\account_files_check.ps1` (absent only when the folder answers without them). Was: history and cloud-CLI existence tests, the VirusTotal lookups, `baseline_diff` categories and English parsing, the `vt_ip_check` netstat fallback, `proc_path_grade` scope | done |

Do not call this sweep done from this table either: it was built by three
searches, and the searches named files they read only in part (most of the
newest tools route through verdict functions with gap handling and were
skimmed, not read line by line).

### Second survey for the shape, 2026-11-24 (after #310; C-H2b closed)

Three read-only searches looked for the shape again, not the old list:
silenced query feeding an all-clear, existence tests deciding absence,
English words of localized output, and built-in groups by English name.
Top findings were spot-checked in code before being listed here.

| Group | What | Status |
|---|---|---|
| I1 | DONE 2026-11-25: masquerade_check's skips are raised gaps (a counted deferral where a standard-user token explains them) with a done marker; Defender core and exclusions have no-verdict backstops; SecurityCenter2 unreadable and PSv2 undetermined are raised gaps; the six missing tools raise rows (and a lint fails on any new `[INFO] ... not found`); `:dz_section_clean` never reads an absent ledger with findings counted as CLEAN. Was: checks whose death or failure raises nothing. `masquerade_check`: all six `[SKIPPED]` exits write no marker, so a missing process tree loses the CRITICAL "LSASS copy running" with Section 4 CLEAN; the inline snapshot fallback writes no tree. Defender core and exclusions: no "produced no verdict" backstop. `edr_presence`: SecurityCenter2 unreadable is an unraised `[SKIPPED]`. `psv2_check`: UNKNOWN raises nothing. Six missing tools print `[INFO] ... skipped` (`cross_api_check`, `log_gap_check`, `audit_policy_check`, `boot_chain_check`, `cbs_integrity_check`, `browser_extensions`). `:dz_section_clean`: a ledger findstr cannot open reads CLEAN for every section. | done |
| I2 | DONE 2026-11-25: the seven Security-log listings go through `event_scan_check -Check SecurityList` (fields by XML name; a refused log a gap or a deferral); firewall rules through `tools\firewall_rules_list.ps1` (by property, on both tokens); the TCP views, the Administrators and Remote Desktop Users members (by SID) and the OS summary through `tools\system_listing.ps1`. Was: English labels of localized output. Seven Security-log listings (4672, 4625, 4624, 4698/4702, 4769, 4776, 4648) are `wevtutil /f:text` piped through `findstr` on English labels: empty on a non-English Windows and on a refused log, with no row. Inbound/outbound ALLOW firewall rules (`netsh` "Rule Name"), the ESTABLISHED/LISTENING netstat views, `net localgroup administrators` / "Remote Desktop Users" (no SID-based admin-membership verdict exists in Sections 1-10), `systeminfo` labels. | done |
| I3 | DONE 2026-11-25: reads with `-ErrorAction Stop`, absent only when the parent answers without it (`Test-AbsentForSure`), an unreadable profile, file or policy key a raised gap (`dz_browserext_gap`), a done-marker backstop in both bats, Brave's force-install key read. Was: `browser_extensions` (Section 15): `$ErrorActionPreference='SilentlyContinue'` script-wide, `Test-Path` decides "not installed", silenced profile listing, no gap or done marker -- a force-installed extension behind a denied key or profile reads "no extensions". | done |
| I4 | DONE. I4a 2026-11-25 (PS profiles incl. ISE/VS Code/PS7, netsh helpers, port monitors, time providers, Startup folder, AppCertDlls, IFEO Debugger values: absence asked with -EA Stop, failures raised). I4b 2026-11-26, reworked three times 2026-11-28 (the first version read `[OK]` for 11 of 17 hostile lines; the review of the second's final tree found eleven more classes; two reviews of the third found comparisons by language rules, `[OK]` by folder and file name, and a default-allow tier for other vendors' programs): BootExecute (and six sibling values) and Active Setup StubPaths graded by `boot_activesetup_check`, default-deny in every tier -- `[OK]` only for a line on a table of what Windows, Edge and Chrome keep AND a file that is the program its place and name say, `[INFO]` for other signed lines with nothing able to carry a payload, everything else named; every comparison by character code; unreadable keys and unsearched PATH folders raised as gaps; no path that is not a plain local file is opened; the pure functions held to an allow-list read from the tool's own syntax tree; 197 weakened copies each fail the self-test. Was: Persistence reads that decide absence by `Test-Path`: PowerShell profiles (`persistence_extra`, denied parent folder; ISE/VS Code/PS7 profile names missing), Startup folder (`startup_eval`), netsh helpers / port monitors / time providers / AppCertDlls ("All 0 registered" is never an OK on keys every Windows has), IFEO `Debugger` value read silenced. BootExecute and Active Setup are dumped, never graded. | done |
| I5 | Lower: HOSTS `DataBasePath` never read (a repointed hosts file is graded as the decoy); 18b/18c drop an invalid IOC regex silently; BitLocker reports every error as "edition unavailable"; ADFS/AADC registry fallback; Downloads/AppData `dir` listings; smartctl never requires a positive result; `smart_health`/`disk_info` silent failures; `audit_policy_check` reports a failed read as "DISABLED"; two dashboard tiles that can vanish; OS-type check when CIM and wmic both fail. | open |

## Stored command lines: one judgement (opened 2026-11-28 by the retrospective on #310-#317)

The Active Setup check was reworked to grade what a stored command line runs
AND what that is handed (`tools/boot_activesetup_check.ps1`). A census then
ran every other grader's own functions on ten hostile lines (a script host,
rundll32, msiexec and a plain unsigned program, with payloads in
`C:\ProgramData`, plus one in `C:\Users\Public`). **Only the Run / RunOnce,
Startup (2026-12-12) and service (2026-12-20) rows are fixed.** Do not call another row done from
this table: re-run the ten lines.

| Grader | What it looks at | Hostile lines NOT flagged |
|---|---|---|
| Run / RunOnce of this account and the machine | FIXED 2026-12-12: graded by `boot_activesetup_check -Part Run`, the Active Setup judgement with Run's words; the ten lines are a pinned self-test list and all are raised. Was `persistence_eval` `Get-AutorunVerdict`: content list, hidden-window combination, three staging folders, no signature check | 0 of 10 (was 9 of 10) |
| Run / RunOnce of OTHER accounts (`persistence_eval -Part OtherAccounts`) | still `Get-AutorunVerdict`: moving it needs `boot_activesetup_check` to read a mounted copy of the account's registry | 9 of 10 |
| Startup folders of this account and all users | FIXED 2026-12-12: graded by `boot_activesetup_check -Part Startup`; a shortcut as the command it starts, a placed program or script and an Internet shortcut named (owner's rules); every quoted hostile line re-run as a shortcut reads as it does as a Run value. Was `startup_eval`: content list on target+arguments, staging and signature on the TARGET only | 0 of 10 (was 8 of 10: `[OK] (shortcut -> Microsoft-signed)` for every host, including `powershell.exe -File C:\Users\Public\x.ps1`) |
| Startup folders of OTHER accounts | not read at all (owner's choice: its own PR, with other accounts' Run keys) | not read |
| Scheduled-task actions (`scheduled_tasks_full -Mode Suspicious`) | four staging folders, and `\AppData\` gated by signature | 9 of 10 |
| Service failure actions (`FailureCommand`, "run a program" on crash) | FIXED 2026-12-21: graded by `boot_activesetup_check -Part Service` (`Get-FailureCommandGrade`): in full when a failure action runs it (or may: an undocumented kind, unreadable actions), capped at WARNING and said when none does; Windows' three measured unarmed texts `[OK]`; a `%variable%` read by hand and graded as the machine fills it in, the higher standing; every service key, drivers and instances included. Measured first: 221 runner services with failure actions, 3 with a command, none armed | 0 (was: any command) |
| A NUL inside a stored command line (Run, RunOnce, Startup, Active Setup, service ImagePath, FailureCommand) | FIXED 2026-12-22: every source graded by the shared judgement, and the ServiceDll grade, cut a value at its first NUL (`Split-AtNul`), grade what Windows reads in full, and raise text hidden after it to at least a WARNING that shows it; a value that only ends in NULs is its text alone. Measured for the service manager (ImagePath and failure command) by the crashing-service probe. Startup reads shortcut files, which hold no registry string | 0 (was: 1 per stored line) |
| A NUL inside a machine environment variable (Session Manager\Environment; the SystemRoot value under Windows NT\CurrentVersion) | FIXED 2026-12-23: every machine value the services judgement reads, SystemRoot included, is read up to its first NUL, and one that hides text after it is a WARNING that shows it (`Get-EnvNulLine`). A service's own process and CreateEnvironmentBlock are measured by the crashing-service probe; the service manager's own boot-time environment is not (a runner cannot reboot mid-job) | 0 (was: 1) |
| A service's own `Environment` value and its failure command | OPEN 2026-12-21, found by the review of the failure-command PR: a service key can carry an `Environment` (REG_MULTI_SZ) of its own. The check fills a failure command's variables from the machine's table only; whether the service manager hands the service's own variables to the failure command it starts (or a host in it fills them in from there) is not measured, so `cmd /c %X%\y.exe` with X defined only there would be graded from the machine's X. Measure with the crashing-service probe (one more throwaway service with an Environment value), then grade from what it shows | 1 per service with an Environment value |
| The MSIX signature file's certificate chain | FIXED 2026-12-21: a private chain engine (cache-only URLs, no AIA, no root auto-update) whose only roots are Microsoft Root CA 2010/2011 pinned by thumbprint, code-signing usage required; an expired signer only through a verified RFC 3161 timestamp, the chain built as at its time (`Test-PackageChain`, `Test-ChainStatusOk`, `DzChain`). Measured first: 50 of 50 runner packages clean | 0 (was: a re-signed package block map read `[INFO]`) |
| Service ImagePath and ServiceDll | FIXED 2026-12-20: graded by `boot_activesetup_check -Part Service` (the ten lines are a pinned self-test list and all are raised; a svchost or lsass service by the DLL the host loads). Was `service_signature_check`: signature and staging folder of the binary; arguments never read; a network path opened | 0 of 10 (was: every Windows host with arguments "clean") |
| New or changed entries (`baseline_diff`) | the fullest rule (a host name plus a suspicious folder) -- but only for entries new since a baseline | n/a on a first run |

Also open, same sweep:
- **Paths the data chose are opened.** DONE 2026-12-26 for file paths: a
  read-only survey of all 113 tools found 21 places in 19 tools; each now
  asks `Test-LocalFilePath` (pinned) before it opens a path from data, and
  `lint_local_paths` fails a new signature check without it. Still open,
  from the same survey:
  - **The audit's own temporary folder.** DONE 2026-12-26: `tools\temp_guard.ps1`
    answers before either bat writes anything. A `%TEMP%` or `%TMP%` on a
    network or device path, a mapped drive or a missing folder is replaced
    by a local one (not opened by our tool; the two PowerShell starts
    before the answer are given the Windows temporary folder, because
    PowerShell writes to its temporary folder as it starts), a stored
    setting that names one is
    declared, and each is a WARNING in the report and the ledger. Still
    open there: (1) PowerShell itself reads the account's module folder
    under Documents and writes a cache under `%LOCALAPPDATA%` each time it
    starts, before any line of ours runs, and the line-ending check at the
    top of each bat starts it once before the guard (with the Windows
    temporary folder, but those two folders are still read); (2) `%SystemRoot%`,
    `%LOCALAPPDATA%` and `%USERPROFILE%` are themselves from the
    environment -- the guard asks whether each candidate is local, it does
    not ask where they came from, and the `%SystemRoot%\Temp` the two
    early PowerShell starts are given is not judged at all (unset, it is
    `\Temp` on the current drive, which can be a mapped one); (3) `USERPROFILE\.vt_token` and
    `.dozesec_token` are read from a profile nobody has asked about; (4)
    the `-noAdmin` output folder is under `%USERPROFILE%` with no question;
    (5) a tool run by hand still defaults its markers to `$env:TEMP`;
    (6) a temporary folder that is a junction on a local drive leading to
    a server reads as local (the helper's own "not closed"); (7) what
    PowerShell 5.1 writes there at startup was read from PowerShell 7's
    source; measured on 5.1 (helpers job, 2026-12-26) is only that it MAKES
    a temporary folder that is not there, and leaves it empty;
    (8) after a run with `-noConsoleLog`
    the window keeps `DZ_TEMP_STATE` (always overwritten by the next run).
  - **A `\\?\C:\` path with a segment such as `...` or `.. `** is taken
    as local. Windows reads those literally; whether PowerShell 5.1
    rewrites them first was not measured.
  - **A quoted COM path followed by arguments** (`"C:\x\y.dll" /arg`) is
    flagged `path-form-not-opened` where it was listed as dangling.
  - **Folders the tools walk.** DONE 2026-12-27 for seven tools (not all;
    see "still open"): a folder
    named by the environment or a per-user setting is asked `Get-RootRefusal`
    (a pinned helper) before it is opened, in `account_files_check`,
    `browser_extensions`, `vt_check`, `driver_audit` (drop folders),
    `file_walk_check` (every check), `archive_staging` and `sshd_check`. One
    that is not on this PC is a NOT-performed gap, never a finding (on a work
    PC a redirected folder on a server is ordinary). `GetFolderPath` is asked
    with `DoNotVerify`, so asking where a folder is does not open it. Still
    open: (1) DONE 2026-12-27: the Downloads and AppData program listings are
    `file_walk_check -Check DownloadsExe` / `AppDataExe`; the raw Startup
    listing is gone (the evaluation above it prints a line for every file,
    except Windows' own hidden, system desktop.ini); `%WINDIR%` is
    `%SystemRoot%` in every line that opens something, so the Windows folder
    has one name in the bats; `lint.yml` fails a new line that hands one of
    these variables to a command (a name built from pieces is not seen, and
    a goto from above the profile-folder report to some later label is not). `if exist "%USERPROFILE%\.vt_token"` runs after the
    profile-folder guard, which has settled that value by then. When Downloads was moved and the old folder made a
    junction to it, both names are read and each file is listed twice. The
    `forfiles` lines are gone (2026-12-27; they listed only files OLDER than
    their heading said). Open beside them: `vt_check` and `ioc_hash_check`
    choose recent files by the written date alone, which an archive or an
    installer keeps from years ago (`OutlookMsg` too); System32's subfolders
    are not listed; a program moved into System32, or copied over one there,
    can keep old written and created dates -- NTFS also keeps a change time,
    which did move in both cases (MEASURED 2026-12-27), but on the runner 665
    of 674 programs there had a change time within 14 days against 1 by the
    two dates, so by itself it lists nearly everything: it needs a baseline or
    a signature-and-original-name test beside it (a real PC was not measured); (2) DONE 2026-12-27 for the network case (both bats look at the
    two values with cmd alone before the first start, and
    `tools\profile_guard.ps1` decides what the run uses; open: a `subst`
    drive that leads to a server; the stand-in start on a standard user's
    token was not measured; `%SystemRoot%` (the stand-in, TEMP for the first
    starts and `net.exe` are all built from it) and `PSModulePath` are window
    values nobody judges, and whether a start connects for a network
    `PSModulePath` was not measured; `net use` may exit 2 for a failure that
    is not "not mapped", for example with the Workstation service stopped; a
    caller that passes both
    `DOZE_TEED` and the child token skips the guard). What it closed: **PowerShell's own start
    connects, before any gate runs, when `USERPROFILE` or `LOCALAPPDATA`
    names a network path** -- MEASURED on the runner 2026-12-27 (a child
    that does nothing: one connection to the share for each; none for
    `APPDATA`, `ProgramData` or `PUBLIC`). So for those two variables the
    gates in the tools stop the tools, not the connection. The fix belongs
    in the bats, before the first PowerShell start, as `temp_guard` does for
    TEMP: give that start a local value and judge the real one. Next in
    this item; (3) `driver_audit`'s gate has no Windows case (its roots are TEMP,
    which PowerShell's start itself uses, and two fixed folders); (4)
    `sshd_check`'s is exercised only where sshd is running; (5) the redirected
    roaming folder (the shell-folder setting, not the environment) is
    exercised on the runner only if Windows hands the changed setting to a
    new process (the step prints which); (6) `office_macro_check` and
    `persistence_extra` were only changed to `DoNotVerify` -- their opens were
    gated before, not re-read here; (7) `vt_ip_check`, `vt_self_check`,
    `self_update_check` and `threat_list_sync` read their token file under
    `%USERPROFILE%` with no question of their own: inside an audit the
    profile-folder guard has settled that value first, and started by hand
    PowerShell has already opened the folder before a line of the tool runs; (8) `vt_check`'s gate has no test at
    all; (9) `sshd_check` runs `sc.exe` from `%SystemRoot%` as the
    environment names it, and looks for the keys file under the audit's
    `%ProgramData%` while sshd uses the machine's: a per-process override
    reads "no keys file"; (10) `archive_staging`'s recycle-bin fallback is
    built from `%SystemDrive%`; (11) `file_walk_check -Check CredStores`
    names a refused store but not the reason, and a store whose path could
    not be built is skipped with no line (older than this change); (12) on a
    PC with redirected folders every run carries about four NOT-performed
    rows and no line says what the reader can do -- an opt-in to read a
    redirected folder was not designed; (13) a remembered network drive that
    is not connected reads as a drive the run cannot see, and is refused in
    those words; (14) `persistence_extra` says nothing when the Documents
    folder is on a drive letter the run cannot see (older than this change);
    (15) the Windows step asserts a connection count only for `APPDATA`,
    `ProgramData` and `PUBLIC`; the mapped-drive and shell-folder cases
    assert the printed line only.
  - **A link on a local drive that leads to a server** passes the question
    at every gated open, not only in the walks. And `Get-ChildItem
    -Recurse` in `archive_staging`, `vt_check` and `driver_audit` does not
    skip junctions or symbolic links; not tested on 5.1.
  - **A drive letter defined to a network target** (`subst`,
    `DefineDosDevice`) in the audit's own logon session: asking Windows for
    its type may itself touch that target. Suspected, not measured; it
    needs code already running in that session.
  - **A DOS device name inside a local path** (`C:\x\COM1`, `C:\NUL`)
    passes the question and reaches an existence test. Suspected harmless
    (an attribute query); not measured.
  - **A path form that is neither local nor a network path** (rooted with
    no drive, `C:x`) is skipped without a line in `stalkerware_check` and
    the PowerShell-profile loop of `persistence_extra`; `com_clsid_check`
    flags it.
  - **`unquoted_service_check`** lists a service on a mapped or missing
    drive under its `\??\ or relative` line; ungraded, and the wording is
    off.
  - **Four self-tests prove the answer, not that nothing was opened**
    (`logon_persistence`, `persistence_extra`, `startup_eval`,
    `persistence_eval`: no injectable file probe). `com_clsid_check` and
    `module_inspect` count probe calls; CI measures `com_clsid_check` only.
  - **"Not local" reads as "not there" in two places:** a
    `PendingFileRenameOperations` source and a `CBS.log` corrupt-file path
    on a network path are treated as absent. Both sources need
    administrator rights to write.
  - **`-readSignedOut`** takes each profile folder from `ProfileImagePath`
    and hands `esentutl` a path under it, with no question.
  - **`\??\UNC\host\share\x`** has its prefix cut to a relative `UNC\...`
    in five tools; nothing remote is opened, the entry reads "not found".
  - **Building a certificate chain may reach the network** for a signed
    file an attacker supplies (`Test-Certificate` in `com_clsid_check`,
    chain building behind `Get-AuthenticodeSignature`). Suspected, not
    traced.
  - **The lint is not a proof.** It requires the helper where a signature is
    checked; a `Test-Path` or `Get-Item` on a data path in a tool with no
    signature check would pass it. The survey traced 19 tools by reading and
    judged about 60 from a list of their file calls only.
- **The lists have drifted.** The attack-shaped content list: FIXED
  2026-12-10 for the four tools that kept a copy (`Get-StrongContentPatterns`,
  pinned by `lint_shared_copies`; the two missing `mshtml,runhtmlapplication`
  have it again); `boot_activesetup_check` keeps its larger split list. The
  staging-folder pattern is still OPEN: measured 2026-12-10 (lines holding
  both `\Temp\` and `\Users\Public\` in `tools/`) at 16 definitions in 13
  tools with 9 different contents -- some add `\AppData\`, `\ProgramData\`,
  `\ProgramData\update`, `\Tmp\` or the recycle bin, some do not. Making
  them one changes what several checks flag, so it is a detection change
  with its own measured benign set, not a refactor.
- **The cold cleanup and a hidden Defender exclusion list.** With Defender
  stopped, `tests/cleanup_selftest.ps1` reads Defender's stored exclusions
  directly. Under the Defender CSP policy HideExclusionsFromLocalAdmins,
  Microsoft documents the list as hidden from `Get-MpPreference` and the
  registry editor, but not how the store then answers an administrator: an
  empty answer would read as absent. Measure on a managed PC with the policy
  and Defender stopped (runner-facts prints only the default answer).
- **Cold coverage of a removal target is still a text mention.**
  `tests/safety_invariants.ps1` checks that each Touches cold key appears
  somewhere in `tests/cleanup_selftest.ps1` (`IndexOf`), so a comment naming
  the key counts as coverage. The `left:` targets are read from the syntax
  tree and tied to their exact target (2026-12-10); the removal targets are
  not. Reading each remover's literal target from the cleanup's AST would
  close it.
- **The IFEO Debugger row is raised under T1547**, the technique family the
  Run keys share, not T1546.012 (Image File Execution Options Injection),
  which is what it is. Changing the id moves a manifest row and the coverage
  gates; do it with its own manifest check.
- **Run: what the first review left for later (2026-12-12).** RunOnceEx
  (`HKLM\...\RunOnceEx`, subkeys of numbered values, a different format) is
  not read. A copy of a Microsoft-signed program placed in this account's own
  AppData beside a DLL for it to load reads `[INFO]` by the owner's rule (a
  signature covers the program, not its neighbours): listed, not cleared. A
  remote-access tool started from a Run key with a plain switch
  (`AnyDesk --control`) is `[INFO]` here; Section 4's remote-access check
  names the tool. Active Setup still fills in `%variables%` from the audit's
  own environment (Run reads them by hand now). Run prints no note about PATH
  entries that are not full paths, as Active Setup does.
- **The Run CI step has no Linux mirror.** `.github/ci/run_keys_states.ps1`'s
  patterns were checked by hand against the self-test's wording before the
  first Windows round (2026-12-12); a mirror like
  `tests/boot_activesetup_ci_mirror.ps1` would check them on every push.
- **`ThreatLists/ioc_lolbins.txt` is matched only against RUNNING processes**
  (Section 18g), never against stored command lines.
- **The Active Setup table holds recalled desktop lines.** WinMail, the
  regsvr32 pair, `-ClearIconCache` and `iedkcs32.dll,BrandIEActiveSetup SIGNUP`
  are marked RECALLED in `tools/boot_activesetup_check.ps1`. Measure a real
  Windows 10 and a Windows 11 desktop (an owner's report is enough: the
  `[OK]` and `[INFO]` lines print the raw command) and correct the table.
  The poqexec form in SetupExecute is recalled too, and so is the built-in
  name autochk.exe reports (the CI step prints it).
- **How Windows starts a StubPath is not measured.** The check reads a line
  by CreateProcess's rules. If Active Setup goes through the shell, a `.com`
  or `.bat` beside the `.exe`, or an App Paths entry, could answer to the
  same line. Measure on a throwaway VM (a StubPath naming `x` with `x.exe`
  and `x.bat` side by side), then tighten or relax the "full path at its
  first reading" rule for `[OK]`.
- **Stronger identity for `[OK]`.** The CI step now prints, for each known
  program, `IsOSBinary`, `ProductName` and the product version. Once
  measured, require `IsOSBinary` for the System32 programs and the product
  name for Edge and Chrome (Chrome's installer has no built-in name), and
  consider pinning the root of the signer's chain: a root certificate an
  attacker installed makes their file read as signed under any name.
- **Folder permissions are not read.** "Administrator-only" is by name. A
  vendor folder under Program Files that grants Users write is read as
  administrator-only. `unquoted_service_check` already judges an ACL; share
  it.
- **Links are never followed, so some folders are not searched.** A PATH
  folder that is a link (a version manager's "current" folder) is a raised
  gap on every run of such a machine. Reading where a link leads (without
  opening it) and walking the target the same way would close it.
- **A read after a look can be redirected.** A folder turned into a link
  between the walk and the read that follows is not caught; Windows offers
  no way to refuse links on the way to a file. The older checks have no walk
  at all (first bullet of this list).
- **Signature checks may reach the network.** Building a certificate chain
  can fetch a revocation list or an issuer certificate. This is true of
  every `Get-AuthenticodeSignature` call in the audit, not only this one;
  `-readonly`'s "no network connections" has not been measured against it.
- **Environment the entry's author can set.** `%SystemRoot%`,
  `%ProgramFiles%` and the like are filled in from the auditing process's
  environment; `HKCU\Environment` can override some for the user. Not
  checked here.
- **Not traced:** the package an msiexec product code names; the `.inf` /
  `.ins` files `ie4uinit -BaseSettings` and `BrandIEActiveSetup` read; a file
  placed beside a known program for it to load.
- **Session Manager values not read:** `ServiceControlManagerExtension`
  (a program services.exe loads) is a neighbour of BootExecute and is not
  graded by any check.
- **A 32-bit start of the audit.** This tool reads the real System32 and the
  64-bit registry view from a 32-bit PowerShell (measured in CI); the other
  tools and the bats have not been checked for it, and the bats do not
  relaunch themselves in 64-bit.
- **`echo "$out" | grep -q` in `lint.yml`.** Over 64 KB of output it ends in
  SIGPIPE when grep matches early. Under `set -o pipefail` (a step with
  `shell: bash`, a local runner) a present case then reads "case gone" and a
  present `[FAIL]` reads as none, at random; GitHub's default shell has no
  pipefail, so there the fault is silent. Only the BootExecute / Active
  Setup self-test is that large today (it greps a file). A lint should
  refuse the shape before another self-test grows into it.
- **`$a + 'x', 'y'` in an array literal is `$a + ('x', 'y')`.** 33 rows of a
  test table were one string each and tested nothing (2026-11-28). The
  planned `tools/lint_ps_traps.ps1` should refuse a `+` whose right side is
  an array literal inside `@( )`. It happened again on 2026-12-05: the DNS
  lines of `tests\ioc_list_twins.ps1` were built as `@('    ' + $n, '----', ...)`.
- **A variable named like a parameter IS the parameter.** PowerShell names
  ignore case: `tests\ioc_list_twins.ps1 -Live` assigned a list to `$live`,
  which is the `[switch]$Live` parameter, and threw on its first Windows run
  (2026-12-05; the second instance after a CI `$Roots` / `$roots`). The
  same planned lint should refuse an assignment to a variable whose name
  matches a parameter of the script, compared without case.
- **A signed remote-access or tunnelling tool with plain switches** is
  `[INFO]` in Active Setup, also when a host is named as the value of a
  switch (`-o relay`). Anything else on its line is a WARNING. `rmm_check`
  knows such tools by name; the stored-command-line judgement should use it.
- **AI-agent configuration is a place commands are stored (2026-12-05).**
  Claude Code hooks (`.claude/settings.json`, user and project), Codex and
  Cursor MCP entries, VS Code tasks and MCP servers, skills with
  dynamic-context commands, and agent environment settings all run commands
  without the user typing them, and 2026 intrusions used them (a suspected
  MIDNIGHT NEPTUNE cluster / SOMBERMEME, GTIG 2026-11-16; MAL-2026-3648).
  They belong in the one judgement this section plans, read from each
  agent's own files, with the same door (no network path opened). Measure
  first: hooks and MCP servers are ordinary on a developer PC, so the benign
  set (the owner's own configuration included) comes before any severity.
  Known-bad files to name in it (verified 2026-12-05): `.claude\router_runtime.js`
  and a `SessionStart` hook running `.claude\setup.mjs` (Mini Shai-Hulud,
  Microsoft 2026-05-13: "These get committed into the victim's repos");
  `.vscode\setup.mjs` run from `.vscode\tasks.json` (ChainDrop, Microsoft
  2026-08-04); an MCP server cloned from the MIOU repositories
  (`MCP-Server-Lighter`, `MCP-Server-Aster-DEX`; Apiiro's
  `miou-detection/IOCS.md` lists them and their markers).

Plan: measure what ordinary machines carry first (the CI runner through the
`runner-facts` job; existing field reports), then share one pinned judgement.
False alarms are the risk here: unsigned vendor tools and enterprise logon
scripts are real. Severities are to be proposed with the measured sets, not
before.

## Section 18 indicator lists (opened 2026-12-05 with the AI-enabled-attack indicators)

- **18f matches a domain as a substring.** `select_lines` asks whether a
  line of `ipconfig /displaydns` CONTAINS the entry, so an entry also names
  every longer name that contains it: `wa-meeting.com` matches
  `ottawa-meeting.com`, and `npm-cache.com` matches a mirror named
  `npm-cache.company.example`. A hit is a WARNING, and the shortest names
  were left out for this reason (`ad-g.org`). The fix is a matcher change for
  every domain entry (the whole name, or a suffix that starts after a dot),
  with its own CI case, not a list edit.
- **18f reports a domain a person blocked.** `ipconfig /displaydns` lists
  HOSTS entries, so someone who blackholes a C2 domain in HOSTS gets a "C2
  domain IOC match" for it. The matcher should skip records whose data is
  0.0.0.0 or 127.0.0.1 and say that it did.
- **The auditing account is not the user.** `%LOCALAPPDATA%`, `%APPDATA%`
  and `%TEMP%` in 18d expand for the account that runs the audit; an
  elevation with a separate administrator account checks that account's
  folders, not the user's (the MIOU clipper lives in the user's).
- **A staged LSA Protection switch-off reads `[OK]` in Section 12.** When
  LSASS started protected this boot and `RunAsPPL=0` is in the registry
  now, `lsa_protection_check` grades `[OK]` with an `[INFO]` that a UEFI lock
  or policy overrides the value -- but the same state is someone writing 0
  so that protection ends at the next restart. 18h's
  `Lsa|RunAsPPL|0` row is the only warning for it (an earlier draft of
  #321 removed that row and was caught by review). Measured on CI
  (2026-12-05): one windows-latest runner carried an explicit
  `RunAsPPL=0`, the next did not. Fix in Section 12:
  compare the Lsa key's last-write time with the boot (`Get-RegKeyLastWrite`);
  written after boot is a WARNING, before boot stays `[INFO]` naming both
  causes. Measure first what writes the Lsa key after boot (LSASS may write
  `LsaPid` there at start). Then the 18h row can go.
- **A long-switch hidden PowerShell cradle has no 18g entry.** `bypass -nop`
  was removed because it also matched `-ExecutionPolicy Bypass -NoProfile`;
  an entry that names the cradle's shape (a hidden window AND a download in
  one line) without naming ordinary installers needs a twin set measured on
  real machines first.
- **No place for a generic file name.** 18d raises every hit CRITICAL and
  says "quarantine immediately", so a name another program could use cannot
  go there: PROMPTSTEAL / LAMEHUG's `C:\ProgramData\info\info.txt` was left
  out. A WARNING-level path list (or a path entry that carries its own
  severity) would hold such names.
- **Hashes no Windows check can match.** QUIETVAULT (GTIG), ChainDrop's
  loaders (Microsoft) and Shai-Hulud 2.0's payloads (Datadog) are
  JavaScript; Section 18k hashes only .exe, .dll, .sys, .ps1 and .vbs files
  in a few folders, so they are not in the list. A check that hashed
  `node_modules` folders and the npm cache could use them.
- **Indicator sources this session could not read** (2026-12-05): CERT-UA,
  ESET, SentinelOne, Talos, Wiz, Socket, Koi, Acronis, Unit 42, StepSecurity,
  Snyk, Aikido and Apiiro's blog were refused by the network policy. The
  Windows payloads of the malicious OpenClaw skills (Acronis, 2026-11),
  CERT-UA's LAMEHUG file names and exfiltration host, and the Windows runner
  archive of Shai-Hulud 2.0 (SentinelOne) are therefore not in the lists.
- **No benign twin for Radmin's or Nitro's own folders or tasks**
  (2026-12-07): the UNC7017 entries name `%LOCALAPPDATA%\Radmin\csvc`, the
  tasks `RadminComponentRuntime` and `\NitroRuntime`, and NitroPromotion.exe,
  but no genuine Radmin or Nitro PDF per-user folder or task has been
  measured, so a broader entry (`Radmin`, `Nitro`) would pass
  `tests\ioc_list_twins.ps1`. Measure real installs and pin them. Also open:
  UNC7017's long-lived process is a 32-bit dllhost.exe hosting AppID
  {9AD3E98A-...} (GTIG), which no entry names.
- **Supply-chain sources not read** (2026-12-06): GlassWorm and the Open VSX
  extension waves (Koi, Socket, Manifold, Yeeth), the fast-draft extension,
  and StepSecurity's, Aikido's and SentinelOne's npm write-ups were seen
  only in search results. The supply-chain PR holds what Microsoft, GTIG and
  Datadog published; these are the next sources to read when they can be.
- **`Lsa|DisableRestrictedAdmin|1` looks inverted** (pre-existing; seen in
  the review of #321). Microsoft documents `DisableRestrictedAdmin = 0` as
  the value that turns Restricted Admin mode ON (pass-the-hash over RDP),
  which is what an attacker sets; the row flags 1. Verify against
  Microsoft's page and the row's original source before changing it, and
  check what Section 10/12 already say about the value.
- **DONE 2026-12-05: the AppleJeus and Akira hashes are quarantined.** Both
  rows ended in alternating digit-letter runs a real SHA-256 almost never
  shows, and neither could be traced to a source. Restore them only by
  copying them from the advisory; `tests\ioc_list_twins.ps1` fails if the
  quarantined values come back as live rows.

## Intermittent red on real-Windows CI: checks that read live runner state (opened 2026-12-16)

Three Windows runs went red on trees whose pull-request run had been green.
Each failure is a check reading live runner state, and each is a different
check. "Flake" is not a cause; each needs its own.

- **FIXED in #327: 18k raised a false gap** on the full-run job
  (`resume_entry_exit4.ps1`: "Section 18 raised gap row(s) on a healthy
  runner: ... File hash IOC match NOT performed"). The file was not named in
  the log. A file being written while it was hashed is the likely cause:
  `Get-FileHash` opens with FileShare.Read, which conflicts with any writer.
  `ioc_hash_check` now reads with ReadWrite and Delete sharing, retries an
  "in use" refusal out of a shared budget (`Get-HashTry`), names the reason,
  calls a file gone only when the nearest folder that answers lacks it, names a
  folder it lists but cannot open (a trailing dot or space), and never opens
  a link (decided by reparse tag, so a compressed file is still hashed). The CI step prints the
  report's NOT performed lines before it throws, and the helpers job MEASURES
  what `Get-FileHash` does with such a file. If it recurs, the printed line
  names the file.
- **DONE (the PR after #327): 18k walks folder by folder and never follows a
  folder link.** Measured on #327's run: Windows PowerShell 5.1's
  `Get-ChildItem -Recurse` stopped with a Win32Exception at a folder named
  with a trailing dot, so one such folder cut 18k short. `Invoke-HashWalk`
  lists one folder at a time; a folder that fails to list gives up its
  names and each entry is fetched alone; a link is named, never entered.
  The item below is kept for its history.
- **Open: 18k's 500-file cap.** Candidates past `-MaxFiles` are declared
  (`[INFO] N more candidate file(s) were not hashed`) under an `[OK]`, so an
  attacker who writes 500 junk `.ps1` files can push a payload past it, and
  `-Force` (hidden files) makes the cap easier to reach. Raising it as a gap
  would fire on every developer machine with a busy TEMP. Options to weigh,
  measured first on a real desktop: hash newest-first with a larger cap and
  a time budget; or hash every file by size class; or raise only when files
  were cut from the user's own TEMP or Downloads.
- **Open: the standard-user job's 18k gap** (main 62aa9c1, job
  153654612754: "Section 18 raised a gap a standard user should not have").
  The log did not say which file or folder; `tests\noadmin_smoke.ps1` now
  prints the report's NOT performed lines, so the next red run names it.
- **(History) Open: 18k's walk itself may follow a directory link.** The tool no
  longer OPENS a link or a cloud placeholder (#327), but it lists with
  `Get-ChildItem -Recurse`, and Windows PowerShell 5.1 is recalled to follow
  a directory symbolic link while recursing (pwsh 6+ does not, unless told).
  A directory link in TEMP to `\\host\share` would then be LISTED over the
  network. Measure it on a runner (plant a directory link to a local folder
  and see whether its files become candidates). If it does follow, walk
  folder by folder and skip reparse-point folders, as `file_walk_check`
  does.
- **Open: the archive-staging coverage verdict** (eb76ea5, full-run job,
  `resume_entry_exit4.ps1:139`). Section 14 printed "the folders declared
  above are NOT covered", so the verdict line the step expects was missing.
  The step prints Section 14; read which folder it declared and why.
- **Fixed in #328, to be confirmed by its next standard-user run: a Section
  12 header counted as a regression** (eb00962, 62aa9c1, fffae64). The cause,
  found by reading: `lsass_dump_config` printed its all-clear only with NO
  deferral, and a SYSTEM crash-dump folder that exists on some runner images
  (and on any PC where a service once crashed) cannot be listed by a standard
  user -- a deferral, so the settings verdict vanished. Unlistable folders
  are now their own list: the settings all-clear still prints, naming only
  what was searched; an unreadable KEY still suppresses it. The assertion
  now prints the whole subsection, so a run that is still red names why.
- **Open, from the two reviews of c83a4be (the dump search), not fixed in
  the PR that fixed their blockers:**
  - **A folder the dump search cannot open by name is declared, not
    searched.** A device name (`NUL`, `nul.640`) or a trailing-dot folder is
    a raised gap. Listing it through `\\?\` (no Win32 normalisation) would
    search it instead. That PR's CI prints how 5.1 answers both
    `Get-ChildItem -LiteralPath` and `GetFileSystemEntries('\\?\...')` on a
    `NUL` folder; read that before relying on the second.
  - **Device names with an extension are refused as on Windows 10.**
    Windows 11 reportedly no longer reads `con.murphy` as a device, so a
    profile folder with such a name would draw false gaps there. Declared,
    never silent; measure on a Windows 11 runner before relaxing it.
  - **Only %TEMP%, %LOCALAPPDATA%, %APPDATA% and %USERPROFILE% are read as
    SYSTEM's.** A configured folder built from `%USERNAME%` or `%HOMEPATH%`
    is searched as this account's only; the setting itself still raises.
  - **A volume mounted on a folder is a declared gap.** A profile disk
    (FSLogix, remote-desktop profile disks, a disk mounted at `C:\Users`)
    puts the default dump folders behind a link whose target is a volume,
    and the walk refuses it: up to two WARNING gaps on every audit there
    (an `[INFO]` instead where the every-program WER folder names the same
    folder). Windows
    PowerShell's `.Target` reads a relative link exactly like a volume, so
    following volumes needs the reparse data itself (FSCTL_GET_REPARSE_POINT,
    opened with FILE_FLAG_OPEN_REPARSE_POINT: the tag, SYMLINK_FLAG_RELATIVE
    and the substitute name), and the volume checked against the machine's
    own volume list (FindFirstVolumeW), never resolved through DosDevices.
  - **Not closed: a blind swap between a check and an open.** The search
    lists the walked path; asks the dump folder itself again before each
    subfolder is listed; re-checks each subfolder by its attributes just
    before listing it, and every folder a file or a link is reached through
    just before reading it or where it points (an open for attributes alone
    breaks no lock, so it gives no signal to wait on); reads headers through
    a handle that never follows a link; and stops the search of a dump
    folder at the first change it sees. Every open (a listing, a reparse-tag
    read, a header read, a target read) is preceded by those checks, so a
    swap made back and forth must land in the moment between a check and
    the open after it, without any check seeing it first; each open is one
    such moment. That swap is still possible, and so is a swap
    of a folder ABOVE the dump folder (checked by the walk, then the dump
    folder's own baseline, before any listing; not asked again, and every
    later query by full path, the dump folder's own re-checks included,
    would walk such a swap). Opening each
    folder with BACKUP_SEMANTICS|OPEN_REPARSE_POINT and holding the handle
    without FILE_SHARE_DELETE across its listing and its reads (measure
    whether that pins its ancestors), or listing through such a handle
    (NtQueryDirectoryFile), would close it.
  - **Not closed: a file read through its reparse point.** A file listed as
    a compressed, deduplicated or locally kept cloud file is re-checked (tag
    and kind) and then opened WITHOUT FILE_FLAG_OPEN_REPARSE_POINT, as
    Windows reads it; a swap made blind between the re-check and the open is
    followed. Opening with the flag, reading the tag from the handle
    (FileAttributeTagInfo) and reopening by file ID would close it.
  - **A swap with no privilege at all is worth measuring.** The review named
    a junction into `\RPC Control` plus an object-manager symbolic link as a
    way to plant a link without Developer Mode; the race above was written
    as needing it.
  - **One compile is a single point of failure.** If `Add-Type` fails (a
    blocked compiler), every dump folder is refused, loudly. A name on disk
    can be read without compiled code (`EnumerateFileSystemEntries(parent,
    name)` returns the long name).
  - **DONE (the PR after #330): 18k walks by file ID.** It listed a folder,
    then later listed its subfolders and hashed its files by path, and each
    followed a link. Now each priority folder is walked from its drive root
    (`Get-FolderRefusal`, pinned), opened once, listed through its handle,
    and every subfolder and file opened by the file ID its listing gave
    (`DozeSec.IdWalk`: `GetFileInformationByHandleEx` FileIdExtdDirectoryInfo,
    `OpenFileById`, never following a reparse point). The owner chose this
    over the re-check scheme above (2026-12-19). Open from it:
    - **the root's own path is opened once** after the walk (its ancestors are
      walked by path, one moment);
    - **a deduplicated or local cloud file is read by a second open that
      follows its reparse point** (a CompactOS file showed none and is read
      through its first handle, measured on #331's run). Such an open DOES
      follow a symbolic link to a share (measured, #331). The file is held
      by a handle sharing read only across that open (a write open is
      refused, measured on #332; a rename was allowed on 26100, which moves
      neither the ID nor the data), checked to be the same file and volume after, and its
      held handle's tag checked again after the hash; still open: a reparse
      point set through a handle holding only FILE_WRITE_ATTRIBUTES, which
      no share mode stops (needs symlink rights to make a file a link);
    - **FAT or exFAT priority folders** are a gap (no file IDs there).
    - The tag change that matters for the reopen, making a FILE a symbolic
      link, needs SeCreateSymbolicLinkPrivilege or Developer Mode (a junction
      cannot be set on a file); that bounds the race above.
  - **Ways 18k still reads clean, older than the walk by ID** (named by its
    review, 2026-12-19):
    - **its candidate filter trusts the listing.** A file's write time can be
      set back past the 14-day window, and its size padded past 650 MB, by
      whoever wrote it. Hashing every executable kind whatever its date, newest
      first, under the time budget, would close the first; the second is a
      size class to read in part.
    - **opening by ID fixes WHICH file is read, not what it holds.** An oplock
      break on the open still tells a writer to change the content before the
      read; reading under a share mode that denies writers (and naming a file
      that refuses it) would close it.
    - **Add-Type compiles through a DLL written to %TEMP%** and loads it into
      the elevated process: a TEMP writer can race it. Every tool that
      compiles shares it (about thirteen: 18k, the dump search, file_walk_check,
      masquerade_check, code_integrity_check, proxy_check, secure_boot_check,
      make_usb_stick, the RegTime helpers, among others); compiling into a
      folder only administrators can write, or shipping the compiled type, is
      its own PR.
    - **the 500-file cap** (the entry above).
  - **18k's syntax-tree proof: one hole left.** It flags `$script:`
    variables and names ending in `Live`, but a pure function can still reach
    an UNQUALIFIED script-level variable through dynamic scoping (a door the
    main body holds, passed on by name). The code is clean today; flagging
    every variable that is not a parameter, an assigned local, an automatic
    or listed data would close it.
  - **Move the dump search onto `DozeSec.IdWalk`.** It closes the dump
    search's declared per-open moment the same way, and its re-check scheme
    (rounds 5-10 of #328-#330) then retires.
  - **A SUBST or DefineDosDevice drive's root is not checked.** A drive
    letter mapped onto a folder is walked from its own root, not from where
    it really lives, and a mapping made onto a network path could lead the
    audit to a share (it needs the mapping in the auditor's own session).
  - **One bad entry hides the whole dump folder.** When the folder's own
    listing throws, the folder is one gap, and a dump beside the bad entry
    drops from CRITICAL to WARNING. 18k reads names without .NET's
    normalisation and fetches each entry alone (`Invoke-HashWalk`); the dump
    search could do the same.
  - **Ordinary paths print as text.** Only the odd names go through
    `Get-ShownText`, so a refused folder or a dump whose name holds an
    invisible character prints as its look-alike.
  - **No scripted mutation suite.** The 84 weakened copies that each fail
    the self-test were checked by hand (as `boot_activesetup_mutations.ps1`
    does for the shared judgement); a scripted run would keep that true.

## The output folder is writable by a standard user (found by review, 2026-12-24; FIXED 2026-12-25)

`doze_sec.bat` made `C:\SecurityAudit` with a plain `mkdir`. MEASURED on a
runner (`.github/ci/runner_facts.ps1`): such a folder inherits
`Authenticated Users: Modify` on itself and on every file in it, and a
standard user can make the folder first and then owns it. The elevated audit
read its lists from there and `call`ed `ThreatLists\ttp_generated_checks.bat`.

`tools\outdir_guard.ps1` now creates the folder together with its rules
(SYSTEM and Administrators full control; the account that ran the audit may
read) before either bat reads or writes it. A folder that is there and not
safe is renamed aside as it is and a new one made; the run raises that once.
The first draft repaired an open folder in place, and a review walked
through it five ways (a handle from before the lock, a swap for a junction
between two path checks, a file made between the walk and the read-back, a
marker in a folder its attacker could write, a console log written before
the check). The verify-then-call gap on the generated checks file is closed
by the same change: nobody but an administrator can write the file, and no
handle from before exists in a new folder.

Still open:

- **A standard user can block an elevated audit** by keeping the open
  folder in use: the rename fails, the audit stops and says how to clear
  it. Visible, never silent; only on a PC whose folder is still open.
- **The renamed folder is left as it was**, readable and writable by every
  account. It holds the owner's earlier reports. Nothing reads it.
- **A saved baseline is not carried over.** The first run after the rename
  has nothing to compare against.
- **The standard-user bat** writes under the user's own profile, which
  anything running as that user can change. That is the account's own
  boundary; nothing runs elevated from it.
- **`%TEMP%`** of the elevated run holds the markers and staged blocks. With
  UAC it is the administrator's own profile; where a standard user elevates
  with another account's password it is that account's. Not swept here.
- **A marker an administrator forges by hand.** A folder locked by hand
  reads safe only if a file in it has the marker's exact owner, rules and
  content. A standard user can supply the content; the rules (SYSTEM full
  control, Administrators modify, inheritance off) are not what the usual
  full-control lock gives (MEASURED: `icacls /inheritance:r /grant:r ... /T`
  gives every file full control for both, and that is rejected). A lock
  that grants Administrators Modify instead would produce them.
- **A reader can deny the audit a file.** The account that ran the audit
  (and any group an administrator later grants read) can hold a list file
  open without sharing, so the audit's read fails. The check that needed
  the file says it did not run; nothing reads as clean.
- **The rules on `C:\` itself are not read.** By default no standard user
  may delete or rename a folder at the root; where someone changed that,
  the new folder could be renamed away after the check.
- **Killed between the rename and the note**, a run leaves the old folder
  renamed and no line saying so. The next run answers `created`.
- **Two elevated audits starting in the same second** can each replace
  the folder; the guard runs before the run lock (the lock lives in the
  folder). The second one's note then names the first one's new folder.
- **MEASURED: a folder with a file held open below it is refused, not
  replaced** (the rename fails). So "a write through an old handle lands
  in the renamed folder" has no case that runs; it holds by design only.
- **Not measured:**
  and that nobody else can rename the folder while the guard's handle is
  held (the rename goes through that handle, so the verdict does not lean
  on it).
