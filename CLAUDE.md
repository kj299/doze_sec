# doze_sec — repo guidance

Windows 10/11 security audit tool. Scope, coverage matrices, non-goals, and
known detection gaps are defined in THREAT_MODEL.md — keep it (and the
README coverage counts) in sync when adding or removing detections. Main deliverables are two large cmd.exe
batch scripts (`doze_sec.bat`, `doze_sec_noAdmin.bat`) plus PowerShell helpers
in `tools/`. Target platform: every Windows 10 and Windows 11 build — assume
only built-in Windows PowerShell 5.1 and cmd.exe. Do not use `pwsh`-only
(PowerShell 7) syntax in `tools/*.ps1`, and do not assume `wmic` exists
(removed in Windows 11 24H2+; always provide a fallback).

## Batch comment rule (REQUIRED — recurring bug class)

**Never use `::` comments inside parenthesized blocks** (`if (...)`,
`for ... do (...)`, `else (...)`). cmd.exe parses `::` as a label, not a
comment, inside `( )` scopes:

- a `)` in the comment text closes the block prematurely — both if/else
  branches fire and "The system cannot find the drive specified." errors
  appear (issue #108);
- two adjacent `::` lines execute the second one as a command;
- a `::` as the last line of a block is a syntax error.

Use `rem` for every comment inside a parenthesized block. `::` is fine at
top level (column-0 section banners etc.). Note that `rem` text still
undergoes `%var%` expansion at parse time — write `date`/`time`, not
`%date%`/`%time%`, in comment text, and never end a `rem` line with `^`.

History: this bug class recurred in issues #35, #36, #39, PR #93 review,
and #108. It is now enforced by lint.

## Never leave the user's machine unusable (REQUIRED)

A command or test handed to a person to run on their own machine must not be
able to leave that machine unusable. This is not hypothetical: the detection
harness registers a credential provider, a screensaver and a Winlogon Notify
handler that all point at DLLs which deliberately do not exist. On an ephemeral
CI runner that is invisible -- nothing ever locks it. On a real laptop, the
screen locked mid-run, LogonUI could not draw an unlock UI, Ctrl+Alt+Del did
nothing, and the owner was locked out of their own machine. The runbook had
told them to start it and walk away.

So, for anything a user runs locally:

- **Default to the safe path.** Destructive or lock-out-capable behavior is
  opt-in via an explicit switch, never the default. `manual_ci.ps1` passes
  `-NoLockScreenRisk` unless `-AllowLockScreenRisk` is given.
- **Warn in the imperative, up front, and say what the bad outcome is** --
  "you would be locked out and need a hard power-off", not "may affect logon".
  A warning that does not name the consequence is not a warning.
- **A skipped dangerous check is declared, never silent** (`[ SKIP ]` with a
  reason), so a green run can never imply coverage it did not have.
- **Ask what happens if this is interrupted**, and ship the recovery: cleanup
  must be runnable standalone and cold (`tests\cleanup_selftest.ps1`), not only
  as an in-process `finally`. And the recovery must not say "gone" about what
  it could not see: it answered ABSENT for a plant it could not read and
  REMOVED for one it failed to remove until 2026-12-10. Now ABSENT needs a
  not-found answer, REMOVED a check after the removal, and anything else is
  FAILED with exit 1 (`Invoke-Removal`; its `-SelfTest` runs denied keys on
  Windows). It removes only by marker, never by folder: a `\Users\Public\`
  match removed an attacker's AppInit DLL as "ours". A plant it deliberately
  leaves (a protective setting an owner's own policy looks like) is declared
  `left:<name>` in the harness and in `$LeftByDesign` (read from the syntax
  tree, assigned exactly once), and `safety_invariants` allows it only for a
  name on its OWN list, tied to the exact target it may leave, with an empty
  Affects: an empty Affects does not prove a plant harmless (the sticky-keys
  IFEO hijack has one), and a name alone could be borrowed by another plant.
- **Copy from a snapshot, mount the copy, never open the original.**
  Section 5 reads a signed-out account's Run keys by mounting its registry.
  A hive left mounted from the account's OWN `NTUSER.DAT` gives that person
  a temporary profile at their next sign-in -- their desktop and files appear
  gone -- and so does merely holding the file open while they sign in: the
  first draft copied it with `Copy-Item`, and a review caught that a sign-in
  during that second collides with the copy. So the audit copies it from a
  Volume Shadow Copy (`esentutl /y /vss`), mounts the copy (`HKU\dz_sec_*`),
  and treats a failed snapshot as a gap, never a reason to fall back to a
  plain copy; an interrupted run leaves only a copy, the next run removes it,
  and `tools\unload_audit_hives.ps1` does it standalone. And a snapshot has
  its own blast radius: when shadow storage is full Windows deletes the
  oldest restore point, and `esentutl /vss` is a stock intrusion alert on a
  managed PC -- so the whole thing is opt-in (`-readSignedOut`), warned with
  both outcomes named, refused with `-readonly` (`lint_readonly` requires the
  exact gate line). The second review found both; the first draft had made
  it the default. `RegLoadAppKey` is not the way out:
  Microsoft documents it failing unless every key in the hive shares one
  security descriptor, which a user hive never does.
- **Test artifacts are quarantined and stamped.** A harness run passes
  `-selftest`: output goes under `…\SecurityAudit\selftest\` and the report
  opens with `*** TEST RUN -- every finding below was planted ***`. A report of
  planted findings must never be mistakable for, or auto-diffed against, a real
  audit -- the owner opened one and asked how to fix their computer.
- **Every plant declares its blast radius.** Each case in
  `tests/detection_selftest.ps1` carries `Touches` (every host mutation, as
  `kind:target`) and `Affects` (which of logon / boot / network / defense it
  can hit). `tests/safety_invariants.ps1` reads the harness AST and fails on
  any plant without a declaration, infers the axes from what the plant body
  touches so a declaration cannot be quietly omitted, and requires the cold
  cleanup to cover every declared target. Its `-SelfTest` proves it fails on
  a mutated harness. The harness prints the blast radius before it plants.
- **Two activities, two scripts.** On the machine a person is sitting at:
  `tests\field_test.ps1` -- runs the audit with `-readonly` (no change outside
  the output folder and the temp folder, no network connections), proves that
  claim before/after, and hands every finding over for adjudication against
  `tests\benign_corpus.txt`. The plant harness (`manual_ci.ps1`,
  `detection_selftest.ps1`) is for a throwaway VM or CI only. `-readonly` is
  kept honest by `tools\lint_readonly.ps1`: every `reg add` / `bcdedit /set` /
  restore-point / download site in the bats must stay behind a gate.
- **Every known false positive is catalogued.** `tests\benign_corpus.txt`
  names each benign look-alike, the tool's line for it, its allowed severity,
  and the test that proves it (`harness:` Invert case, `ci:` step, or a
  `field:` reason). `tools\benign_corpus_check.ps1 -Mode Lint` fails on an
  unresolvable proof or an uncatalogued Invert case; `-Mode Report` grades a
  real report and is run by `field_test.ps1`, the harness and the full-run
  job. A `field:` proof is a promise, not a proof: when the benign state can
  be planted on a runner (plant its malign twin beside it, so the test proves
  the judgement in both directions) or the judgement isolated in a pure
  function, it must be; `field:` alone is for the one input CI cannot produce.
- **The remediation script is the one artifact a person runs elevated.** It is
  generated by `addfix 'tag' "command"` lines echoed into `%PSRUN%`, so the
  command is a *double-quoted PowerShell string* and every `$var` in it expands
  while the file is being WRITTEN, not when the user runs it. Two commands
  shipped broken this way (`\$false` became `\False`; a `$_`/`$ms` block became
  a parse error that voided the entire file). Use single quotes for command
  payloads, and remember cmd eats `^` **outside** double quotes and leaves it
  **inside** them. `tools/lint_remediation.ps1` reproduces the whole expansion
  and parses what would really land on disk; its `-SelfTest` proves it fails on
  each bug class. The generated script asserts elevation, states that it has no
  undo, and its guard text must stay legible with no colour.
- **Remediation is staged, and every fix states its reversal.** `addfix` and
  `addenforce` take an UNDO argument; a fix with no safe reversal passes `''`
  and the generated line says so. Stage 1 (`Remediation_<ts>.ps1`) holds the
  safe, reversible changes; `_enforce.ps1` holds the ones worth observing in
  audit mode first (ASR block); `_undo.ps1` collects the reversals. Fixes can
  be triggered from the findings LEDGER, not just the dashboard prose --
  `if(led 'WARNING' '9' 'T1562.001' '<message substring>')`. The ledger is
  complete by the time the summary block runs. SECTION+CODE is not unique, so
  a trigger also matches part of the message. The fix counter keys on the
  `# FIX: ` marker, never a list of command verbs -- a verb list silently
  dropped fixes it did not recognise while still writing them into the file
  the user runs.
- CI keeps full coverage where the risk does not apply -- a runner has no lock
  screen to break -- so safety on the user's machine costs no test coverage.

## Lint (run before committing batch changes)

```
powershell -NoProfile -ExecutionPolicy Bypass -File tools\lint_batch_comments.ps1
```

Scans all `.bat`/`.cmd` files with a cmd-accurate parenthesis-depth tracker
and fails on any `::` comment inside a block. CI runs the same script on
every push/PR (`.github/workflows/lint.yml`). It needs only built-in
PowerShell (5.1+ on Windows, `pwsh` on CI) — no external dependencies.

## Printing a finding is not raising it (REQUIRED — enforced by lint)

Every verdict the tool produces — the per-section `CLEAN`/`ISSUES FOUND` line,
`FINDINGS COUNTED`, and the process exit code — derives from the findings
ledger. Writing `[CRITICAL] ...` into `%REPORT%` reaches none of them: the
line sits in the report while the section says "CLEAN -- no issues detected".
A retrospective found ~25 checks in exactly that state (Cobalt Strike named
pipes, WMI subscription persistence, IFEO accessibility hijacks, ransomware
extensions, AMSI-bypass traces, unsigned system-path DLLs, recent root certs).

So a check that can print a severity **must** reach the ledger by one of:

- **staged PowerShell block** → run it with
  `call :dz_ps_scan <section> <technique> "<message>"` instead of redirecting
  into `%REPORT%`. It appends the output, grades it with `tools\block_sev.ps1`
  (leading-tag parsing — `[OK]`/`[INFO]`/`[SKIPPED]` never inflate a block),
  and raises once at the highest severity the block printed;
- **marker file** → the tool writes a severity word to `%TEMP%\dz_<name>.txt`
  and the bat reads it with `set /p` and calls `:dz_finding`;
- **direct `echo`** → a `call :dz_finding` beside it.

Anything that prints a tag but is genuinely not a finding (audit
self-degradation, a per-item line whose aggregate raise is elsewhere) goes in
`tests/unraised_allowlist.txt` **with a reason**; the lint prints the used
exemptions and warns about stale ones.

```
powershell -NoProfile -ExecutionPolicy Bypass -File tools\lint_unraised_findings.ps1
```

Fails on any staged block that emits a severity without `:dz_ps_scan` or a
marker, and on any direct `echo [CRITICAL]/[WARNING] ... >> "%REPORT%"` with no
raise nearby. CI runs it on Linux (`lint.yml`) and again on Windows PowerShell
5.1 (`windows-smoke.yml`), where the Windows job also asserts the lint actually
scanned the blocks — a parser regression must not turn into a vacuous pass.
That floor is derived from the bats (an independent count of block starts,
and the lint must have scanned 90% of them), never a constant: it was a fixed
100, and the first change that moved six inline blocks into tools -- the work
this whole section asks for -- failed it at 96. Both jobs carry the guard.
The report-command probe's floor was the second such constant (120
executed): moving two printed checks into tools took it to 119 with nothing
wrong. It is now 90% of the report's own non-helper `Command:` lines.
`tests/detection_selftest.ps1` closes the loop at runtime: any section whose
body prints a finding must declare `ISSUES FOUND`.

**A REAL run now closes that loop too.** The harness asserted the invariant for
a long time while an actual audit never checked itself, so the one machine that
mattered was the only place the check did not run: a field report printed three
`[WARNING] Key ASR rule not in Block mode` lines into Section 9 and then
declared `CLEAN`, and the finding never reached the ledger, `FINDINGS COUNTED`,
the exit code or the remediation script. `tools/verdict_audit.ps1` runs after
Section 18, reuses `tests/unraised_allowlist.txt` so curated exemptions are not
duplicated, appends its result to the report, and raises `AUDITGAP` when a
section printed a finding it never raised.

**A grader that cannot read its input says so.** `tools/block_sev.ps1` returns
`UNREADABLE`, never `OK`, when the block output cannot be read, and retries
briefly first because the caller writes that file with one process and reads it
with the next. `:dz_ps_scan` turns `UNREADABLE` into a declared `AUDITGAP`
finding. Returning `OK` there was the original defect: not inventing a finding
is right, but claiming cleanliness is indistinguishable from having checked.
Checks whose miss would be silent also drop a marker as a backstop (the ASR
block does, alongside its grade), raised only when the grade came back `OK`, so
a correct grade never double-counts.

### A for /f backtick starting with a quote runs nothing (REQUIRED)

`:dz_ps_scan` read the grade back like this:

```
for /f "usebackq delims=" %%s in (`"%PWSH%" ... -Path "%DZ_BLK%" 2^>nul`) do set "DZ_BLKSEV=%%s"
```

cmd runs a `for /f` backtick command through `cmd /c`, and **`cmd /c` strips the
leading and trailing quote when the command line begins with one**. This one
began with `"%PWSH%"`, so the invocation was mangled, produced no output, the
loop body never ran, and `DZ_BLKSEV` kept its `OK` default.

**So no `:dz_ps_scan` block had ever raised a finding** — all eighteen call
sites, both bats, every machine. Office macro policy, Secure Boot, AMSI-bypass
traces, RDP shadowing and the nation-state TTP blocks all printed findings that
reached neither the ledger, `FINDINGS COUNTED`, the section verdict nor the exit
code. The ~25-check silent-finding failure above, living inside the mechanism
built to prevent it.

**The backstop is what hid it.** Only marker-carrying checks survived, and the
ASR block raises its message *from the marker precisely when the grade came back
`OK`* — so its ledger row looked like proof the grader worked. That row was used
to argue `:dz_ps_scan` was fine. It never supported that: it is equally
consistent with the grader raising nothing. **A backstop that fires on the
failure makes the failure invisible; treat "the backstop's row exists" as
evidence the primary path FAILED, never that it worked.**

So: **read a helper's output through a file and `set /p`**, the marker idiom
already used everywhere else. No backticks, no `cmd /c`, no quote stripping.

**It was there a second time, and nothing noticed.** The end-of-run
`[CRITICAL]`-line census, the input to the alarm that catches a section
printing `[CRITICAL]` while raising something lower, was the same shape:
`` for /f ... in (`"%PWSH%" -Command "@(Select-String ...).Count"`) ``. It
never produced a number, so the alarm could never fire. Every CI run read
"no divergence alarm", which was true and proved nothing. An alarm that has
never fired in a test is a promise. It was found only while fixing that
line for another reason; it now reads through a file, and the helpers job
measures the old form counting nothing.

**And never default a grade to `OK`.** `DZ_BLKSEV` now starts at `DZ_NOGRADE`;
if no grade is read the sentinel survives and is declared an `AUDITGAP`. An `OK`
default made a broken grader indistinguishable from a clean block — the same
mistake `block_sev` once made by returning `OK` on an unreadable file.

Measured, not argued: on a runner, against the same file, the bare-relative
invocation graded `WARNING` and the quoted-absolute one graded `OK`.

`tests/assert_printed_findings_raised.ps1` is the gate. It asserts what
`verdict_audit` deliberately cannot — that a printed finding reaches the ledger
under its own **section AND technique**, not merely its section's. Curated
contracts, one per case confirmed by hand, so aggregate blocks (`:dz_ps_scan`
raises once for several printed lines) produce no false positives.

### One severity vocabulary: `[CRITICAL]` and `[WARNING]`, never `[WARN]` (REQUIRED — enforced by lint)

All three gates above read the tag to decide whether a line is a finding, and
all three matched only the long spellings. So a check could print any severity
it liked and stay invisible to every one of them, just by spelling the tag
differently.

A field run did exactly that. Section 13 printed
`[WARN] Sticky Keys shortcut ENABLED (Shift x5 activates at login screen)`, from
a staged block redirected straight into `%REPORT%` with no `:dz_ps_scan` and no
marker — precisely what `lint_unraised_findings` exists to catch. The tag
spelling is what hid the missing raise. The finding:

- **printed** into the report;
- **drove the dashboard tile** (a separate `ck 'WARN' ...` re-check);
- **reached the remediation script the owner runs ELEVATED**, via an `addfix`
  triggered off the dashboard prose rather than the ledger;

and reached the **ledger, `FINDINGS COUNTED`, the section verdict and the exit
code in none of them.** Section 13 read ISSUES FOUND only because BitLocker
(T1486) happened to raise. This is the ASR-block story repeating in a new check.

So: **`[CRITICAL]` and `[WARNING]` are the report's entire severity vocabulary.**
**And `[SKIPPED]` is never raised** (decided 2026-10-03). A check that could
not run and raises that as a finding -- a view an administrator should have
been able to open, an input that is simply absent -- prints
`[WARNING] ... NOT performed`, so the section verdict's "review [WARNING]
entries above" points at a visible line and the summary's warning-line count
agrees with the findings counted. 27 sites in ten tools used to print
`[SKIPPED]` and raise WARNING in the next line; the reader was sent to look
for a WARNING that was not there. `[SKIPPED]` is reserved for gaps that raise
nothing; `[DEFERRED - ADMIN REQUIRED]` for a standard-user token's gaps. The
coverage block counts raised gaps by their NOT-performed phrase ("Gaps
RAISED"), so they do not vanish from coverage when they stop being
`[SKIPPED]`. `lint_unraised_findings` fails on a raised `[SKIPPED]`. **And the ledger row
names what the tool observed.** A raised gap used to travel through the
tool's one severity marker, so the row said what the check WOULD have found
("records missing with no clear event" for a log that could not be read).
A tool keeps two severities and writes `dz_<name>_gap.txt` for the gap; the
bat raises it as its own row, gap-worded, under the same section and
technique, so no `led` trigger fires on a gap and a gap-only run never
prints the all-clear line. The same lint requires the gap marker wherever a
gap line is printed, and its read in both bats.
`tools/lint_report_echo.ps1` fails on `[WARN]`/`[CRIT]`/`[ERROR]`/`[FAIL]`/
`[DANGER]`/`[ALERT]` written into `%REPORT%` **or `%PSRUN%`** — a staged block's
output is report text. Console-only `echo [WARN] ...` status lines are untouched
(≈10 of them in the INIT and CTI paths); the rule is scoped by redirection
target, and a self-test case proves it stays quiet on them, because a lint people
learn to work around is worse than no lint.

**And the sweep that finds such things must be STRUCTURAL, not lexical.** The
first survey for the rule below keyed on advice-shaped wording ("if you do
not...", "this is normal") and reported one instance. There were eight, in five
tools: a gloss is just as often a consequence ("Anyone who can reach this PC
remotely could watch what you do"), a remedy ("Add a TECHNIQUE|TACTIC|NAME
line") or a mechanism ("Deleting the SD value hides a task... Used by
HAFNIUM"). `lint_unraised_findings.ps1` now counts severity tags per emitted
block instead, and it took three tries: the first version required the two
lines to be ADJACENT, which meant fixing each instance -- each fix leaving an
explanatory comment in between -- made its own mutation invisible. It reported
`[OK]` and could not fail. Skipping comments caught 3 of 8; only the
per-region count caught all of them, and only it found the two
`cross_api_check.ps1` instances.

**The tag marks a FINDING, never the sentence that explains one.** The hidden-
account check (T1564.002 -- the one written for someone who may be in danger)
printed its finding and then a line of context, *"Some legitimate software
hides its own service accounts this way..."*, and tagged BOTH `[WARNING]`.
Every gate stayed quiet, correctly: both lines aggregate into the single ledger
row the block raises, so no verdict was wrong. But a real report then showed
**11 `[WARNING]` lines against 9 counted findings**, and a reader who counts is
reading a different number from the tool it is meant to trust. Context beside a
finding is `[INFO]`; the finding line still drives the block's severity, its
marker and its ledger row. Where a block prints several severity-tagged lines
on purpose -- the three ASR rules not in Block mode are three findings
aggregated into one row -- that is the documented aggregate pattern and stays.
The test is whether the extra line is another finding or a gloss on the first.

`block_sev`, `lint_unraised_findings` and `verdict_audit` now also *grade* the
short forms. That is the backstop, not the rule: banning them at the source is
what stops a new spelling going ungraded again.

**`verdict_audit` could not have caught this, and should not be changed to.**
Its rule is per-SECTION: Section 13 raised *something*, so the section counted as
covered. Comparing printed-vs-raised counts instead would be wrong —
`:dz_ps_scan` deliberately raises **once** for a block that prints several
severity lines, and per-item lines whose aggregate raise is elsewhere are already
a documented allowlist category. The static gates are the right catchers here.

**A fix triggers off the LEDGER, not the dashboard prose.** The Sticky Keys
`addfix` matched `$joined -match 'Sticky Keys shortcut enabled'`, so it queued an
elevated command for a finding the tool did not count. Use
`if(led 'WARNING' '<section>' '<technique>' '<message substring>')`.

**The summary header derives from the ledger too.** It read
`0 CRITICAL / 3 WARNING / 30 PASSED` while the same report ended
`FINDINGS COUNTED: 7` — the counters `ck` increments describe the DASHBOARD, and
the divergence ran both ways (one tile WARNING was not a counted finding; five
counted findings had no tile). The CRITICAL and WARNING halves now come from the
same ledger that feeds `FINDINGS COUNTED` and the exit code; the third number
stays a tile count and says so. A reader cannot act on a tool whose first line
disagrees with its last.

## The report is the product (REQUIRED — enforced by lint)

A line the report *prints* must actually reach the report, and a command it
tells the reader to run must actually run. One field run exposed three classes
at once, none of which any findings-oriented gate could see:

- **Odd quote count on an `echo ... >> "%REPORT%"` line.** cmd honours double
  quotes when it looks for a redirection operator, so an unbalanced `"` puts
  the `>>` *inside* a quote. Text, operator and report path are all printed to
  the CONSOLE and the line never reaches the report. Two narrative lines shipped
  this way; the sentence that survived broke mid-clause.
- **A caret inside double quotes.** Outside quotes cmd CONSUMES `^`; inside
  them it leaves it alone. 90 display lines carried `^(`, `^)` or `^|` inside
  quotes, so the report printed stray carets — and pasting
  `wevtutil ... /q:"*[System[^(EventID=4720^)]]"` hands those carets to
  wevtutil, which rejects the XPath.
- **A truncated `Command:` line.** 22 per bat had lost an opening paren
  (`"Get-MpPreference).ExclusionPath"`, `"Test-Path $f) {"`) or stopped
  mid-hashtable (`@{LogName='Security'`). They printed, they looked
  authoritative, and none would run.

So: inside cmd double quotes, escape nothing — `(`, `)`, `|`, `<`, `>`, `&`
are already literal there. Every `Command:` line must be something a reader can
paste and run, and must describe what the check actually does. And the report
must stay plain text: `wevtutil /f:text` leaves NUL-terminated fields in event
text (a field report carried 100 and `grep` called it binary), so
`report_format` strips them once for every event block and the summary
declares the count; `field_test` and the full-run job assert no NUL survives.

```
powershell -NoProfile -ExecutionPolicy Bypass -File tools\lint_report_echo.ps1
```

Fails on an odd quote count, on a caret inside quotes, on unbalanced
`()`/`[]`/`{}` in a `Command:` line, and on a printed `powershell -Command`
payload that does not parse under the 5.1-level AST parser. `-SelfTest` proves
it fails on each class; it reports 210 defects against the code that shipped
them. CI runs it in `lint.yml`, and `manual_ci.ps1` runs it in step 1.

### Parsing is not running (REQUIRED — enforced by probe)

`lint_report_echo` proves a printed `Command:` line parses. That is a weaker
claim than the line makes: the report says "here is how to check this
yourself". This project has already paid for the difference once — two
remediation commands parsed cleanly and could never execute.

`tools/report_command_probe.ps1 -Report <report>` runs them, against the report
a `-readonly` audit just produced, so it tests the exact text a reader would
paste with `%VAR%` already expanded.

- It executes **nothing it cannot prove read-only**, by allowlist — a deny-list
  misses what it has not seen, and this is the one part that touches a machine.
  Six printed lines are genuinely not read-only (the RunOnce `reg add`, the
  `ping`, the self-update `Invoke-WebRequest`); they honestly document the
  audit's own INIT actions, and are skipped **by name with a reason**.
- A line it cannot classify at all is a **failure**, not a skip. Adding a check
  whose `Command:` line uses something new will fail until the allowlist is
  taught what it is — that friction is the point.
- It grades **well-formedness, not findings**. Finding nothing is success; a
  missing path, service, log or optional module is machine state. Do not read a
  green run as more than "the printed line is well-formed and invocable".
- `-ClassifyOnly` runs the gate without executing anything; `-SelfTest` proves
  a malformed command fails, a mutating one is refused, and an unclassifiable
  one fails.
- A trailing `   [note]` on a printed line is documentation, and is stripped
  before execution. It was not, and `reg` received `[also the HKLM twin]` as
  arguments and answered *ERROR: Invalid syntax*.
- **A per-command timeout is not enough.** Two runs of the same tree went from
  3 slow commands to 29, taking the probe from 2.5 to 8.7 minutes; the worst
  case blows the job's own timeout and reads as a hang. `-BudgetSeconds` caps
  total wall clock and DECLARES the remainder as un-probed; the `-MinProbed`
  floor is what keeps that from passing as coverage. A slow command still
  counts as executed, because argument-binding and syntax errors surface in the
  first moments — one still working at the timeout has already shown it is
  well-formed.

**Never use `continue` inside a PowerShell `switch` to skip a loop iteration.**
It leaves the switch, not the loop. An early version of the probe fell through
after deciding to *skip* the RunOnce `reg add` and tried to execute it; on
Linux it died for want of `cmd.exe`, on Windows it would have written the key.
Use `if`/`continue`, and give any executor a guard that refuses a kind it was
never meant to run.

### Parsing on 5.1 is not meaning the same thing on 5.1 (REQUIRED — enforced by lint)

The 5.1 parser check above catches syntax pwsh accepts and 5.1 REJECTS. The
worse class is the opposite: source both engines accept and **read
differently**. There is no parse error to find, so every existing gate is blind
to it, and it stays invisible until a case that depends on it runs on real 5.1.

`tools/hosts_check.ps1` shipped two instances at once. Its UTF-8 BOM strip was:

```
$l = $raw -replace "^\xEF\xBB\xBF", ''      # the mojibake form -- ASCII source, fine
$l = $l   -replace "^<raw BOM bytes>", ''   # meant to be U+FEFF
```

The second held the three raw UTF-8 BOM bytes typed into a **BOM-less** `.ps1`.
Windows PowerShell 5.1 decodes a BOM-less script as ANSI, so those bytes became
`U+00EF U+00BB U+00BF` and the line compiled to an exact **duplicate** of the one
above it. On the only engine this tool ships to, a real `U+FEFF` was never
stripped, the first HOSTS entry then failed the address test, and it was dropped
with no error. `Trim()` does not save it either — .NET does not classify
`U+FEFF` as whitespace. A blackholed `windowsupdate.microsoft.com` on line 1 of
a UTF-8 HOSTS file would have been **invisible**: a false negative, in the check
written specifically to close a false negative.

The test that should have caught it was written `` `u{FEFF} ``, which is
PowerShell 6+ only. 5.1 has no such escape — it drops the backtick and hands you
the literal text — so the case asserted against the string `"u{FEFF}127.0.0.1"`
and **could not fail for its own reason**. It passed on pwsh 7 across four
merges. Real-Windows CI is what finally caught it.

So, in every `.ps1`:

- **Pure ASCII source, everywhere, including comments.** Build the character
  from its code point (`[char]0xFEFF`), or in a regex use the .NET escape
  `\uFEFF` — `\u` is not a PowerShell string escape, so that stays ASCII in the
  source and means the same on both engines. Comments are covered too: not
  because mojibake in a comment breaks anything, but because a lint that has to
  tell a comment from a regex is a lint with an exception list to rot. (The
  repo's one other instance was a comment quoting a Japanese `auditpol` header
  — which rendered as mojibake to exactly the reader it was written for.)
- **No `` `u{...} `` and no `` `e ``** inside a double-quoted string.

- **No `.GetNewClosure()`.** It builds a new *dynamic module* and copies the
  caller's **variables** into it — not its functions — and module code runs in
  its own scope hierarchy with its own root, so a script-scope function is not
  on the lookup chain. pwsh 7 resolves such a call anyway; 5.1 raises
  `CommandNotFoundException`. Pass the value in a script-scoped variable and use
  a plain scriptblock, which is bound to the script session state and sees both.

  This cost `service_signature_check`'s two `Developer`/`Enterprise` MSIX cases,
  which then failed for the **wrong reason**: the probe threw, the package "did
  not resolve", and the fail-closed path returned the very `flagged` bucket the
  cases were asserting on. They only failed because the assertion checks the
  **reason**, not just the verdict. Assert on `Why`, not only `Bucket`.

- **No `$PSCommandPath` in a `param()` default of a script run with
  `powershell -File`.** Windows PowerShell 5.1 leaves it empty while the param
  block is evaluated; pwsh 7 does not. `tests\section18_gaps.ps1` derived its
  repo root that way, passed every Linux run, and died on its first Windows
  run before checking anything. Derive paths in the body from `$PSScriptRoot`
  (as `field_test.ps1` does), or have the caller pass them. It happened again
  on 2026-12-10, to `lint_ps_traps` (a default copied from
  `lint_ps51_portability`, which CI only ran on pwsh); sixteen scripts had the
  shape, each spared only because its Windows callers passed the path or ran
  it in-process (where it found the right folder by luck of layout). Rule 5
  of `lint_ps51_portability` now fails it.

- **A lone `[pscustomobject]` has no `.Count` and no `[0]` on 5.1.** A
  function that returns `@(...)` holding ONE object hands its caller that
  object, not a list; pwsh 7 gives it both members anyway, 5.1 does not. The
  self-test of `lint_ps_traps` asserted `$d.Count -eq 1` and `$d[0].Rule` on
  such a result: nine cases failed on 5.1 and passed on every Linux run;
  #323 was merged with that job red, and the 34 steps after it never ran.
  Return a list behind a comma (`,@(...)`), or wrap the CALL in `@()` where
  it is counted. No lint enforces this one (the shape is a runtime value);
  the 5.1 CI job is what catches it. And put a new gate's CI step AFTER the
  older ones: a failed step skips the rest of its job.
- **No function named like a Windows PowerShell 5.1 built-in alias** (`cp`,
  `r`, `h`, `sc`, `ls`...). An alias resolves before a function, so on 5.1 a
  call to it runs the aliased cmdlet; pwsh on Linux drops many of those
  aliases, so every Linux run passes. A self-test helper named `CP` was about
  to call `Copy-Item` on 5.1 for every case it ran, and one named `R` never
  ran even on Linux (`r` is `Invoke-History` everywhere): two of its cases
  passed only because the call failed. Rule 4 of the lint below holds 5.1's
  alias list written out, since the engine CI lints with lacks it.

```
powershell -NoProfile -ExecutionPolicy Bypass -File tools\lint_ps51_portability.ps1
```

Rule 2 is scoped **by AST**, to double-quoted and here-strings only. A backtick
escapes nothing in a comment, and this repo's comments quote identifiers
markdown-style (`` `else` ``, `` `echo` ``, `` `event ID` ``) — a naive file-wide
regex reported six defects across four files on its first run. A lint people
learn to work around is worse than no lint. `-SelfTest` proves it fails on each
class **and stays quiet on the prose**. CI runs it in `lint.yml`.

**A path never goes into the PowerShell the bats build as pasted text.**
A user named O'Brien has `C:\Users\O'Brien`, and `%TEMP%`, `%APPDATA%` and
a standard user's whole output folder live under it. `$scf='%SUMCODE%'` was
then a parse error, and that user got no dashboard and a remediation script
holding only the header cmd writes before the dashboard runs. PowerShell also
reads the typographic apostrophe as a quote. Read the path from the
environment instead (`$env:SUMCODE`; cmd's variables are the child's
environment), and never paste it in any quoting. Between single quotes an
apostrophe ends the string; in double quotes a `$` or a backtick in the path
is expanded; unquoted, a space splits it. A printed `Command:` line, which a
reader pastes, writes `'%X:'=''%'` so cmd doubles the apostrophe; the
variable must be defined, or that substitution leaves stray text that eats
the line's redirection. `tools\lint_quoted_paths.ps1` derives the path
variables from the bats' own `set` lines and enforces both rules, in every
line shape the bats use. CI's standard-user account is named `dz o'smoke` for
this reason.

**Copied helpers stay identical.** The tools are self-contained on purpose (no
module imports), so a helper several tools need is copied into each.
`tools/lint_shared_copies.ps1` pins the copies of `Get-RegKeyLastWrite`,
`Get-WhenLine`, `Write-WhenCaveat`, the harness's `Remove-HostsMarkerLines`
(in `tests\`: the cold cleanup must run standalone), `Expand-CmdEscapes`
(`tests\section18_gaps.ps1` renders staged blocks with `lint_remediation`'s
copy) and the others in the lint's manifest (the manifest is the list; no count is kept here) byte-identical (comments included); `pending_reboot_check`'s copy had already lost a line when it was
added. When a helper is copied into a second script, add its name to the lint's
manifest. With two copies there is no majority, so a drifted pair names both.

### Three PowerShell shapes that run and do something else (REQUIRED — enforced by lint)

Each parses, runs without an error, and does something other than the line
says. Each shipped here, and a retrospective found them (2026-11-28), not a
gate:

- **A comma-returned list is ONE object in a pipe.** A function that ends
  `return ,$list` (so an empty or one-item list survives assignment) hands a
  pipe the whole list as one object. `make_usb_stick -Iso` filtered
  `@(Get-StoreManifests $store | Where-Object ...)`, so once the laptop's store
  held two manifests no earlier image was retired, and an old image put back
  was vouched for by its own manifest; `@(Get-StoreManifests ...).Count -eq 1`
  beside it was a test that was always true. Assign first, then filter or
  count the variable.
- **In an array literal the comma binds before `+`.**
  `@('#1', '# Captured: ' + (Get-Date), '#3')` is two lists added together:
  the label and the time land on separate lines (`baseline_diff` wrote every
  baseline header that way), and `$a + 'x', 'y'` built 33 rows of an Active
  Setup test table that tested nothing. Parenthesise the sum.
- **Names ignore case, so `$script:elevated` IS `[int]$Elevated`.**
  `boot_activesetup_check` kept the token's state there; -1 ("ask") became 0
  before the token was asked, so every elevated audit deferred a refused PATH
  folder instead of raising it. CI passed because its step always passed
  `-Elevated`. Name state apart from every parameter, and test the path the
  bats take (here: no `-Elevated` at all).

```
powershell -NoProfile -ExecutionPolicy Bypass -File tools\lint_ps_traps.ps1
```

Run over the tree before these fixes it found exactly these sites and one
deliberate demonstration, which carries `# lint_ps_traps: allow comma-return`.
It types a value only where the syntax says what it is (a comparison is a
bool), so `$Throttle = [Math]::Max(...)` is not flagged. `-SelfTest` pins each
shipped shape and the correct forms beside it; lint.yml runs it on pwsh, the
Windows helpers job on 5.1.

### "Unavailable" is not an answer (REQUIRED)

A check that cannot determine its own subject must say so *loudly and
itemised*, and its inability must be visible as a gap rather than absorbed as
calm. The PSv2 engine check — the AMSI downgrade path, T1059.001 — printed
`[SKIPPED] PSv2 state unavailable.` on **five real audits across two dates**,
elevated, and nobody noticed because a single skip reads like housekeeping.

Two failures stacked:

- `try{ Get-WindowsOptionalFeature -Online ... }catch{ ... }` had no
  `-ErrorAction Stop`. The failure was **non-terminating**, so the catch never
  ran and the block emitted *nothing at all* — not the data, not the fallback.
  A `try/catch` around a cmdlet without `-EA Stop` is not error handling.
- The CIM fallback returned nothing, so the `else` printed `[SKIPPED]`.

`tools/psv2_check.ps1` replaces both: five methods, most authoritative first,
and the verdict **names the method that answered**. `[SKIPPED]` only when all
five are inconclusive, and it then lists what was tried.

**Positive and negative evidence are not symmetric.** "v2 launched" proves the
downgrade path exists and outranks every declarative source. "v2 did not
launch" proves much less — absent .NET 3.5, a policy, any startup error looks
identical — so it is consulted **last** and the verdict says it was inferred.
For the same reason the registry method returns *inconclusive* when there is no
`HKLM:` drive at all, rather than reading a missing registry as a missing
engine. **False reassurance is the worse error in a security tool**, so every
method must be able to say "I don't know" separately from "it's fine".

CI treats a `[SKIPPED]` from this tool on a runner as a **failure** — a
runner's PSv2 state is knowable — and asserts the verdict and the ledger marker
agree, since a `[WARNING]` with no marker is a finding that never reaches the
ledger.

**A registry value is the intent; the boot event is the fact.** Section 12 and
`module_inspect` graded LSA Protection from `RunAsPPL` alone, and Microsoft
documents that a clean-installed Windows 11 22H2+ client runs LSASS protected
by default with NO value there, so that machine read as unprotected and raised
twice. `tools/lsa_protection_check.ps1` decides on WinInit Event 12 since this
boot first (proof), the registry second (intent: PENDING when set but not in
effect), and only calls it OFF on evidence; it measures once, in Section 4,
for both consumers. When a check reads a setting, ask whether Windows records
the setting taking EFFECT, and grade on that. And a record's own Computer
field says WHEN in the machine's life it was written: WIN11-02's log clear
was recorded under Setup's random name, before the image was renamed, and
was graded CRITICAL as an intrusion until `log_clear_check` compared the two.

**A managed machine is a different machine too.** Every helper runs as
`powershell -ExecutionPolicy Bypass -File`, and an execution policy set by
Group Policy OVERRIDES Bypass; AppLocker/WDAC run PowerShell in
ConstrainedLanguage. A refused helper writes no marker and no marker reads OK,
so the whole audit could read CLEAN having checked nothing -- the OK-default
mistake at the scale of the entire run. `tools\exec_probe.ps1` runs once,
before the checks; anything but `ok|FullLanguage` prints
`AUDIT NOT PERFORMED` with the evidence and exits 1. Found by reading, while
writing `docs\second-machine.md`; CI plants both conditions. **And a probe
that tests itself proves only itself.** Under a Group Policy RemoteSigned or
Unrestricted policy an unmarked script runs, so the probe passed while a copy
unzipped from a download (every file carrying the Mark of the Web) had each
marked helper refused (no marker: OK) or held at a question nobody could see
-- the audit hung, and not first at the probe: `threat_list_seed` runs before
it, so "before the first helper" had been false. The probe now reads every
helper's Zone.Identifier against the Group Policy, the zones it treats as
downloaded are MEASURED on a runner under both policies, and every
PowerShell the bats start runs `-NonInteractive`, so a question fails at
once instead of waiting where nobody sees it. The flag goes BEFORE `-File`
or `-Command`: after `-File` PowerShell hands it to the script, which the
helpers job measures (a `Read-Host` still waits with the flag there).
`tools\lint_noninteractive.ps1` enforces both rules on every launch, and on
the launch lines `ttp_merge` writes into the CTI checks Section 18 calls;
`threat_list_seed` gives lines an earlier run wrote there the flag.

**A USB stick carries the tool; it is never formatted or booted by us.**
`tools\make_usb_stick.ps1` copies only: no Format-Volume, diskpart or bcdboot
(its self-test checks the AST), because picking the wrong disk erases it and a
copy cannot. It accepts only a USB-bus disk that is not the boot/system disk,
leaves the plant harness off (named), copies file contents so Mark of the Web
cannot travel, and keeps the stick's SHA-256 manifest on the LAPTOP: whatever
comes back on the stick, its manifest included, may have been rewritten by the
machine it visited. For the same reason the checker never travels on the stick
and refuses to run from the target, a walk of the stick never follows any
reparse point (check the ROOT itself before Test-Path, which follows links),
and `-Refresh` deletes only files the laptop manifest lists, and only when the
copy is unchanged -- a returned stick can hold the owner's results or evidence. Booting is out on purpose: the audit checks the running
Windows, so a booted stick would audit itself; Windows' own bootable stick has
no PowerShell; and boot changes can push a BitLocker PC into recovery. The
same script's `-Iso` mode builds a READ-ONLY image through the same copy rule
(IMAPI2, built in) and is never bootable -- enforced by reading the volume
descriptors of the image it wrote, not by trusting what it asked for; a
bootable image waits for offline audit mode. Files on a mounted image carry
ReadOnly, and `Copy-Item` copies it, so anything seeded from the tool folder
must clear it (threat_list_seed does). And
OneDrive Files On-Demand marks ordinary synced files as reparse points, so a
walk that refuses "any reparse point" refuses the owner's checkout -- refuse
LINKS (`LinkType` SymbolicLink/Junction) in the source, every reparse point on
the stick. And `LinkType` is not always an answer: every user profile holds about
19 compatibility junctions (`Start Menu`, `SendTo`, `My Documents`...) that
deny their own listing to Everyone, and on 5.1 `LinkType` came back empty for
all of them. The ransomware walk then listed each one, was denied, and raised
a false gap on every PC. `file_walk_check` reads the reparse TAG from the
parent's listing (`FindFirstFileW`), which never opens the junction. Every text file goes onto the stick with CRLF whatever the source
(a GitHub ZIP is LF-only, and CI had only ever built a stick from a CRLF
checkout), and a stick Windows has re-identified is matched by content --
every file AND the stick's own copy of its manifest, byte for byte, which is
what makes one stick's manifest its own -- never by guessing which manifest
it was. And `-Refresh` retires the manifest of the copy it replaced
(`.superseded`): a manifest that can still vouch for a copy that no longer
exists is how a visited machine rolls the tool back to an older version and
reads `[OK]`.

**A failed query that reads as empty reads as clean.** The shape is
`$x = <cmdlet> -EA SilentlyContinue; if ($x ...) { finding } else { '[OK] ...' }`:
when the query FAILS, `$x` is empty and the else branch prints an all-clear
having looked at nothing. Seven checks had it (some printed an unraised
`[SKIPPED]` instead, which is the same hole): the Guest account, the two C2
named-pipe checks, WMI subscriptions, the account events, the firewall, SMBv1
and WinRM ("`[OK] WinRM not running.`" from a service manager that never
answered). Each is now a `tools/*.ps1` (`guest_account_check`,
`named_pipe_check`, `wmi_subscription_check`, `account_events_check`,
`firewall_state_check`, `smb1_check`, `winrm_check`) that queries with
`-ErrorAction Stop`, tells "answered: nothing there" from "did not answer",
and raises the second as a NOT-performed gap. **The sweep that found them is
NOT finished** -- it was declared done once, wrongly, because it only looked
for lines that printed `[SKIPPED]`. The remaining lines are listed in
`docs/design/backlog.md`; do not call a sweep done without grepping for the
SHAPE, not for one of its symptoms.

**Weigh sources only when they measure the same thing.** "Positive evidence
outranks" (above) is a rule about sources of the same fact. The first
firewall draft applied it across kinds: a profile OFF from ANY source was the
finding, and one source (`HNetCfg.FwPolicy2`) reads the LOCAL setting --
Microsoft documents it as "enabled locally (the effective result may differ
due to group policy settings)" -- so a domain laptop whose policy forces the
firewall ON would have read CRITICAL. The first SMBv1 draft let "the
component is installed" outrank "the server is configured not to accept
SMBv1", a documented mitigation. Both were caught by review, not by CI: a
runner has no Group Policy and no SMBv1 component, so the sources always
agree there. Decide first which source is the EFFECT; a setting-level source
decides only when the effect could not be read, says so, and where the two
differ the difference is `[INFO]`, never a grade -- in either direction.

**Defer the command that needs administrator, never the section.**
`doze_sec_noAdmin.bat` jumped on `IS_ADMIN=0` past all of Section 8 because
`netsh advfirewall` needs elevation, so the new firewall tool never ran on a
standard-user token and its tile read "could not read it" -- untrue: CI then
measured that a standard user CAN read the effective firewall state, SMBv1
and WinRM. This is the second instance of the skipped-by-goto class above.
A section-wide deferral hides everything in the section the token could have
answered. When a tool is added to a section, read the section's non-admin
branch; `lint.yml` pins this one. **The third instance was Section 9**, found
by the per-`goto` search of the no-admin bat (2026-11-15): one jump skipped
Defender's status, its disable flags, the EDR agents, exclusions and ASR, so a
standard-user run never reported real-time protection switched off. It now
runs with no gate left in it: the detection history and the ASR rules are
tools that defer by themselves on a token that cannot be shown them. **The fourth was Section 17's
portproxy check** (2026-11-16), deferred as "netsh portproxy requires admin"
while the rules sit in an HKLM Services key a standard user reads; it also
decided by finding netsh's English column header, so it read clean on every
non-English Windows. Read where Windows STORES a setting, never the words a
tool prints about it. The fifth and sixth were Secure Boot (Windows writes
its state to an HKLM value at every boot) and the password-spray check,
whose deferral was printed but never counted -- and whose read, once looked
at, printed `[INFO] No 4625 events or insufficient privileges` for a log it
could not open: fix the shape, not only the symptom the backlog named. And a standard user's
`Get-MpPreference` ANSWERS, putting "N/A: Must be an administrator" where each
exclusion list would be: a placeholder like that is a deferral, never data --
read the value's shape before treating it as a finding. **And an answer is
not a truthful answer.** The standard-user CI job then MEASURED that
`Get-MpComputerStatus` shows that token real-time, on-access and Tamper
Protection as OFF while the administrator token on the same runner reads them
ON: the first draft graded them and raised a false CRITICAL on a clean runner.
On that token a FALSE is not evidence (masking only ever reads off); real-time
is graded from Windows Security Center's own entry for Defender, and what has
no second source is deferred. The second round measured `Get-MpPreference`
showing the same token `DisableRealtimeMonitoring` SET: every field a token
may be shown masked needs that treatment, not only the first one CI catches. The ASR
rule list was the next, found by reading every Defender reader for the same
shape (2026-11-21): an empty list on that token printed "No ASR rules
configured". `tools/asr_rules_check.ps1` grades a rule only where a store
shows it and defers the rest.

**A walk has three ways to read clean without looking, and a review found
all three in one tool before it shipped.** `tools/file_walk_check.ps1`
replaced three silenced walks, and its first draft still had: (1) *any*
"not found" after a listing counted as a file that vanished, so a folder
Windows lists but will not open by name (a trailing dot or space, the classic
hiding trick) was skipped as "ordinary churn" -- a not-found is churn only
when the parent no longer lists the name; (2) a denial on a standard-user
token was a deferral, in the user's OWN TEMP, where the token explains
nothing and a deny ACE on a staging folder looks exactly like that -- **a
deferral needs the token to be the explanation, so ask whose folder it is**;
(3) one hit suppressed the gap, so a benign stream on an installer hid that
the budget ran out after 5% of the tree -- **a hit and a gap are independent
facts; raise both.** The same review caught the RDP tile advising the local
fix that Section 10 had just said cannot work under Group Policy: when a
check learns WHY, the state it hands the tile must carry it. And the first
Windows run caught what no reading did: a long path was shortened from the
start, so the finding printed the folders and dropped the file name. It was
caught only because the CI case asserted on the file's NAME, not on "a
finding appeared". **Assert on the part the reader needs.**
Point (1) came back in the LSASS dump search (c83a4be), inside the commit
written to close its silent skips: it called every not-found churn, and on
5.1 a folder named `NUL` is listed by its parent and "not found" by name
(read from PowerShell's source; CI now prints what 5.1 answers).
That commit was merged before its own review reported; the review after
the merge found it. A device name (`NUL`, `CON`, `COM1`, `nul.640`) is now
never asked for by name in either walk, and a subfolder's not-found is churn
only when its folder, asked again, no longer lists it. When a rule here
names a defect, check a new walk against it before calling it done.

**Moving an inline block into a tool file changes what it is called in the
logs.** The AMSI-bypass check excludes the audit's own script blocks by the
path the event records, and the list held `AuditPS_<ts>.ps1` and the two
bats -- which covered the check itself while it was an inline block. Moved to
`tools\event_scan_check.ps1`, it ran under a path the list did not hold, and
its source carries every pattern it searches for. PowerShell logs a script as
it starts, before the query runs: the audit would have reported itself as an
AMSI bypass on every machine that logs script blocks. Every self-test passed,
because none of them was the tool reading a log that contained the tool. A
review of the final tree caught it before any push to a pull request. So:
**when a check that searches for X moves into a file, ask whether that file
now contains X and where it will show up in what the check reads** -- and
exclude it by exact path, never by name (a name is something an attacker can
borrow). The same review found the Defender detection history had become
"not consulted" in passive mode, where Defender still holds the record of
what it caught before another antivirus took over: **a mode is a reason to
reinterpret a failed query, never a reason not to ask.**
And that history was printed but never GRADED: a raw `Get-MpThreatDetection`
table, so a Severe detection on WIN11-02 reached no row. The strongest
compromise signal on most PCs is Defender's own record of what it caught;
`tools/defender_detections_check.ps1` raises it (not removed is CRITICAL,
removed is a WARNING).

**A security tool's own source must never hold a working attack sample.**
`tools\event_scan_check.ps1` carried the words it searches Script Block logs
for and, as self-test data, a textbook AMSI-bypass line. On the first real PC
it ran on, Defender's AMSI scanner read the file before PowerShell ran it and
blocked it as `Trojan:PowerShell/Fleisnam.D` (Severe): four checks produced no
verdict, and the owner's Protection history gained a detection for our own
file. Every CI job passed, because GitHub's runners run Defender with real-time
protection off -- the one machine the defect could not appear on. Build such
strings at run time from fragments (`'Am' + 'si' + 'Utils'`);
`tools\lint_amsi_text.ps1` fails on the contiguous form in any tracked file,
and the helpers job asks AMSI itself to scan every `.ps1` once it has shown the
scanner detects Microsoft's test sample (a declared SKIP otherwise, never a
pass). A Defender detection of a doze_sec file is a bug to report, never
something to exclude.

**`File.Exists` is not "not installed".** `[IO.File]::Exists` and
`[IO.Directory]::Exists` return `false` for a path this account may not
read, and never throw, so a store that refused us read as a browser that is
not installed and printed `[OK]` -- the silent shape again, in the fix for
it. Ask for the item with `-ErrorAction Stop`, and call it absent only when
its parent ANSWERS without it or the parent itself does not exist
(`Test-AbsentForSure` in `file_walk_check`); a parent that refuses to list
is a gap. The same review round caught a CI parameter named `$Roots` in a
script with a `$roots` variable: PowerShell names are case-insensitive, so
the parameter was overwritten before it was read and the test hook did
nothing.

**A branch whose PR has merged is not that PR any more.** The WinRM commit
was pushed to the #271 branch moments after #271 was merged: it never reached
main, it had never run in CI, and #271's description -- updated to announce
it -- describes a change #271 does not contain. Before every push: fetch
main, and check the PR's state, not the last state remembered. Describe a
change in a PR body only once it is in that PR. And when a branch must be
brought onto a moved main, MERGE main into it: a force-push was (rightly)
refused, and a merge commit breaks nobody's checkout.

### A section and the dashboard must not contradict each other (REQUIRED)

One field report said both things about the same six `brave.exe` processes:
Section 4 raised `[WARNING] Suspicious process paths found above. Investigate
now.` while the summary reported `[INFO] Processes from user-profile paths, all
validly signed`. A reader cannot act on a tool that disagrees with itself, and
the alarming half was the wrong one — Brave, Chrome, Edge, Slack, Teams and VS
Code all install per-user under `\AppData\`, so a path match alone is not a
signal. Treating it as one is how a tool teaches its reader to ignore it.

`tools/proc_path_grade.ps1` now holds the rule for both: `\Temp\`,
`\Downloads\`, `\Users\Public\` and `$Recycle` are suspicious whatever the
signature says; `\AppData\` only when the binary is not validly signed. A
signature that cannot be verified counts as unsigned — for that decision "I
could not check" belongs with the risky half.

**AND SHARING THE RULE IS NOT ENOUGH — A TILE THAT RE-MEASURES IS A SECOND
OPINION, NOT A SUMMARY.** `proc_path_grade.ps1` was written to end that
contradiction and its header said the rule was "now shared so the two cannot
drift apart". It was not shared: the dashboard tile kept its own inline copy,
which had also quietly dropped `$Recycle` from both regexes and graded `CRIT`
where the section graded `WARNING`. A later field report then said
`[WARNING] 2 of 3 user-profile process path(s) are suspicious` in Section 4 and
`[INFO] Processes from user-profile paths, all validly signed: 1` in the
dashboard — **and neither was wrong**. Section 4 grades a dump taken early in
the run; the tile called `Get-CimInstance Win32_Process` again eight minutes
later, and an installer finished in between. **Identical rules still contradict
when they are two measurements.** So a tile states a verdict the section
already reached: the tool writes it to a `-StateFile`, the bat reads it into a
variable (`PROCPATH_STATE`, the idiom `DNSPROBE_STATE` already used), and the
dashboard prints that. Every such line names the scope it covers, and a missing
verdict reads "NOT graded", never `PASS`. The Defender real-time tile was the
third instance: it re-measured with no passive-mode handling, read CRIT while
Section 9 printed INFO, and the remediation keyed off its text -- it now
reads Section 9's state file (`mode|realtime|graded|tamper|sigage`, every
Defender tile) and the fixes trigger off that state. The exclusion tiles were
the fourth: they called `Get-MpPreference` again, printed NO tile at all when
that query returned nothing (an all-clear by omission), and never showed
extension exclusions. `tools/defender_exclusions_check.ps1` now grades the
three kinds once, writes `graded|paths|processes|extensions`, and the tiles
read that; a missing verdict reads NOT graded. The LSASS PPL tile was the
fifth, and the first found by CI rather than a field report: it re-read
`RunAsPPL` and graded an explicit 0 as CRIT where Section 12 raises WARNING,
so the standard-user job's ledger-divergence alarm fired on runner images
carrying an explicit 0 and not on images where the value is absent. An
intermittent alarm is a tile re-measuring something that differs between
machines; the fix is the same state-file idiom (`PPL_STATE`). The BitLocker tile was the sixth: it re-ran
`Get-BitLockerVolume` in the dashboard of both bats, and on the standard-user
path the section itself ran it twice -- once declared DEFERRED, once printed
`[SKIPPED]` -- so one gap was counted as both. Section 13 now writes
`BITLOCKER_STATE` and the tile reads it.

Two mechanics that bite when a verdict crosses into cmd. A value that becomes
part of an `echo` into `%PSRUN%` is **shell syntax**: `&`, `|`, `>`, `^`, `%`
and `!` in a filename all mean something there, so sanitise to an allowlist and
cap the length rather than trusting the source. And **never let the last field
of a `for /f` line be empty** — cmd does not define a token that is not there
and leaves the literal text `%%e` in the command, so an absent name list sets
the variable to the string `%e`. Emit a placeholder and blank it after parsing.

**A test that proves the mechanism fires has not tested the judgement.** The
BITS destination rule raised on any `http://` remote, and its CI case used
`http://localhost` and asserted a WARNING appeared. It passed every run. It
could not have caught that the rule was wrong, because the only question it
asked was whether the code did what the code said. Microsoft documents
`*.dl.delivery.mp.microsoft.com` as HTTP/80 by design — "Be sure not to use
HTTPS for those endpoints that specify HTTP... The connection will fail" — so
the rule flagged the most common BITS job class on Windows, and flagged the
same benign Edge updater a **third** time through a **third** rule, having been
added in the change that fixed the second. Where a rule encodes a judgement,
pin a real instance of the benign thing **verbatim** as a must-not-raise case,
and cite the first-party source in the code beside it.

**Anchor a path regex to the directory you mean.** `\\Public\\` was written to
mean `C:\Users\Public\` and matched any directory named public; a field run
reported Adobe's Node native addon under `node_modules\...\public\binaries\`
in Program Files as "loaded from a staging path", CRITICAL, exit code 8,
"treat as incident response", on a clean machine. Nine tools carried the same
regex. Where a directory name is the signal, spell the parent too
(`\\Users\\Public\\`), and pin a real path that contains the bare word as a
must-not-raise case. The same field run showed a findstr filter whose tokens
were XML element names run against `wevtutil /f:text` output, so it matched
nothing and printed `[OK] No recent service install events` on every machine
while Section 18 listed 26. **A filter that can never match is a permanent
all-clear** (2026-12-27: listings headed "Last 7 Days" and "Last 14
Days" used `forfiles /d -7` and `/d -14`, which mean that old OR OLDER, so a
program written this week was never shown; plant one item on each side of a
cut. The first fix then printed "no program was placed or changed" from two
dates a move or a copy over an existing file can leave old: an all-clear
says what was read, not what it hopes that proves); when a pipeline's vocabulary comes from another tool's output
format, CI must run that pipeline against a real record. **And in a cmd pipe
the errorlevel is the LAST stage's**: Sections 18a and 18f ran
`findstr /g:<list> <file> | findstr /v "#"`, so a first findstr that could
not read its list (or choked on a line) handed the second nothing, and the
section printed `[OK]`. A matcher's "could not check" needs its own exit code
and its own NOT-performed line (`select_lines` exits 2), and the plant that
proves the match fires must be anchored inside its own subsection. **And a
matcher that reads another tool's column NAMES reads nothing on a localized
Windows**: 18e matched `TaskName` and `Task To Run` from schtasks' CSV, whose
headers come from its language files, so it printed `[OK]` on every
non-English machine having compared nothing. Read objects
(`Get-ScheduledTask`), not headers.

**"All fail" is a different claim from "some fail".** `dns_probe` graded each
domain on its own, so a laptop with no network -- nine domains, nine failures
-- printed nine blackhole WARNINGs and a DNS/HOSTS-hijack ledger row. Nothing
resolving is the resolver or the link, not nine independent hijacks; it is
`[SKIPPED]`, marker `unverified`, and a tile that reads NOT VERIFIED rather
than PASS. When a tool grades N things by the same probe, ask what N failures
at once means before asking what one means. **And a change detector must know
what changes by design**: `baseline_diff` raised on every replaced
Microsoft-signed driver after a Patch Tuesday and on every RPC dynamic-port
reshuffle after a reboot. Routine churn is `[INFO]` with was/now shown; a
replaced unsigned binary, a signed binary relocated to a staging path, a new
admin or a new root CA is still the finding. The next field run raised ten
more lines of churn the rules did not know: a validly signed non-Microsoft
binary's version-directory bump, a signed new install, Windows' own COM-handler
tasks (no executable action), a loopback-only listener, and a Winlogon logoff
counter -- and three of them only because an UNQUOTED action path with spaces
(`C:\Program Files\...\x.exe /arg`) defeated the signature check: the first
token is not the binary; walk the prefixes to the first file that exists, as
CreateProcess does. Pin every such line verbatim, in both directions. Per-user service instances are the next class:
Windows names them `<template>_<suffix>` per logon session, so a new logon
renamed 24 of them; they compare under their template -- only when the
template exists and the instance runs its image, so a look-alike stays
visible. **And a finding must carry what the reader needs to triage it.** A
BYOVD line printed a 16-character hash prefix and nothing else; the owner
spent three commands learning what the tool already held (no service, not
loaded) and could not look the hash up at all. Print the full hash, the
loaded state, the signer, the file times and the install event beneath the
finding.

**A standard-user token is a different machine.** The first field run of
`doze_sec_noAdmin.bat` reported Windows 11's own ZTHelper service as a hidden
service (CRITICAL, exit 8): its DACL denies enumeration to standard users, so
from that token it is in the registry and absent from every SCM view, which is
the rootkit shape. Every check that enumerates must know its own privilege,
and where the token rather than the machine explains an absence it must say
"not enumerable from this token", counted and named, never a finding and
never cleared. Ask for the thing BY NAME when enumeration is ambiguous: error
5 is the DACL, 1060 is the SCM saying it does not exist. **And ask the SCM
itself, not a wrapper that answers for it.** The fix probed each such
service by name with .NET's `ServiceController`, and the standard-user CI job
reported its own DACL plant as a rootkit twice. Push one read the Win32 code
one exception layer down (PowerShell wraps a property getter's exception in
`GetValueInvocationException`; the `Win32Exception` is the third link) and
defaulted to 1060. Push two walked the chain and got 1060 anyway:
`ServiceController` resolves the name through `GetServiceDisplayName` and
throws a HARD-CODED `ERROR_SERVICE_DOES_NOT_EXIST` when that fails for any
reason, so "cannot query" and "does not exist" are the same answer from it.
`sc.exe query <name>` exits with the SCM's own error. The self-test injected
codes, so the extraction was never tested; the real probe is exercised by a
DACL plant in BOTH Windows jobs now. Never let a probe's fallback be a grade
(no readable code is "unprobed", a WARNING that names the probe output,
never CRITICAL and never cleared), and print how a hidden-service verdict was
established so the reader can repeat the query. **The CI runner had shown
this defect on every main run**: the standard-user smoke job's unplanted run
read "exit code 8 with an organic CRITICAL" and the test's CRITICAL branch
accepted it. A test branch that accepts an "organic" CRITICAL on a clean
runner accepts the false positive; a clean runner's expected MAXSEV is a
claim to pin, not a variable to branch on. **And a needs-admin skip on a
standard-user token is a DEFERRAL, never a ledger row.** The confirmation
run raised "records missing with no clear event" for the Security log a
standard user cannot list and "rootkit indicator" for the TaskCache a
standard user cannot read: both tools printed `[SKIPPED] (needs admin)` and
wrote a WARNING marker, so the ledger held two rows with nothing printed to
review, and the ledger message described something the tool never observed.
A tool that knows its token (`-Elevated`, the cross_api idiom) prints
`[DEFERRED - ADMIN REQUIRED]` and counts it through a second marker
(`dz_<name>_deferred.txt`, added to `DEFERRED_COUNT`); elevated, the same
gap stays a raised finding. `noadmin_smoke` asserts the inverse of "printed
but not raised" (every row has a printed finding line), and `verdict_audit`
declares a row whose section printed neither a finding nor a `[SKIPPED]`
line. **And a per-subkey denial must not lose the check**: `persistence_eval`
enumerated IFEO with `-EA Stop`, one restricted subkey terminated it, and
both standard-user runs printed `[SKIPPED] IFEO enumeration failed` -- grade
what is readable and NAME what is not. **The fourth such tool was found by
reading, not by a field run**: `module_inspect` raised the lsass-denied gap
on a standard-user token, which can never open lsass; it surfaced while
checking which lines the `[SKIPPED]` retagging could print on that path. When
a change touches a gap line, ask which TOKEN can print it. **And the proof script has a
standard-user path too.** `tests\field_test.ps1` demanded the read-only skip
line for the restore point on a token that can never create one (the bat
defers that step, needs admin), so every standard-user field run ended in
`FAIL: 1 read-only ... check(s) failed`; CI had only ever run field_test
elevated. The standard-user CI job now runs field_test AS the standard user
for its unplanted run. A proof that runs only on the path CI takes proves the
path CI takes. The same run showed a
`goto` that skipped two tools silently on the non-admin path while the
coverage block certified `Audit visibility : OK` -- the OK-default mistake
again. **And a runtime copy of a shipped list is a fork.** The IOC lists are
copied into a runtime directory so `-updateTTP` never touches the checkout;
copy-if-missing meant a per-user copy from an older release was never
reconciled, and a format change (the `|BadValue` column) turned UAC ON into an
IOC. Reconcile on every run and print what was replaced. **And a shipped list's
content change is a new verification**: `ttp_manifest.txt` changed entries in
three commits while its date never moved, so the header now carries a digest
of the entries and `tools/lint_threat_list_dates.ps1` fails when they drift
(`-Stamp` re-verifies, deliberately). `-Stamp` writes CRLF on every
line whatever machine runs it: it used `WriteAllLines`, whose newline is the
platform's, and its first run on Linux rewrote all 143 lines of a list with
LF -- the format the stored-CRLF rule below exists to prevent. **And a technique id inside a regex is
not that technique.** A self-test asserting on a printed line escapes the dot,
so a scanner matching ids over raw source reads the PARENT id -- which no
manifest line maps. `lint_docs_drift` had learned to drop backslashes before
counting; `attack_matrix` and `emulation_coverage` had not, so two such
assertions made the coverage gate name a technique the code never references
(three Windows jobs failed, 26 steps skipped) and handed the emulation backlog
a phantom "write a plant for this". All three strip now -- and both gates run
in `lint.yml` as well as windows-smoke, because **a completeness gate that
lives only in the Windows suite costs a Windows round to fail.**

**Key existence is not evidence either.** Section 18's registry IOC check
flagged `HKLM\...\PortProxy\v4tov4\tcp [EXISTS]` while Section 3 of the same
report said `[OK] No netsh portproxy rules.` Windows leaves that key behind,
empty, once the rules are gone. A key-existence IOC now requires the key to
hold at least one value or subkey, and the finding says how many. **And a
flag's existence is not its freshness.** Section 1 read "PendingFileRenameOperations
exists" as "reboot and re-run" on a laptop whose System log proved a boot
after the flag was written; `tools/pending_reboot_check.ps1` now lists what
the flag holds and reads the key's last-write time against the boot time,
and says Restart, not Shut down (Fast Startup never runs the queue). When a
check reads a flag, print its contents and when it was written.

**"Not on disk" is not "unbacked".** The first field run with Word open
produced fourteen `[WARNING] ... reflective or unbacked load ... (T1055)` lines
for ordinary Office and VBA DLLs — the tool telling its owner that Microsoft
Word was running fourteen in-memory-injected modules on a clean machine. Office
Click-to-Run runs in a virtual application environment with private copies of
its files under `<install>\root\VFS\ProgramFilesCommonX64\`, so WINWORD reports
a `C:\Program Files\Common Files\...` path that exists only inside the process;
a bare `Test-Path` from outside says "not on disk". `module_inspect` now
resolves through the VFS before declaring a module absent — discovering the
package root from the loading process's own image path (the first ancestor with
a `VFS` subdirectory), not from a hard-coded product path, so a machine whose
Click-to-Run key is missing does not get its Office DLLs reported as injected.
When it still does not resolve, the wording states the two indistinguishable
causes instead of asserting injection. The downgrade is asymmetric: a staging
path keeps CRITICAL and a non-system path keeps the full T1055 finding — only
"plausible system path, not visible from outside" is downgraded, and to STATED
UNCERTAINTY, never to silence.

**Excluding our own plants means excluding the MARKER, never the NAME.** The
harness's EDR verification plants a service under a REAL product name
(`SentinelAgent`) because `edr_presence` matches by service name and a
test-scoped name would exercise nothing. Six Event 7045 records for it outlived
a manual run on a real machine and were reported as suspicious service installs
on every later audit — correctly, since a service with a `cmd.exe` image path is
exactly an attacker's shape. Excluding the *name* would let an attacker hide a
service by calling it `SentinelAgent`; the plants therefore carry `dz_selftest`
in the IMAGE PATH, which the check already excludes and declares as a count.

**Do not report our own test harness as an intrusion.** The plant harness
installs `dz_selftest_flag_svc`; cleanup removes the service but cannot remove
the Event 7045 record of installing it, so every later audit on that machine
reported five "suspicious service installations". Harness names are excluded
and the exclusion is declared with a count — never silently.

### A signature on a host says nothing about what it is handed (REQUIRED)

The first Active Setup check (PR #317) read `[OK] ... (signed by Microsoft
Windows)` for `cmd /D /C start rundll32.exe <payload>`, for pcalua, forfiles,
WMIC and conhost told to run another program, for `msiexec /i <local file>`,
and `[INFO] stale ... nothing runs` for an unquoted path to an existing file
with no `.exe` name: **11 of 17 hostile lines**, measured by running its own
functions two days after it was reported ready. A retrospective found it; no
gate had.

**The rework was wrong too.** It judged what a program is handed, but it
still let through whatever it did not recognise, and the review of ITS final
tree found eleven more classes: a staging folder spelled `C:\Users\.\Public`,
`updater /s` read as Windows' own argument-only entry, `ssh.exe` under
Program Files, cmd.exe under another name, `rundll32
pcwutl.dll,LaunchApplication <anything>`, and `autofmt` told to format a
volume at boot read `[INFO]`. The third version was default-deny.

**And the third was wrong three more ways**, with 313 cases green and 44 of
44 weakened copies caught. Two reviews of its final tree found: it compared
text the way a dictionary does; it gave `[OK]` by folder and file name to any
Microsoft- or Google-signed file put there; and its tier for other vendors'
programs was default-allow (`[INFO]` unless an argument LOOKED like code or
an address). Its line for a Microsoft boot program also told the reader to
restart and audit again -- a restart is when the entry runs. The fourth
version is what the bullets below say.

- **Default-deny, in every tier.** `[OK]` is a line on a table of what
  Windows, Edge and Chrome are known to keep: a known program at its own
  location with the arguments it is known to carry, each measured on the
  runner or marked RECALLED. `[INFO]` is "validly signed, nothing that could
  carry a payload, not on the table": listed, not cleared, and counted apart
  in the closing line. That tier is default-deny too: another vendor's
  program is `[INFO]` only when every argument is a plain switch, never
  "unless an argument looks bad". Everything else is named. A rule that lists
  what is BAD and lets the rest through always has a rest; a recalled line
  that is wrong then reads `[INFO]`, never `[OK]` for something else.
- **`[OK]` needs identity, not an address.** A file is the program its place
  and name say only when it is signed by its maker under the signer's WHOLE
  name ("Microsoft Windows Hardware Compatibility Publisher" begins with
  Microsoft and signs other vendors' drivers), was built under the name it
  carries (the version resource's OriginalFilename), and the line names it
  with its full path at its first reading, so no other file can answer.
- **Compare text from the machine by character code.** `-eq`, `-ceq`,
  `-contains`, `-match`, the one-argument `StartsWith` / `EndsWith` /
  `IndexOf`, and a hashtable literal on 5.1 all follow language rules: a soft
  hyphen or a zero-width space weighs nothing, U+212A KELVIN SIGN equals k,
  U+0130 equals i, and under a Turkish regional format I no longer equals i.
  `.Trim()` with no argument trims a no-break space. The third version read
  `[OK]` for `C:\Windows\<soft hyphen>\System32\ie4uinit.exe` and for
  `autoch<KELVIN> *`. So: `[string]::Equals(a, b, 'Ordinal')`, case folded for
  A-Z only, lower-case patterns with `-cmatch` and `\z` (not `$`, which also
  matches before a final line break), an ordinal Dictionary, trimmed
  characters named. Print a character outside plain ASCII by its number, run
  the tables a second time under `tr-TR`, and let the self-test read the
  syntax tree for any other operator.
- **Grade what runs AND what that is handed.** "The program is validly
  signed" clears the program. A host (rundll32, regsvr32, msiexec, a script
  host, any Microsoft tool) runs what it is told: text after a rundll32
  entry point is handed to it, and a URL, a network path or another host's
  name is a finding. A Microsoft tool with no known use in that location is
  named whatever its arguments -- `ssh -R` needs no file to do harm. A signed
  program in a folder users can write to is named too: it can be replaced, or
  made to load a file placed beside it.
- **Judge a path as Windows reads it, not as it is spelled.** Normalise `.`,
  `..`, doubled and forward slashes and a trailing period before any folder
  test, name the part of the path that exists the way the disk names it (a
  short name can be set to anything, with no `~` in it), and try EVERY
  reading CreateProcess would (each prefix that ends at a space or a tab; `/`
  is a separator). "Stale, nothing runs" needs every one of them absent.
- **Advice beside a finding must not be what sets it off.** "Restart, then
  run the audit again" was printed beside a boot entry -- which runs at the
  restart. Ask of every remedy a line prints: if this finding is real and the
  reader does exactly this, what happens?
- **An exception for a benign shape is attack surface.** The
  `cmd /D /C start <System32 program>` exception was written for a Windows
  entry a reviewer recalled from memory, and it let every host through. Now
  `cmd.exe /D /C start <full path>.exe ...` is graded as that program, and
  only that exact shape: any other `start` is found by cmd's own rules (.COM
  before .EXE, file associations). When a benign shape needs handling, grade
  it by the same rules, and test it wrapped around EVERY host class.
- **A benign verdict needs positive evidence.** "Not on disk, so stale" was
  decided from a path the check had cut at the first space. Find the program
  the way Windows does (`Get-CreateProcessTries`, a pinned copy), and let
  `[INFO]` and `[OK]` be reachable only from evidence.
- **Never open a path the data chose unless it is a plain file on a local
  fixed drive -- and prove the door from the syntax tree.** A StubPath of
  `\\host\share\x.exe` would have made the elevated audit connect to that
  host and offer it the auditor's credentials, and broken `-readonly`'s "no
  network connections". `Get-FileFacts` is that tool's one door to the disk.
  The rework that built the door added a second one beside it (`Test-Path`
  and `Get-Command` in the search-path lookup), so `-SelfTest` reads the
  tool's own AST. Its first form listed the commands that touch a file, and
  a review walked past that list 19 ways (an alias, a name built from two
  strings, a type reached through a variable). **The proof is an allow-list
  too:** a function that judges registry text may use only the commands,
  types, methods and operators on a short list, and may call the injected
  probe from one named function. A link on the path is not followed either (a
  link on C: can lead to a server), and "could not read this folder" is never
  the end of the walk. Not closed: a folder turned into a link between the
  look and the read. The older checks were swept on 2026-12-26: 21 places
  in 19 tools opened a path from data with no such question (a COM
  registration, a screensaver value, a module path a process reports, a
  driver's registered path). Each now asks `Test-LocalFilePath` first (a
  pinned copy; `tools\lint_local_paths.ps1` fails a signature check
  without it), and a path that is not local is SAID, not read as absent
  (two sources only an administrator can write still do; backlog).
  **The audit's own `%TEMP%` is such a folder too** (2026-12-26): it is the
  account's setting, and both bats kept every marker there with no
  question. `tools\temp_guard.ps1` answers by exit code before the first
  use and before any other PowerShell starts (Add-Type compiles in
  `%TEMP%`, so the guard itself compiles nothing); a network, mapped or
  missing folder is replaced by a local one for the run and declared.
  **And PowerShell uses `%TEMP%` as it STARTS**, before a script's first
  line (measured on 5.1: it MAKES a missing folder): the first draft
  started the guard itself, and the line-ending check, with the unchecked
  value. A review found it. Both starts now get the Windows temporary
  folder inside a `setlocal`, and the tool is handed the values in question
  as `DZ_TG_TEMP`/`DZ_TG_TMP` (copied with `!TEMP!`, so a quote in the value
  is not read as a command). A check that asks "is X safe to use" must not
  be started through X. The same review found the report printing "NOT
  performed" for every state: the function's parameter `$St` WAS its local
  `$sT` -- the case-insensitive-name trap a fourth time, and the test
  asserted only "one WARNING". Assert the words that tell the states apart.
  **The folders the tools WALK are asked too** (2026-12-27): `%APPDATA%`,
  `%LOCALAPPDATA%`, `%USERPROFILE%`, `%ProgramData%`, `%PUBLIC%` and the
  shell-folder settings are the account's to set. A root built from one
  asks `Get-RootRefusal` (pinned) first, and one that is not on this PC is
  a NOT-performed gap, never a finding: on a work PC a redirected folder on
  a server is ordinary. Ask where a folder is with
  `GetFolderPath(x, 'DoNotVerify')`; without it the question itself opens
  the folder. The gate sits at the place the value is READ, not inside the
  walker (`driver_audit` is the exception): a self-test (and Linux CI)
  hands the walker its own folder. And join such a path as text:
  `Join-Path` writes an error for a drive letter that is not there.
  **Measured:** PowerShell's own start connects when
  `USERPROFILE` or `LOCALAPPDATA` names a network path (not for `APPDATA`,
  `ProgramData`, `PUBLIC`), so for those two a gate inside a tool is too
  late. **The bats look first, with cmd alone** (2026-12-27): a value is
  plain when it is a drive-letter path with no double quote in it and
  `net use X:` exits 2 (0 is a
  mapped drive, in any language; nothing is opened; any other code, such
  as net.exe not allowed to run, is no answer and goes to the tool). Only when one is not plain is `tools\profile_guard.ps1`
  started, with the SYSTEM account's profile folder as a stand-in, and it
  accepts a candidate only when that IS the folder Windows records in
  ProfileList; no such candidate, or no answer, and nothing is audited.
  The stand-in was chosen from measurements: a start MAKES a missing
  `USERPROFILE` folder, and takes Documents (so its module folder) from
  below it, so a stand-in must exist and be writable by administrators
  only. An ordinary PC runs `net.exe` twice and starts no extra
  PowerShell. The bat writes both candidates into lines it then reads, so
  the tool stops the run when EITHER holds a double quote -- the first
  draft checked only the one it chose, and a review turned the other into
  a command; the next review did the same with the value itself, which
  cmd's look had called plain. The report block had no test that reached
  it with anything but "ok": CI now runs it for every answer. A drive
  letter that is not there is left to the tools' own gates. Not closed: a
  drive made with `subst` that leads to a server, and a standard user's
  start with the stand-in was not measured. And the first CI body counted connections against `127.0.0.x`
  names that never answer SMB on the runner: every 0 was blind, and only
  the control said so. Put the control on the same kind of name the
  measurement uses. **The bats themselves open none of these folders**
  (2026-12-27): their `dir` lines became `file_walk_check` listings, the
  Windows folder is always `%SystemRoot%` (`%WINDIR%` is a second value an
  account can set), and `lint.yml` fails a new line that hands such a variable to a
  command (not one that builds its name from pieces). Two lessons from that
  review: an exact extension list replaced a loose match and dropped `.msix`
  while still printing "no installers" -- when a filter is tightened, list
  what the old one caught; and a root that is a FILE walked "clean". **Still
  open:** a walked folder that is itself a link, and more in `docs/design/backlog.md`; do not
  call those done from this paragraph.
- **A test double defaults to the hard answer.** The first self-test's file
  probe answered "Microsoft-signed" for any file it did not know, so every
  path nobody had thought about read clean. A pretend disk answers "absent"
  unless a file is listed -- the "never default a grade to `OK`" rule,
  applied to the fixture.
- **Read the value the consumer reads, under the name it reads it by.** The
  first `sig_provider_check` (T1553.003) took `Dll` or `$DLL`, whichever a
  key had, so a decoy `Dll` holding the clean answer beside the `$DLL`
  Windows uses read `[OK]`; so did a value of another kind, a step it did
  not know, and a Windows function borrowed because its DLL had "sip" in its
  name. All 84 cases passed: the self-test handed the judge ready-made
  entries, so nothing tested the reader. Feed the reader a pretend registry,
  and treat any name or kind a clean PC was not measured to have as a
  finding of its own. Its second form fell to `$Vals.Keys`: PowerShell
  answers that with the dictionary ENTRY named Keys, so one registry value of
  that name hid the whole key. Walk data-named dictionaries with
  `GetEnumerator()`, in the test double too, or the double hides it.
  And stop reading where Windows stops: a list ends at its first empty text
  and a name at its first NUL, so a real DLL written after either read `[OK]`
  for an entry Windows sees as emptied.
  And replaying another PC's registry is not running there: three clean
  Windows replayed clean, and the run itself on Server 2022 raised a WARNING,
  because the one script it tested with reads "NotSigned" on that version.
- **One finding must not switch off another check.** An odd entry made the
  second form stop believing signatures and skip, without a word, the look at
  the judge DLLs, so a planted WARNING hid a CRITICAL; and its own line went
  from CRITICAL to WARNING for lying in a worse folder. Whenever a check is
  skipped for a reason found elsewhere, that is a printed gap, and a grade
  made from the text alone never gets milder from what the disk holds.
- **Review the final tree, and again after the fix.** The first review ran on
  the first draft; the fixes made in answer to it -- about 110 lines of new
  judgement, two new exceptions -- were read by nobody else, and held the
  misses. The eleven classes above were found by the review of the tree that
  ANSWERED a review, and the three after them by the reviews of the tree that
  answered that one. A fix that changes a judgement is new code: it gets its
  own review before the push.
- **A weakened rule that still passes is a missing test -- and a table can
  lie about its own rows.** `tests\boot_activesetup_mutations.ps1` removes
  one rule at a time from a copy of the tool; the copy's self-test must fail.
  The reviews of the third version found 18 weakenings its 44 had not tried.
  Writing the fourth's found 33 rows of the hostile table that tested
  nothing: in an array literal `$a + 'x', 'y'` is `$a + ('x', 'y')`, ONE
  string, so the row had no second element and matched anything. The case
  NAMES gave it away (the expected text was printed inside the command), and
  the table now checks that every row is a pair. Read the names a test
  prints.
- **Twins from memory are hypotheses.** Two Windows rounds went to claims
  about the runner nobody had measured (its Active Setup entries, its
  autochk form). `[OK]` lines now print the raw command, and the CI step
  prints the facts a rule leans on BEFORE it asserts, so a log carries
  measured values. **A CI step reports every unmet expectation**
  (`.github/ci/lib/expect.ps1`): the second failure of #317 was already printed
  in the first run's log, two lines below the assertion that stopped it.
- **A gate's own plumbing can lie.** `echo "$out" | grep -q X` over more than
  a pipe holds (64 KB) ends in SIGPIPE when grep finds X early. Under
  `set -o pipefail` (a step that says `shell: bash`, a local runner) a found
  case then reads "case gone" and a found `[FAIL]` reads as none, at random;
  GitHub's default `run:` shell has no pipefail, so there the same fault is
  silent. Write the output to a file and grep the file. And a step must not
  END on an `A && B` line: when A is false, the step's exit code is A's.
  And a step read SUCCESS for a body that died before any assertion
  (#327's 18k step): a statement-terminating error inside
  `try { } finally { $ErrorActionPreference = 'Continue' }` resumes AFTER
  the finally, and the body ran its own `exit 0` -- dot-sourced or called
  with `&`, alike, and under `Continue` too. Every body a step runs starts
  with the `trap { ... exit 1 }` line (lint.yml enforces it); the helpers job's plumbing canary reproduces the
  shape on 5.1; and a done-file a step checks is written INSIDE the try,
  never after the finally, where the failure itself resumes.
- **A PR's first line is its merge state, and "ready" is said once.** Two
  PRs of that series were merged while their Windows run was red or still
  going, and main went red both times. #317 itself was reported ready, then
  found wrong, then merged anyway with `DO NOT MERGE` at the top of its
  description: a banner written after "ready" has been said does not unsay
  it. A PR body opens with `STATUS: DO NOT MERGE -- <why>` until it can say
  `READY: 34/34 green at <sha>`, and nothing calls a PR ready before the
  review of its final tree is back.
- **"Validly signed by Microsoft" does not say WHICH Microsoft program.**
  Section 17 graded the sign-in screen's programs by signature alone, so
  `cmd.exe` over `utilman.exe` -- the textbook T1546.008 backdoor -- read
  `[OK]` until 2026-12-28, and a self-test's NAME said so in passing. Read
  the name a program was built under from its own bytes
  (`Read-OwnName`; Windows' version functions take the strings from the
  language file found by the CURRENT name), and compare it with a MEASURED
  table: on the runner 74 of 657 System32 programs differ from their file
  name and 10 have none, `Utilman.exe` (`utilman2.exe`) among the 74. And ask
  what the OLD check said for every new branch: the first draft graded a
  LINK in place of the program WARNING, where the signature check it ran
  before had judged the target and could say CRITICAL.
- **One judgement, one file, a source at a time.** Run and RunOnce use it
  since 2026-12-12 (`boot_activesetup_check -Part Run`: a source descriptor
  gives the words and two Run-only rules); Startup, tasks and services come
  next, each measured first. Pinned copies of the judgement are not the way
  -- it reads per-file state, and its proofs are anchored to that file. Run
  each new source's benign lines from a REAL report through it before
  wiring it: the owner's fifteen autoruns found two false positives the
  runner could not (`%windir%` unset in the pretend environment, and `""`).
  And ask what the audit itself writes into what a check reads: the review
  of the first draft found Section 5 raising the bat's own RunOnce resume
  entry on every run that was not `-readonly`. CI would not have failed: the
  read-only job never writes the entry, the Run step calls the tool outside
  the bat, and the full-run and standard-user jobs accept any exit code the
  ledger explains. The full-run job now asserts no Run row on a clean run.
  Startup folders followed (`-Part Startup`). Its first self-test run hit
  the case-insensitive-name trap again: a test variable `$sr` WAS the
  self-test's `$SR` (the Windows folder), so every later case graded with a
  hashtable as the system root -- found only because two `[INFO]` cases
  failed. Name test variables apart from everything above them.
  Services followed (`-Part Service`, 2026-12-20), and its first self-test
  run hit the SAME trap a third time: `$sr = SvcOne ...` again. Twenty-seven
  cases failed, every one after the first assignment. The rule is not
  enough as prose; when a self-test grows, grep the new block for every
  variable name the outer scope already holds. Its own lessons: measure the
  hosts, not just the programs -- svchost was the expected one, and the
  runner showed lsass hosting five services by ServiceDll too, and DoSvc
  keeping its ServiceDll on the service key rather than under Parameters;
  and a deferral is attack surface like any exception -- the first draft
  deferred an MSIX program a standard-user token could not look up WHATEVER
  it was handed, which the self-test caught on `/c whoami`.
  The review of its final tree then found what no case had asked: WHOSE
  variables. `%FOO%` was filled in from the audit's own environment, where
  a user's variables override the machine's, while Windows starts a service
  with the machine's -- so `%FOO%\spoolsv.exe` read `[OK]` for System32 and
  ran from ProgramData. Ask of every `%variable%` a check fills in: in whose
  environment does Windows run this?

## Nothing enters the repository unread (REQUIRED -- enforced by lint)

The repository is public, and the tool runs elevated on the one machine its
user has. A scan on 2026-12-24 found no malware in the tree or in any of the
3,119 file versions of its history, and four ways something could have
arrived without being read. Each is now a rule:

- **A downloaded line is input, however it arrives.** The indicator lists
  are fetched from `main` on an ordinary run and merged with no person
  looking. Section 18d opened every line of `ioc_file_paths.txt`; one naming
  `\\host\share\x` would have made the elevated audit connect to that host
  and offer it the signed-in account's credentials. The "never open a path
  the data chose" rule above was written for registry text; a list this tool
  downloads is the same kind of data, and it had not been swept. Ask of every
  list consumer: what does it DO with a line -- compare it, or act on it?
  A path is opened only on a local drive (`Get-PathDriveKind`), and the
  download merges only plain printable lines, over HTTPS only.
- **Between cmd's quotes, `%` and `!` are still syntax.** The feed sanitizer
  refused quotes and `&` and let both through; `%CMDCMDLINE:~n,1%` yields any
  character of the command line that started cmd. The file that WRITES a
  line decides what may be on it (default-deny, in `ttp_merge`), never only
  the file upstream of it; `%` is written `%%`, and a value with `!` is
  refused.
- **An action at a tag is whatever that tag points at tomorrow.** Workflows
  use GitHub's own actions at a full commit id, with `permissions: contents:
  read`, `persist-credentials: false`, no `pull_request_target`, no
  expression but `github.ref`, and no install or download.
- **A door is on a list.** A PowerShell file that calls the network, the
  name service or a way of running text as code must be named in
  `tools\lint_repo_integrity.ps1`; nothing under `tools\` changes a
  Defender setting, adds an account or installs a module. Read from the
  syntax tree, so the words a check SEARCHES for are not calls -- and so a
  call through a variable is not seen: the lint makes an addition visible to
  a reviewer, it is not a sandbox. A new file kind, a binary, a hidden
  character (one was already here: a byte-order mark in this file), a link
  or a submodule fails too.
- **A check that reads a format refuses every line it cannot read.** The
  first workflow rule looked for the bad shapes line by line, and a review
  wrote `uses` eight other ways YAML allows (a flow map, a quoted key, the
  value on the next line); each passed. The second allowed one form of each
  thing and failed any other line that NAMED it, and the next review wrote
  the name with an escape (`"u\x73es"`): a rule that looks for a word never
  sees a word spelled another way. The third is a grammar: outside a script
  body a line is `key: value` with a plain key on a list, a plain list item
  or a comment, and anything else fails. Triggers, actions and keys are
  allow-lists. The same for the generated checks file Section 18 calls: `-updateTTP`
  only appends, so the lines an earlier version wrote stayed and ran. It now
  runs only when every line is one this version writes
  (`ttp_merge -VerifyBlocks`). **The file that RUNS a generated line checks
  it, each time; the writer having been fixed says nothing about what it
  wrote last month.** And it checks the BYTES its consumer reads: the third
  review hid a workflow behind a quote left open (YAML read one name where
  the lint read lines) and a command behind a UTF-16 byte-order mark (the
  verifier decoded it, cmd does not). Two readers of one file must agree on
  where a line ends before either rule means anything. The fix for the
  quote was passed twice more (a second space after the colon; a bracket
  list left open), each leading to the same end: a `run: |` at a column no
  step is written at, which made the rest of the file a script body to the
  lint. **Close the place the bypasses arrive at, not each road to it:** a
  key is now allowed only at its own column under its own top-level key.
  The review that found the last one ran every candidate through a real
  YAML parser beside the lint and compared the answers; do that first.

```
powershell -NoProfile -ExecutionPolicy Bypass -File tools\lint_repo_integrity.ps1
```

What no lint can do: `main` has no branch protection unless the owner sets
it, and a credential that can push can also edit this lint. Adding to one of
its lists IS the review; say why in the commit that does it.

## What the elevated audit reads, only administrators may write (REQUIRED -- enforced by lint)

`doze_sec.bat` made `C:\SecurityAudit` with a plain `mkdir` from its first
version. A folder made under `C:\` inherits `Authenticated Users: Modify`
(measured on a runner, 2026-12-25), so every account on the PC could change
the lists the elevated audit reads, the batch file Section 18 calls, the
baseline, and the Undo and Remediation scripts the owner runs as
administrator -- and read every report. Every review of what a DOWNLOADED
line could make the audit do had walked past the folder those lines are
kept in. Ask of every file an elevated run reads or runs: who else can
write it, and who made the folder it is in?

- **`tools\outdir_guard.ps1` makes the folder, nothing else does.** It
  creates it WITH its rules in one call (`CreateDirectoryW` with a security
  descriptor; "already exists" is an error, never a success), before the
  console log, the run lock and the `-resetTTP`/`-updateTTP` handlers.
  `lint.yml` fails on a plain `mkdir` of it, on a guard placed after
  anything that writes it, and on an answer that defaults to a pass
  (`DZ_NOGUARD` is the sentinel; with no answer the run writes to the temp
  folder and stops). A test or a runbook that needs the folder calls the
  guard too.
- **A folder somebody else could write to is replaced, never repaired.**
  The first draft set rules on the top folder, reset every child and read
  each back. A review walked through it five ways from a standard account:
  a handle opened before the lock outlives it (and can put a rule back, or
  rename the folder away); the folder is swapped for a junction between
  two checks made by path; a file appears between the walk and the
  read-back; the "work unfinished" marker lived where its attacker could
  write, and the refusal told the owner to remove it; the console log was
  written before the full check. So the unsafe thing -- folder, junction or
  file -- is renamed aside AS IT IS and a new folder made. Nothing has a
  handle into a new folder and nothing in it predates its rules.
- **Check through a handle, act on the same thing.** What is at the name
  is opened once, not following a link; its kind, owner and rules are read
  from that handle, and an unsafe thing is renamed THROUGH it. A path is a
  question asked again each time. And a handle pins only what its access
  mask makes Windows check: the first one asked for attributes and rules
  only, sharing is not applied to that, and the comment beside it said the
  folder "cannot be renamed while it is held". A review caught it; no test
  had asked.
- **A safe top folder says nothing about what is in it.** An administrator
  who locks an open folder by hand leaves files a standard user still owns,
  and an owner can always rewrite a file's rules. The first redesign
  checked the list folder and vouched for the rest. Only a folder this tool
  MADE holds nothing older than its rules, so `ok` needs its marker
  (`dz_outdir_made.txt`); anything else is replaced. **And "owned by
  Administrators" is not "made by us":** the first marker check was the
  owner alone, and every report an elevated audit left in an open folder
  has that owner; a standard user could rename one to the marker's name.
  The marker carries its OWN rules and its folder's id. Ask of every
  "trusted" file property: what else on this machine already has it?
- **Read rules from the raw list, and an unknown kind is not safe.** .NET's
  `GetAccessRules` leaves out conditional (callback) rules, which Windows
  enforces: a folder granting Everyone full control that way read safe.
- **An answer is an exit code, not a file in `%TEMP%`.** Run as SYSTEM,
  the temp folder is `C:\Windows\Temp`, where other accounts can create
  files: the word `refused` could have been rewritten to `ok` between the
  tool and the bat. A code PowerShell itself can return (1) is never an
  answer.
  And cmd reads a real variable named `ERRORLEVEL` in place of the exit
  code, so each call is preceded by `set "ERRORLEVEL="`: the dynamic
  variables are environment input like any other.
- **Measure the rule you are about to set.** The first candidate
  (`icacls /inheritance:r /grant:r ... /T`) left a file already there with
  a protected, EMPTY rule list -- nobody could open it. Results are read
  back by SID, never from icacls' localized words.
- **A tool that renames or re-rules a folder refuses every path but its
  own.** Pointed at `C:\` or a profile it would lock a person out of their
  own files, so the path is an allow-list inside the tool, not an argument
  the caller is trusted with.
- **Move, declare, never vouch, never delete.** What the old folder held
  may be the owner's evidence: it stays, under a name the report prints.
  The note of the rename lives in the NEW folder until the report and the
  ledger hold it, and a refusal after a rename names the renamed folder.
  (The first wording here said the note "cannot be lost"; a process killed
  between the rename and the note loses it. Say what a mechanism covers.)
- **A refusal names what to do.** "Could not be listed" told a non-expert
  nothing; every refusal now ends in `WHAT TO DO:`.

## Real-Windows CI (`.github/workflows/windows-smoke.yml`)

The lint above is Linux/pwsh and cannot exercise cmd.exe, Windows
PowerShell 5.1 runtime behavior, real WMI/CIM, `findstr`, or detect a
runtime hang. `windows-smoke.yml` runs on a real `windows-latest` runner on
pushes to `main`, on manual dispatch, and **on any PR that touches functional
code** (the bats, `tools/`, `tests/`, `ThreatLists/`, the workflows). Docs-only
PRs skip it. The repo was private then (metered minutes; it is public now) and these six Windows
jobs bill at 2x, which exhausted a month's quota mid-cycle in 2026-08; the
first response removed the suite from PRs entirely, which was wrong -- a diet
must never cost coverage of a bug fix or feature. The `paths` filter and the
concurrency-cancel rule are the cost controls. `tests\manual_ci.ps1` (run
elevated on a real Windows machine) remains available as a second bench; during
the outage that manual route caught five real bugs CI had never seen. The jobs:

- **helpers-ps51**: parses every `tools/*.ps1` with the 5.1 parser and
  executes the read-only ones (scheduled tasks, browser extensions,
  `select_lines.ps1` incl. a 20,000-char line, `top_findings`,
  `report_format`, `report_html` (asserts the Findings Index + section
  links), `ioc_hash_check`, `srp_check`, and the INIT-path extractions
  `self_update_check` / `disk_info` / `smart_health`) against real
  WMI/CIM/Authenticode.

**A workflow file GitHub will not run reports nothing.** `windows-smoke.yml`
grew past GitHub's size limit (measured: a 510,010-byte file ran, a
518,967-byte one did not). The run is created and fails at once with no jobs,
so the six Windows jobs never appear on the pull request, and the 28 lint
checks alone read as green. It was noticed only by COUNTING the checks: 28,
not 34. So: after every push that touches a workflow, count the checks, and
treat a missing job as a failure, never as "still queued". New CI step bodies
go in `.github/ci/*.ps1` (excluded from the USB stick, like the rest of
`.github`) and are called from the step; `lint.yml` fails when a workflow
file passes 505,000 bytes. Eighteen more bodies were moved in 2026-11 (the
file had 409 bytes left); it was then about 284,000 bytes, and lint fails it
at 400,000 so the room cannot be spent unnoticed again (`wc -c` gives
today's size; no running count is kept here, because the last one went
stale). A body that uses
`$PSScriptRoot`, `$PSCommandPath`, `$MyInvocation`, a `${{ }}` expression or
a non-ASCII character stays inline: each means something else in a file.
Step NAMES stay in the workflow -- the benign
corpus resolves its `ci:` proofs against them.

## INIT-path PowerShell: prefer tools/*.ps1 over inline echo-built PSRUN

Building PowerShell by echoing lines into `%PSRUN%` and running it is a
recurring crash source: any mis-escaped `(` `)` `{` `}` `|` `<` `>` `&`
makes cmd.exe abort the whole audit (": was unexpected at this time"). This
bit INIT 12 (SRP) and the HTML report. When a block has nesting (try/catch,
calculated properties `@{N=..;E={..}}`, if/elseif chains), put it in a
`tools/*.ps1` with a `-Mode`/param contract and call it — the script has NO
cmd escaping and is parsed+executed by the helpers-ps51 CI job. Already
extracted: `report_html`, `srp_check`, `self_update_check`, `disk_info`,
`smart_health`, `dns_probe`. Simple single-value one-liners (e.g.
`(Get-CimInstance ...).Prop`) can stay inline.
- **readonly-field-test**: runs `tests\field_test.ps1` (the script a person
  runs on their own machine) and asserts the `-readonly` proof lines executed:
  RunOnce absent, boot configuration unchanged, READ-ONLY banner, corpus clean.
- **full-run**: runs `doze_sec.bat -dev -sdu -nosrp` end-to-end under a
  20-minute timeout. A hang (e.g. findstr on multi-KB lines) blows the
  timeout and fails the job; output is uploaded as an artifact.

This is the authoritative end-to-end check — prefer it over reasoning about
runtime behavior from a non-Windows dev box. When a `.ps1` or section is
added, extend the helpers-ps51 job to execute it.

## Other cmd.exe traps already documented in-code

- **Two audits share %TEMP% and the output folder, so only one may run.**
  The RunOnce resume entry fired six seconds into a live CI run: Windows
  deletes a RunOnce value BEFORE running its command (Microsoft, "Run and
  RunOnce Registry Keys"), so a logon during a run starts a second audit that
  overwrites the first one's markers and lists. `tools\run_lock.ps1` takes a
  lock in BOTH places before either is written -- the first draft locked only
  %TEMP%, and the CI job that showed the collision points TEMP elsewhere, so it
  would have seen nothing: lock where the collision is, measured, not where
  you assume it is. The lock names the live cmd by PID, creation time and
  image -- never an age, which would block the resume a crash leaves behind or
  let a long audit be joined -- treats a lock naming its own window as stale,
  fails OPEN and declared when it cannot tell, and is released only by the
  run whose token it carries, at `:final_exit` and `:fatal_preinit_exit`.
- **A variable the bat reads before it sets is ENVIRONMENT INPUT.** cmd
  hands the child every variable of the parent, and `setlocal` keeps them, so
  `if not defined X set "X=default"` silently takes whatever the caller's
  environment holds. `doze_sec.bat` decided OUTDIR that way in its
  `-resetTTP`/`-updateTTP` handlers, and OUTDIR is a common name in build
  tools: `-resetTTP` deleted the `ioc_*.txt` lists in the folder the
  environment named, and `-updateTTP` wrote where the audit never reads,
  outside the folder the run lock guards. OUTDIR is now set once,
  unconditionally, after the argument parse, and the lock folder is derived
  from it; the run-lock lint step enforces both, and the full-run job runs
  `-resetTTP` with OUTDIR naming a decoy that must come out untouched.
  The console-log wrapper's own variables were the same class:
  it sets `DOZE_*` in the person's Command Prompt and clears them after its
  child returns, so a Ctrl+C ("Terminate batch job? Y") left them set and
  the next run there skipped its capture and recreated the interrupted
  run's ChangeLog and Undo file with `>`. A run trusts them now only with
  the `-dzTeeChild` token the wrapper passes its child, and never reuses a
  timestamp another run's files carry.
- **`shift` moves `%0` too.** After a `:parse_args` loop that shifts once per
  switch, `%0` is the LAST SWITCH typed, and `%~f0` / `%~dp0` / `%~nx0`
  resolve that word against the current directory. The RunOnce resume entry
  was written from `%~f0` after the loop and pointed at
  `"<checkout>\-noVtSelf" -resume` on the owner's 2026-09-26 run -- a file
  that does not exist, so no interrupted run could ever have resumed -- and
  `SCRIPT_DIR=%~dp0` was the current directory, so `tools\` was found only
  when run from the checkout. Nothing could see it: everyone runs the bat
  from its own directory. Capture `SCRIPT_PATH` / `SCRIPT_DIR` /
  `SCRIPT_FILE` BEFORE the loop and use only those after it; enforced by
  `tools\lint_arg0.ps1`. And keep `%~` out of comments entirely: cmd expands
  percent-variables in a `::` or `rem` line at parse time, and an INVALID
  modifier there ("%~...0", written in the first draft of the note
  explaining this) aborts the whole script before any line runs -- the
  read-only CI job exited 255 with no report. The same lint rejects it.
  Two lessons rode along. The read-only proof for that
  entry looked up `*doze_sec_resume`, a value named after the bat FILE, while
  the audit names it after `SCRIPT_NAME` -- a proof that names its target
  wrongly is a permanent all-clear, so `field_test` now reads the name from
  the bat and cross-checks it against the `Command:` line the report prints.
  And the entry was deleted only on exit 0/2/8, so a run that completed with
  a reboot pending (exit 4, every run on the owner's laptop) left it behind:
  delete on every exit that reaches the handler; the entry must outlive only
  a run that never got there. CI plants `PendingFileRenameOperations` so a
  runner takes the exit-4 path a person's machine takes.
- **An LF-only batch file loses its `goto` labels.** The owner's first
  second-machine run, from GitHub's Download ZIP, died at INIT 8 with "The
  system cannot find the batch label specified" for a label that exists: the
  repo had no `.gitattributes`, so the ZIP served LF-only bats, and cmd.exe's
  label search is unreliable on them. CI never saw it -- the stick script
  converts line endings, and no job ran a bat from an archive. `*.bat`, `*.cmd`
  and `ThreatLists/*.txt` are now STORED with CRLF (`.gitattributes` `-text`),
  so a clone, the ZIP and the raw link the self-update check prints all carry
  them -- converting only on checkout would still have served LF from the raw
  link. Both bats refuse a copy with a bare LF before their first `goto`,
  writing nothing. lint.yml fails on a bare LF in any stored or archived bat
  or list and checks the guard's position; the readonly job runs an LF copy.
- Inside blocks use delayed expansion (`!var!`); `%var%` expands at
  block-parse time (see comments near the `errorlevel` checks).
- `endlocal` and `exit /b %EXIT_CODE%` must stay on one line so the value
  is captured before `endlocal` clears it (closes #96).
- **A digit directly before `>` is a HANDLE.** `echo %EXIT_CODE%>"file"` with
  EXIT_CODE=8 is `echo` with handle 8 redirected: it prints `ECHO is off.` and
  writes nothing. Every exit code is one digit, so the console-log re-exec
  (the path a person takes by default) returned 0 for every run on every
  machine, and the harness passes `-noConsoleLog`, so CI only ever tested the
  other path. Write the redirection first: `>"file" echo %VAR%`. Enforced by
  `lint_report_echo`; the full-run job compares the process exit code with the
  report's own `EXIT CODE:` line. **The path CI exercises must be the path a
  person takes**, or a switch that exists for CI's convenience is where the
  defect lives.
- A paragraph echoed to the report needs `>> "%REPORT%"` on EVERY line; a
  line without it prints to the console and the report starts the sentence
  mid-way. Enforced by `lint_report_echo`.
- Parens in `echo` text written into generated scripts must be escaped
  (`^)`, `^|`) when the echo can run inside a block.
