# Running doze_sec on a second machine

This page is for running the audit on a computer that is not the one you
develop on: a family member's PC, a friend's laptop, or a work machine. The
point is to find out what the tool gets wrong on a machine it has never seen.
Every finding gets checked by hand afterwards.

**What it does to that machine:** nothing you have to undo. The audit runs
read-only. It writes only its own output folder and the temp folder, makes no
network connections, and installs nothing (it uses the Windows PowerShell 5.1
built into Windows 10 and 11). `tests\field_test.ps1` checks that claim before
and after the run and prints the result. When you are finished you delete
the output folders (and the tool, if you copied it onto the PC).

---

## Before you start: read these warnings

**On a WORK or school machine, get written permission from IT first.** The
audit reads the LSASS protection state, the Security event log, every service,
scheduled task and driver, and the DLLs loaded inside running processes.
Corporate security software (Defender for Endpoint, CrowdStrike, SentinelOne
and others) can treat that as suspicious. **IT may get an alert, contact you,
or cut the machine off the network until they have looked.** Do not run it
there without their OK.

**On SOMEONE ELSE'S PC, ask them first and keep the report private.** The
report contains their user names, computer name, installed software, network
configuration and recent event-log entries. Do not post it anywhere public.

**Never run the test harness there** (`tests\manual_ci.ps1`,
`tests\detection_selftest.ps1`). It plants fake malware on purpose, and on a
real PC it once **locked the owner out of their own machine** until a hard
power-off (see `docs\recovery.md`). Only `tests\field_test.ps1` is safe.

**Never run the generated `Remediation_*.ps1` scripts there.** They change
security settings. Bring them back unrun so they can be reviewed.

---

## Step 1: put the tool on a USB stick (on your own laptop)

The repository is private, and the other machine needs neither git nor a
GitHub login. Plug the stick in, open PowerShell **as administrator** on your
laptop, go to your `doze_sec` folder, and run:

```
powershell -NoProfile -ExecutionPolicy Bypass -File tools\make_usb_stick.ps1
```

It lists your drives and numbers only the USB sticks it accepts; every other
drive is shown with the reason it is not offered. Type your stick's number,
then its letter to confirm; nothing is written before that. (`-Drive E:` names
the stick instead of asking.) It accepts only a drive on the USB bus that is not your Windows disk, and it
**never formats anything**. It copies the tool to `E:\doze_sec`, leaves off
`.git`, the test harness and itself (named as it goes -- the harness must never
reach someone else's PC, and the checker you run later must never be one that
travelled), and keeps a SHA-256 manifest of the stick on your laptop. Then
eject the stick, plug it back in, and run the `-Verify` command it prints (it
names the script's full path, so it works from any folder) once before you
leave. Use a clean stick, not an old Windows install or recovery stick. **On the
other machine, follow the copy of this guide that is ON the stick**
(`E:\doze_sec\docs\second-machine.md`): it matches the tool on it, and an
older checkout can hold an older guide.

**No git, or the change you want is not merged yet?** The script needs no git.
On GitHub open the branch, **Code**, **Download ZIP**; in File Explorer
right-click it, **Extract All**, and set the destination to the folder the ZIP
is in (for example `C:\Users\<name>\Downloads`) -- the ZIP holds its own
folder, and the default destination adds another. That folder is `doze_sec-`
plus the branch name with every `/` turned into `-` (copy it from File
Explorer if unsure). For the branch `claude/code-review-3qcjyn`:

```
$t = "C:\Users\<name>\Downloads\doze_sec-claude-code-review-3qcjyn\tools\make_usb_stick.ps1"
Test-Path $t
powershell -NoProfile -ExecutionPolicy Bypass -File $t
```

`Test-Path` must print `True` first. (On a PC with no IT-set script policy,
running `doze_sec.bat` or field_test straight from the extracted ZIP also works
now: the repository stores the batch files with Windows line endings. On a
managed PC use the stick: every file of an extracted ZIP carries the Mark of
the Web, which a RemoteSigned policy refuses. An older ZIP has Unix line
endings; the bat then stops at once with `[FATAL] ... LF-only line endings` --
get a fresh copy.) The script writes every text file with
Windows line endings, which a download lacks, so the stick is the same as one
made from a checkout.

If Windows says the stick must be formatted: File Explorer, right-click the
drive, Format, exFAT. **Formatting erases every file on that drive -- check the
letter is the stick, and that it is not a BitLocker-locked or Mac-formatted
stick holding files you need.** Without the script,
`robocopy C:\path\to\doze_sec E:\doze_sec /E /XD .git` from your Windows
checkout also works, but it carries the harness, and there is no manifest to
check the stick against afterwards.

**Or make a read-only ISO image instead** (on your laptop, same checkout):

```
powershell -NoProfile -ExecutionPolicy Bypass -File tools\make_usb_stick.ps1 -Iso C:\Users\<name>\doze_sec.iso
```

It is the same copy, built into an `.iso` with Windows' own IMAPI2. Copy the
`.iso` onto any stick. On the second machine, right-click it and choose
**Mount** (a double-click does the same unless a program such as 7-Zip owns
`.iso` files -- do not extract it; if the PC will not mount images, use a
stick instead): Windows mounts it **read-only** as a new drive letter (say
`X:`), so nothing on that PC can
change the tool while it runs. Use `X:\doze_sec\...` wherever the steps below
say `E:\doze_sec\...`, bring the results back on the stick (not inside the
image -- it cannot be written), and right-click the drive and choose Eject when
done. Make the image on your laptop, never from a download: Windows can pass
a downloaded `.iso`'s Mark of the Web to the files inside it. The image is not
bootable, on purpose (below). Back home, check it with
`tools\make_usb_stick.ps1 -Iso <the .iso> -Verify` before mounting it anywhere
again.

## Step 2: decide how to run it on the second machine

- **A. Straight from the stick (the default).** Nothing of the tool is copied
  onto that PC. Leave the stick in until field_test prints `OK` or `FAIL`, and
  take it out before that PC restarts. The commands below use `E:`; use
  whatever letter the stick gets there.
- **B. Copied onto the PC,** if the stick cannot stay plugged in: copy
  `E:\doze_sec` to `C:\Users\<name>\doze_sec`. **Not into Documents:** OneDrive
  may sync Documents, which would upload the tool to the owner's cloud and keep
  it there after you delete it. **Not into a Temp folder:** the audit refuses to
  run when its own folder is the Temp folder itself (exit code 5), and Windows
  cleans Temp, so a copy in a folder under it can lose files mid-run.

## Step 3: preflight. Paste this in before running anything

Open a **normal** PowerShell window (Start menu, type `powershell`, Enter) and
paste this whole block. Commands typed at the prompt are not subject to the
script policy, so this works even where scripts are blocked. It changes
nothing.

```
"--- execution policy (who decides whether scripts may run) ---"
Get-ExecutionPolicy -List
"--- language mode ---"
$ExecutionContext.SessionState.LanguageMode
"--- versions ---"
"PowerShell " + $PSVersionTable.PSVersion
"Windows " + [Environment]::OSVersion.Version
"--- managed by an organisation? ---"
dsregcmd /status | findstr /i "DomainJoined AzureAdJoined EnterpriseJoined"
"--- antivirus products ---"
Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object -ExpandProperty displayName
"--- is this window elevated? (a line with S-1-16-12288 means yes) ---"
whoami /groups | findstr S-1-16-12288
```

Read the answers:

| What you see | Meaning | What to do |
|---|---|---|
| `MachinePolicy` or `UserPolicy` is `AllSigned` or `Restricted` | IT has set a script policy that overrides the audit's `-ExecutionPolicy Bypass`. The audit's checks cannot run. | **Stop.** Send the preflight output; it is useful data on its own. (If you run anyway, the audit now says `AUDIT NOT PERFORMED` and exits 1. It no longer reports CLEAN for checks that never ran.) |
| Language mode is not `FullLanguage` | AppLocker or WDAC has locked PowerShell down. | **Stop**, same as above. |
| `MachinePolicy` or `UserPolicy` is `RemoteSigned` or `Unrestricted` | IT has set a script policy that checks where each script came from. A script marked as downloaded from the internet (the Mark of the Web, which every file of an unzipped download carries) is refused under `RemoteSigned`. Under `Unrestricted`, PowerShell stops to ask about it first. | **Go, with a stick made by `tools\make_usb_stick.ps1`**: it copies file contents only, so the mark does not travel. A copy unzipped from a download is caught: the audit says `AUDIT NOT PERFORMED`, names the marked scripts (or counts them, when the whole copy is marked) and exits 1. If PowerShell will not load field_test itself (an error saying `tests\field_test.ps1` cannot be loaded, or `AuthorizationManager check failed.`, which is what `Unrestricted` says), that is the same cause. Make the stick on your own laptop instead. |
| `DomainJoined : YES`, `AzureAdJoined : YES` or `EnterpriseJoined : YES` | A managed machine. | The IT warning above applies. Go ahead only with their permission. |
| An antivirus other than Microsoft Defender is listed | A third-party security product is installed. | Expect Defender to read "passive mode" in the report. That is normal, not a finding. On a work machine, see the IT warning. |
| `PowerShell 5.1...` | Normal for Windows 10 and 11. | Go on. |
| A line with `S-1-16-12288` | This window is elevated. | Fine either way; see Step 4. |

If the policy lines read `Undefined`, `RemoteSigned`, `Unrestricted` or
`Bypass`, and the language mode is `FullLanguage`: **go.** (When
`MachinePolicy` or `UserPolicy` is `RemoteSigned` or `Unrestricted`, only
from a stick made by `tools\make_usb_stick.ps1`: see the table.)

## Step 4: run the audit (about 3 to 6 minutes each)

**If you have admin rights on that machine,** run it twice. First as
administrator: Start menu, type `powershell`, right-click, **Run as
administrator**, then (way A, from the stick):

```
powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File E:\doze_sec\tools\outdir_guard.ps1 -Path C:\SecurityAudit
powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File E:\doze_sec\tests\field_test.ps1 | Tee-Object -FilePath C:\SecurityAudit\field_test_console.txt
```

(The first line makes `C:\SecurityAudit` so that only administrators can write
to it; a folder made by hand under `C:\` is writable by every account on the
PC. If such a folder is already there, the audit renames it aside, starts a
new one and says so; nothing in it is deleted.)

Then in a **normal** PowerShell window:

```
New-Item -ItemType Directory -Force $env:USERPROFILE\SecurityAudit | Out-Null
powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File E:\doze_sec\tests\field_test.ps1 | Tee-Object -FilePath $env:USERPROFILE\SecurityAudit\field_test_console.txt
```

For way B, replace `E:\doze_sec` with `$env:USERPROFILE\doze_sec`.

**If you do not have admin rights,** the normal run alone is still worth
doing. Checks that need admin are marked `[DEFERRED - ADMIN REQUIRED]`.

`New-Item` creates the audit's own output folder (the audit would create it
anyway), and `Tee-Object` saves what field_test prints there, so everything
ends up in one place. The `-ExecutionPolicy Bypass` affects only
that one PowerShell process; it changes no setting on the machine.
`-NonInteractive` means PowerShell never stops to ask a question: under an
`Unrestricted` script policy it would otherwise wait at a question about a
marked script, and with `Tee-Object` in the way that question might not show,
so the window would look stuck. You can keep
using the machine while it runs. A write-protected stick is fine: the audit
never writes into its own folder.

field_test ends with one of:

- `OK: read-only run verified...`: everything worked.
- A line `[FAIL   ] AUDIT NOT PERFORMED -- ...`, and a last line `FAIL: the
  audit could not run its checks on this machine (not a finding about the
  machine).`: PowerShell would not run the audit's
  helper scripts on this machine, so nothing was audited. **Stop there and do
  not try to work around it** (for example by copying the tool somewhere else
  to dodge a policy on removable drives): it is the PC owner's or IT's control.
  Send the console output; the reason is in it.
- Any other `FAIL`: send everything; that is a bug in the tool.

If Windows Security reports a threat in a doze_sec file (Protection history,
or a report line saying a script "has been blocked by your antivirus
software"), that is a bug in the tool: its own text looked like an attack to
Defender. **Do not add a Defender exclusion or allow the item** -- an exclusion
is exactly what an intruder would want on that machine. Send the report;
delete the copy.

## Step 5: bring the results back

Copy these folders onto the USB stick, **outside** `E:\doze_sec`, for example
into `E:\results\<PC name>\` -- anything added inside `E:\doze_sec` reads as
tampering when you check the stick back home:

- `C:\SecurityAudit` (from the administrator run)
- `C:\Users\<name>\SecurityAudit` (from the normal run)

They hold the reports (`.txt` and `.html`), the `.ledger` files, the `.sha256`
digests, the console logs, the `Remediation_*.ps1` scripts (**unrun**) and
`field_test_console.txt`.

## Step 6: clean up the second machine

Delete whichever of these exist:

- `C:\SecurityAudit`
- `C:\Users\<name>\SecurityAudit`
- `C:\Users\<name>\doze_sec` (way B only)

Nothing else changed. field_test's `== Read-only proof ==` lines say so for
the RunOnce key, the boot configuration and the restore points.

## Step 7: back home

- Before you open anything on the stick, check it with the script kept **on
  this laptop** -- the `-Verify` command the make run printed, or from your
  checkout as below -- never anything from the stick:

  ```
  cd C:\path\to\your\doze_sec
  powershell -NoProfile -ExecutionPolicy Bypass -File tools\make_usb_stick.ps1 -Verify
  ```

  With no drive named it lists the sticks that hold `doze_sec` and asks which
  one to check; that needs PowerShell **as administrator**. In a normal window,
  name the stick: `-Drive E: -Verify`.

  It compares `E:\doze_sec` with the manifest kept on your laptop -- never the
  copy on the stick, which the visited PC could have rewritten -- and lists any
  file changed, added or removed, any link, and anything new or changed at the
  stick's root that could run or boot (`autorun.inf`, shortcuts, programs).
  **A change means the PC you visited made it: report it, do not run that copy
  again, and keep that stick exactly as it is -- it is evidence.** Use a new
  stick for the next PC.

  The manifest is found by the stick's volume ID, and Windows can give a stick
  a new one in another USB port. Then the check matches the stick by its
  contents and says so. If something changed as well, it prints
  `[UNVERIFIED]` and lists the manifests this laptop holds, each with its
  difference count: run it again with `-Manifest "<the path it lists>"` to
  see exactly what changed.
- Move `E:\results\` to your laptop and delete it from the stick before the
  stick goes anywhere else: those reports are that PC's private data. If the
  tool verified unchanged, `-Refresh` (the same command with `-Refresh` in
  place of `-Verify`; it asks which stick too) then makes a fresh copy. It
  deletes only files this laptop wrote, and refuses if anything in
  `E:\doze_sec` changed.
- Read the `.txt` report first. The `.html` was written by the PC you were
  checking; if you suspect that PC, do not open its `.html` in your browser.
- **Never run anything from the stick on your own laptop** -- the remediation
  scripts are for the audited PC, and only after review.

## Why the stick is not bootable

Booting the PC from the stick would start a different Windows, and the audit
checks the Windows that is running, so it would describe the stick, not the PC.
Windows' own bootable stick (a recovery drive) does not include PowerShell, so
the audit could not start there anyway. **Do not boot the PC from the stick,
change its boot settings, or leave the stick in while it restarts:** on a PC
with BitLocker or device encryption that can make it ask for the 48-digit
recovery key at the next start, and without the key you cannot get to any
file on that PC again. The `-Iso` image is not bootable either: the script
reads the image it built and fails if a boot record is there. A bootable image
belongs with an offline audit mode (reading the PC's registry and event logs
from its disk), which does not exist yet.

---

## What happens next

Before the results are opened, predictions for that machine are written down.
Then every finding is adjudicated in one of two ways:

- **real:** the remediation section of the report says what to do;
- **a benign look-alike the tool got wrong:** recorded in
  `tests\benign_corpus.txt` with a test, so it cannot come back.

Misses are reported first.
