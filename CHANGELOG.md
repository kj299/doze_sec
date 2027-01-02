# Changelog

All notable changes to doze_sec are recorded here. This is the project release
history; the per-run `ChangeLog_<timestamp>.txt` files under `C:\SecurityAudit`
are a separate, machine-specific record of changes each audit made.

## Unreleased

### A PC that was told to call altered files "validly signed" went unseen
- **Before:** the registry names the code that answers "is this file signed?". An administrator who changed one value made altered files read as validly signed, for Windows, for other programs, and for every signature check in this audit. Nothing looked at it.
- **Now** `tools\sig_provider_check.ps1` (Section 13, T1553.003) compares all of these entries (about 640, for 64-bit and 32-bit programs) with a clean Windows. One that names other code is CRITICAL, or a WARNING where another Windows version may differ.
- **It also tests the answer itself:** it changes one byte in a copy of a Windows DLL and of a signed script, and asks Windows about them. If Windows accepts either, that is CRITICAL, whatever the registry says. The DLL copy is a small file in the temporary folder, deleted at once; the script copy stays in memory.
- **When it is CRITICAL,** the report says that no signature result in it can be relied on. Do not delete the entry by hand: with one gone, Windows stops recognising its own files.
- **Products that add their own kind of signed file** (Microsoft's signing tool for Office macros does) are listed with their signer. An added DLL with no valid signature, outside Program Files and Windows' own DLL folders, or one that takes over something Windows judges itself, is a WARNING.
- **The DLLs that judge signatures** must be Windows' own files. One that is not, or that is a link to another file, is CRITICAL. If it only reads as not signed, the report says how to tell a damaged Windows from a replaced file (`sfc /verifyonly`, which changes nothing). If Windows' signature catalogs do not answer at all, that is one NOT performed line.
- **A missing entry or DLL** is a WARNING when Windows needs it, for example to notice a withdrawn certificate. Any other is counted in an [INFO] line: another Windows version may not have it.
- **It cannot see** code that lies only about the attacker's own files while its entry and its DLL are Windows' own. The clean values come from one Windows build. Server 2022 and Windows 11 on ARM64 matched it; Windows 10 was not measured and may show a finding of its own.

### An altered or unsigned program in System32 went unseen
- **Before:** no check read the signature of every program in System32 and SysWOW64. A Windows program altered in place, or replaced by an unsigned file, was seen only if it was one the sign-in screen starts, or said it was a shell.
- **Now** `tools\system_sig_check.ps1` (Section 14, T1554) reads the signature of every `.exe`, `.com` and `.scr` directly in those two folders. One that is not signed as part of Windows, under the name of a program Windows has there, is CRITICAL, and so is a link in its place. It is a WARNING if it is really one of Microsoft's own tools, if Windows keeps the program of that name in another folder, or if it is a validly signed file under the name of a driver program Windows brings.
- **An unsigned program under a name Windows does not have** is a WARNING with its dates and SHA-256. Docker installed three on the machine this was measured on; check the dates and look the hash up, because an intruder can use the same names.
- **A signer that only calls itself Microsoft** is caught even when this PC was made to trust its certificate: Windows does not mark the file as its own, and the certificate does not lead to one of Microsoft's roots. Section 17's check of the sign-in screen's programs passed such a file and now reads CRITICAL too.
- **When three quarters of Windows' own programs or more read as unsigned,** Windows' signature catalogs usually did not answer. That is one NOT performed line that names them.
- **It adds one to two minutes** to an audit, mostly reading the files from the disk.
- **It cannot see** an altered DLL (nine names are checked in Section 18), a program in a subfolder, or an older genuine version of a Windows program. Someone who changed which DLL judges signatures for Windows can hide any of this; Section 13 now looks for that (above).

### The swapped-program check says more exactly what it did
- **A comparison a standard user was refused** (a program with no built-in name against `pcalua.exe` or `ssh.exe`) is deferred to a run as administrator. It was raised as a gap, although the token explains it. Any other failed comparison is still raised.
- **A shell signed under a name Microsoft uses for other companies' files** says so. The line called it another company's program beside a Microsoft certificate.
- **A name ending in a space or a dot:** the line now says which file was not opened.

### A command prompt under another program's name in System32 went unseen
- **Before:** `cmd.exe` copied over another program in System32 or SysWOW64 keeps its valid Microsoft signature, and the list of recently dated programs can miss it. Only the programs the sign-in screen starts were checked for it.
- **Now** `tools\system_swap_check.ps1` (Section 14) reads the name every `.exe`, `.com` and `.scr` directly in those two folders was built under. A command prompt, PowerShell or another program that runs what it is told, under any other name, is CRITICAL. It is a WARNING if another company signed it, or if only the second of its two built-in names says so and it is not Microsoft's.
- **Programs with no built-in name** are listed on every run (a clean Windows has about ten). A copy of this PC's `pcalua.exe` or `ssh.exe`, which carry none, is CRITICAL.
- **A link** in place of a program is judged by where it points, and is not opened: to a shell under another name CRITICAL; to a file of the same name in a folder normally only administrators write to `[INFO]`, said as not checked; anywhere else a WARNING.
- **A name ending in a space or a dot** is a WARNING: Windows opens the file beside it instead.
- **Other mismatches are listed as `[INFO]`,** without those a clean Windows was measured to have. A Windows version other than the one measured (Server 2025, build 26100) may list some of its own.
- **It cannot see** as more than an `[INFO]` line another build of `pcalua.exe` or `ssh.exe`, or a program that is not on its list of shells and script runners (`reg.exe`, `net.exe`, `curl.exe`). It does not see a program in a subfolder, an older genuine version, or a file altered so that it no longer says what it is.
- **The summary's NEXT STEPS follow the counted findings.** They followed the dashboard lines alone, so a CRITICAL without a dashboard line was headed "1 CRITICAL" and then told "No compromise indicators in the checks that ran".

### `cmd.exe` in place of `utilman.exe` read `[OK]`
- **Before:** Section 17 checked seven programs the sign-in screen can start (`sethc.exe`, `utilman.exe`, `osk.exe`, `Magnify.exe`, `Narrator.exe`, `DisplaySwitch.exe`, `AtBroker.exe`) for a valid Microsoft signature and nothing else. `cmd.exe` has one too, so the best-known form of this backdoor, `cmd.exe` copied over one of them, read `[OK]`.
- **Now** the name each program was built under, read from its own bytes, must be one Windows gives that file. The name of another program this Windows holds, or a link in the program's place, is CRITICAL. A name not known for it, no name at all, or a signer other than `Microsoft Windows` is a WARNING. A name that could not be read is NOT performed.
- **`EaseOfAccessDialog.exe` is checked too,** here and for a debugger hijack in Section 13: `utilman.exe` and `sethc.exe` both carry its path.
- **If you read an older report:** its "[OK] The accessibility binaries present carry a valid Microsoft signature" does not rule this swap out. Run the audit again.
- The known names were measured on Windows Server 2025 (build 26100). A Windows version that builds one of these under another name would normally show the WARNING; it would be CRITICAL only if that name also belongs to another program on that PC.
- The repair step (`sfc /scannow`) in the remediation script now follows Section 17's verdict, not the wording of a dashboard line.

### Three listings headed "Last 7 Days" and "Last 14 Days" showed only older files
- **Before:** Section 14 listed programs in the user's temporary folder, in `C:\Windows\Temp` and in System32 with `forfiles /d -7` and `/d -14`. Microsoft documents `/d -N` as "last modified N days ago or earlier", so a program written this week was never listed, under a heading that said it would be. A folder `forfiles` could not read became an ERROR line that raised nothing.
- **If you read an older report:** those three lists can leave out recent files. Run the audit again.
- **Now** they are `tools\file_walk_check.ps1 -Check TempExe`, `SysTempExe` and `Sys32New`. All three are listings: a hit is `[INFO]` and raises nothing, because installers and Windows updates put programs in these places. A folder that could not be read, or a walk that ran out of time (60 s each folder), is said and raised as NOT performed.
- **The two temporary-folder lists** show every program, script, installer and disk image, newest first (at most 2,000; the rest are counted), so a program with an old date is listed too, unless 2,000 newer ones come before it. The system list also reads `C:\Windows\SystemTemp`, which newer Windows builds give the SYSTEM account.
- **The System32 list** shows `.exe`, `.com`, `.scr` and `.cpl` files directly in System32 whose written or created date is in the last 14 days. **It can miss a swap:** a file moved in keeps both its dates, one copied over an existing program (`cmd.exe` over `utilman.exe`) can leave both old, and dates can be forged. The report says so beside the list.
- **Lint:** `lint.yml` fails a batch file that uses `forfiles`.

### The batch files no longer open AppData, ProgramData or the Windows folder by a value the account can set
- **Before:** Sections 5 and 14 ran `dir` over `%APPDATA%` and `%PROGRAMDATA%` with no question about where they point, so a value naming another computer would have made the elevated audit connect there. The two Section 14 lines also hid every folder they could not read, and matched `.js` inside `.json`.
- **Now** "Executables in Downloads" and "Executables in AppData" are `tools\file_walk_check.ps1 -Check DownloadsExe` and `-Check AppDataExe`. They stay listings: programs are ordinary in both places, so a hit is `[INFO]` and raises nothing. A folder that is not on this PC is not opened; one that could not be read, or a walk that ran out of time (60 s and 120 s), is said and raised as NOT performed. Each file is shown with its size and a date (the later of written and created), newest first, at most 2,000 of them; the rest are counted. Links inside the folder are named, not followed; a folder that is itself a link is followed, as before.
- **What is listed** goes by the file's real extension. Downloads also lists disk images, shortcuts, MSIX packages and more script types. A name that only contains such a word (`data.json`, `setup.exe.bak`, `x.ps1xml`) and a folder named like a program are no longer listed.
- **Both Downloads checks read two folders when there are two:** the one Windows names, and the profile's own `Downloads`, which stays behind with its old files when Downloads is moved. Each has its own 60 s.
- **A setting that names a file instead of a folder** is a gap in every check of `file_walk_check` that walks a folder; it used to read clean after looking at that one file.
- **The raw "Startup Folders" listing in Section 5 is gone.** The Startup folder evaluation above it already prints a line for every file (Windows' own hidden `desktop.ini` excepted) and asks where the folder is first. A subfolder there, which Windows does not start anything from, is no longer named.
- `%WINDIR%` is `%SystemRoot%` everywhere the batch files use it, so the Windows folder has one name.
- **Lint:** `lint.yml` now fails a batch line that hands one of these variables to a command (printing one is allowed; a name put together from pieces is not seen), and closes three gaps in how the profile-folder guard's lines are pinned (a `goto` past its report, a comment ending in a caret, a loop naming its answer).

### PowerShell is not started with a profile folder on another computer
- **Before:** PowerShell opens what `USERPROFILE` and `LOCALAPPDATA` name as it starts, before any line of a tool runs. Both are the window's own values. With either set to a network path, every PowerShell the audit started connected to that computer and offered it the account's sign-in (measured on Windows PowerShell 5.1).
- **Now** both batch files look at the two values with cmd alone, before the first start. A drive-letter path with no double quote in it, whose drive is not a mapped one, is left as it is, and no extra PowerShell is started. Otherwise `tools\profile_guard.ps1` is started with the SYSTEM account's profile folder in their place. When both values are folders on this PC after all, nothing is changed and nothing is raised. Otherwise it uses the folder Windows itself records for the account (ProfileList) for the rest of the run, says so on the console and at the top of the report, and raises one `AUDITGAP` row. If that folder cannot be confirmed, nothing is audited and the console says what to do.
- **Not closed:** a drive made with `subst` that leads to a server reads as plain. The start with the stand-in folder was measured on an administrator's token only. `%SystemRoot%` and `PSModulePath` are window values too, and are not judged.

### A folder a check walks is not opened when it is not on this PC
- **Before:** `%APPDATA%`, `%LOCALAPPDATA%`, `%USERPROFILE%`, `%ProgramData%`, `%PUBLIC%` and the shell-folder settings are values the account (or anything running as it) can set. Seven tools built the folders they walk from them and opened those with no question. Pointed at `\\host\share`, the elevated audit would connect to that computer and offer it the account's sign-in.
- **Now** each such folder is asked first (`Get-RootRefusal`, a pinned helper): `account_files_check`, `browser_extensions`, `vt_check`, `driver_audit` (drop folders), `file_walk_check`, `archive_staging`, `sshd_check`. A folder that is not a plain path on a drive of this PC is not opened; the check prints `[WARNING] ... NOT performed` and raises its gap, on an administrator's token and a standard user's alike. The lines give the value and the reason, and say a drive letter the run cannot see in its own words (`driver_audit` prints one fixed reason; `file_walk_check` prints the path with a short reason, so a long path cannot push the reason out of a capped line). A folder a tool builds below such a value is joined as text: joined with `Join-Path`, a drive letter that is not there came back as nothing, and with both application-data folders there the browser credential-store check printed `[OK]` having looked at no store. For a running OpenSSH server the administrator keys file has its own gap row. It is never a finding by itself: on a work PC a folder kept on a server is ordinary.
- **Asking where a folder is no longer opens it:** `GetFolderPath` is called with `DoNotVerify` in `file_walk_check`, `office_macro_check` and `persistence_extra`.
- **Not closed** (in `docs/design/backlog.md`): the batch files' own `dir` and `forfiles` lines over these folders (both closed since, above); the VirusTotal token file four other tools read under `%USERPROFILE%`; and PowerShell's own start. **Measured on the runner:** with `%USERPROFILE%` or `%LOCALAPPDATA%` on a network path, a PowerShell that does nothing connects there as it starts (none for `%APPDATA%`, `%ProgramData%`, `%PUBLIC%`). For those two variables this change stops the tools from opening the folder; it does not yet stop the connection.

### The audit's own temporary folder is checked before anything is written to it
- **What was wrong.** Both batch files keep every marker, list and staged script in `%TEMP%`, and that is the account's own setting (`HKCU\Environment`): anything running as the account can change it. Pointed at `\\host\share`, the elevated audit would have sent its working files to that computer, offered it the account's sign-in, and read its verdicts back from markers that computer could rewrite. Pointed at a folder that is not there, no marker could be written and every check that answers through one would have read as if it had said nothing.
- **Now** `tools\temp_guard.ps1` answers, by exit code, before either batch file's first use of the folder and before any other PowerShell starts. A `%TEMP%` or `%TMP%` that is a network or device path, a mapped drive, or a folder that is not there or a value that is not a full folder path, is replaced for this run by a folder on this PC (the account's usual one, else the Windows one). The audit's own tool does not open it. If none can be used the run stops and says what to do.
- **PowerShell itself uses the temporary folder as it starts** (measured on 5.1: it makes the folder when it is not there; PowerShell 7's source also writes two small test files into it), before any line of a script runs. So the two PowerShell starts that come before the answer (the line-ending check and the guard's own tool) are given the Windows temporary folder, and the tool is handed the two values in question under other names. A review of the first draft found this; the draft had started both with the unchecked value.
- **It is said.** The console says so at once; the report carries one `[WARNING]` with the folder used and the stored setting; the ledger carries a row. A stored setting that names another computer while this window happens to have a local folder is declared too. No answer from the guard is a raised gap, never a pass.
- **Not closed** (in `docs/design/backlog.md`): a junction on a local drive that leads to a server is not seen; PowerShell itself reads the account's module folder and writes a cache under `%LOCALAPPDATA%` each time it starts; the folders the tools WALK (`%APPDATA%`, `%LOCALAPPDATA%`, the temp folder as an audit subject) are the next change; the `-noAdmin` output folder and the token files under `%USERPROFILE%`.

### A path the audit reads out of data is opened only on a local drive
- **What was wrong.** Many checks take a file path from data somebody else can write (a COM registration, a screensaver value, a task's action, the path a process reports for its own modules, a BITS event, a driver's registered path) and then ask whether the file exists and whether it is signed. Asking that of `\\host\share\x.dll`, or of a path on a mapped drive, makes the elevated audit connect to that computer and offer it the signed-in account's credentials, and breaks `-readonly`'s "no network connections". The Active Setup check and the indicator lists had a gate for this; a read-only survey of every tool (2026-12-26) found 21 places in 19 tools that had none, 11 of them fed by data a standard user can write.
- **Now** each of those tools carries `Test-LocalFilePath` (one pinned copy, `lint_shared_copies`) and asks it first: a plain drive-letter path on a drive Windows reports as on this PC. The drive's type is read from Windows' own table of drives; nothing is opened to learn it. The shared `Get-WhenLine` asks it too, which closed a second door in five tools at once.
- **A drive letter that is not there is not a network path.** A registration, a program or a driver on a letter Windows no longer has (a USB stick, an unmounted volume) reads "not found" as it did before, and is not opened. A review of the first draft caught it calling every such path a network path, which would have raised a camera/microphone warning for any program once run from a USB stick.
- **A path that is not local is said, never passed.** A COM registration, a Winlogon/credential-provider/network-provider DLL, a netsh helper, a print processor, a port monitor, a time provider, an AppCert DLL or a driver that names one is a finding that says it was not opened. A loaded module, a remote-access program, a task's program, a BITS job's program or a camera/microphone holder at one stays "not validly signed" with the reason given. A Downloads folder or a PowerShell profile kept on a file server (folder redirection does this) is a check NOT performed, raised as a gap.
- **`Get-AuthenticodeSignature -FilePath` is gone from the tools.** That parameter expands wildcards, so a file named `x[1].dll` matched no file, or another one; ten places used it.
- **`tools\lint_local_paths.ps1`** (lint.yml, and on 5.1 in the helpers job) fails a tool that checks a signature without the helper, or with the wildcard parameter. It makes a new signature check visible to a reviewer; it does not prove every open in a tool is behind the question.
- **Measured on Windows** by `.github/ci/local_path_gate.ps1`: a COM registration naming `\\127.0.0.1\c$\...` and one naming a file on a mapped drive are findings that say they were not opened, the same file by its `C:` path is graded as before, and the SMB connection table shows no connection after the check (with a control that does connect, or a declared SKIP).
- **Not closed** (in `docs/design/backlog.md`): folders named by the environment or a shell-folder value other than Downloads (`%TEMP%`, `%APPDATA%`, where the bats' own markers go); a link on a local drive that leads to a server, in the tools that walk folders; building a certificate chain may itself reach the network; `-readSignedOut` reads the profile path from the registry.

### Only administrators can write to `C:\SecurityAudit`
- **What was wrong.** The elevated audit made its output folder with a plain `mkdir`. Measured on a Windows runner: a folder an administrator makes under `C:\` inherits `Authenticated Users: Modify`, on the folder and on every file in it. So any account on the PC, or anything running as one, could change what the elevated audit reads and runs from there (the threat lists, the baseline, `ThreatLists\ttp_generated_checks.bat`, which Section 18 calls), could edit the `Undo_*.bat` and `Remediation_*.ps1` files the owner later runs as administrator, and could read every report. A standard user could also make the folder first and own it. CI shows it: a throwaway standard user creates a file in such a folder and appends to a list an administrator put there.
- **Now** `tools\outdir_guard.ps1` runs before either bat reads or writes the folder (the console log, the run lock, `-resetTTP`, `-updateTTP`). When nothing is there, the folder is created together with its rules in one call, so there is no moment in between. The rules: SYSTEM and Administrators full control; the account that ran the audit may read, so its owner can still open a report with a double-click; no other account can read or write. (Owner's decision, 2026-12-25.)
- **A folder that is not safe is renamed, not repaired.** An open folder (every PC that ran an earlier version), one a standard user made, a junction or a file in its place: it is renamed as it is to `C:\SecurityAudit_open_<date>_<time>` and a new folder is made. The run says so once (`[WARNING] Until this run, any account on this PC could change the files in C:\SecurityAudit`, one ledger row) and names the renamed folder. Nothing is deleted: earlier reports are in the renamed folder. The threat lists are copied again from the tool's own; a saved baseline is not carried over, because it cannot be vouched for.
- **Why not repair it in place.** The first draft did: rules on the top folder, every file reset and read back. An independent review walked through it five ways from a standard account: a handle opened before the lock outlives it; the folder can be swapped for a junction between two checks made by path; a file can appear between the walk and the read-back; the marker for unfinished work lived where its attacker could write; the console log was written before the full check. A folder somebody else could write to cannot be made trustworthy by changing it. A new one can.
- **What is at the name is opened once, and judged and moved through that one handle** (not following a link), so what was checked is what is renamed. Safe means all of: owner Administrators, SYSTEM or TrustedInstaller; inheritance off; no other account may write (every rule is read from the raw list, and a rule of a kind the check does not know, such as a conditional one, reads as not safe); and the folder holds the marker this tool writes when it makes one (`dz_outdir_made.txt`). The last matters because a safe top folder says nothing about what is in it: an administrator who locked an open folder by hand leaves files a standard user still owns. Only a folder this tool made is known to hold nothing older than its rules. Do not delete the marker: without it the next run renames the folder aside and starts a new one.
- **Found by the second review** (of the redesign): the first handle asked for too little access for Windows to apply sharing to it, so the comment saying it pinned the folder was untrue; an "already safe" answer vouched for files nobody had looked at; .NET's rule list leaves out conditional rules, which Windows enforces; a refusal after a rename did not say where the folder had gone; and the answer travelled through a file in the temp folder, which other accounts can write when the audit runs as SYSTEM.
- **The audit stops (`AUDIT NOT PERFORMED`, exit 1, with what to do) when** the folder cannot be renamed because a program is using it, or something keeps taking the name. It never goes on in a folder it could not replace, and writes nothing into it.
- **Found by the third review** (of that rework): the marker was checked by owner alone, and a report an earlier elevated audit left in the open folder is owned by Administrators, so a standard user could rename one to the marker's name. The marker is now made with its own rules (inheritance off; SYSTEM full control, Administrators modify) and holds the id of its folder; a file that inherited its rules is not it, and neither is one given the rules a whole-tree `icacls /T` lock gives every file (a fourth review's point, then measured on a runner: that one command gives every file full control for both, which would otherwise have been the marker's shape). A lock that grants Administrators Modify instead of full control would still produce it; that is the one administrator act left. A folder a standard user locked against administrators refused every audit, and a restart did not clear it: when the folder refuses even administrators, the tool turns on the backup and restore privileges an elevated token already holds (only then, and only for its own short process), so it can open, judge and rename it (CI measures this with a real standard user's folder). And cmd reads a real variable named `ERRORLEVEL` in place of an exit code, so it is cleared on the first line of both bats and again before each guard call.
- **The answer is the tool's exit code** (40 created, 41 already safe, 42 replaced, 43 not elevated, 44 refused), never a file. Any other code is no answer, and no answer is never a pass: that run writes to a folder in the elevated account's own temp folder, never to `C:\SecurityAudit`, and stops once the script-policy probe has shown PowerShell does run the helpers (or with that probe's own explanation when it does not).
- **The note of a rename** is kept inside the new folder until the bat has put it in the report and the ledger, so a run that stops later reports it next time (a `-selftest` run leaves it for a real one). A refusal that comes after a rename names the renamed folder on the console. One case leaves no line: the process being killed between the rename and the note.
- The tool renames and creates `<drive>:\SecurityAudit` only (and the `dz_ci_outdir_*` folders its CI cases make); any other path is refused. On a folder that is already safe it changes one thing: it adds the running account's read rule when that is missing. Standard-user runs (`-noAdmin`) write under the user's own profile and are not touched. A `-readonly` run still replaces an unsafe folder, and its report says that this was its one change outside the output and temp folders. Also fixed on the way: `:fatal_preinit_exit` read run-lock variables that a jump from before the lock block had left to the caller's environment.
- **Not closed:** a standard user who keeps the open folder in use (a command window sitting in it) makes the rename fail; the audit stops and says how to clear it, so this blocks an audit but cannot mislead one. The renamed folder stays readable and writable by every account, as it always was. An account that may read the folder can hold a list file open so the audit cannot read it (the affected check then reports that it did not run). The rules on `C:\` itself are not checked: on a PC where someone has given standard users the right to delete folders at the root, the new folder could be renamed away after the check.
- CI: a new Windows step with a real standard user: created (their write, read, rename and delete all refused) / already safe / safe but missing this account's read rule / open / made by the standard user / a junction or a file in its place / a folder locked by hand with a standard user's file still in it / a marker the standard user planted / an administrator-owned report renamed to the marker's name / a folder locked against administrators / a conditional allow rule / kept in use / a file handle held from before / not elevated; both bats stop on a folder kept in use and write nothing into it, and from a copy without the tool never make `C:\SecurityAudit`. The full-run job starts from an open folder and asserts the rename, the new folder's rules, one report line and one ledger row. `lint.yml` fails on a plain `mkdir` of the folder, a guard placed after anything that writes it, an answer that defaults to a pass, a no-answer path that reaches the folder, and a variable the block reads but the bat never sets, and an answer read from a file instead of the exit code. Self-test: 37 cases.

### Supply-chain lockdown: what a downloaded list can make the audit do, and what can enter the repository
A scan of the whole repository found no malware: 223 tracked files (224 with the new lint), all text; no program, archive or other binary in any of the 3,119 file versions in its history; and, read from the syntax tree of every PowerShell file, nothing under `tools\` that changes a Defender setting, adds an account or installs anything, and no shipped check that runs text as code (one lint builds a scriptblock from this repository's own source). It found one hidden character and four ways in, all closed here.
- **A list line could make the audit connect to another computer.** Section 18d opened every line of `ioc_file_paths.txt`, and `tools\ttp_detect.ps1` every "file path" value, with no check that the path was on this PC. The list is downloaded from this repository on an ordinary run and merged unread. One line naming `\\host\share\x` would have made an elevated audit connect to that host and offer it the signed-in account's credentials, and broken `-readonly`'s "no network connections". **Now** both open a path only on a local drive (fixed, removable or RAM, by the drive table Windows keeps: nothing is opened to find out). Any other path is named in the existing NOT-performed line as "not a path on a local drive, so it was not opened". A drive letter the PC does not have is an answer, as a missing folder already was. A profile folder redirected to a server is refused the same way: on such a PC the list's `%APPDATA%` lines are a WARNING gap on every audit (catalogued in `tests\benign_corpus.txt`), which is the honest reading -- those paths were not checked.
- **cmd expanded a variable a feed named.** `tools\ttp_merge.ps1` pastes a feed value between quotes on a generated batch line. The bat's sanitizer refused quotes, `&`, `|` and their like, and let `%` and `!` through; the bat runs with delayed expansion on. `%CMDCMDLINE:~n,1%` yields whatever character sits at n in the command line that started cmd, a quote or an ampersand included, which ends the quoted value and starts a command in an elevated batch file. **Now** `ttp_merge` decides for itself (printable ASCII, none of 15 characters, the exclamation mark among them, no leading hyphen, and for a file path a drive letter or a Windows variable: any other row writes no block and no list line), and writes `%` as `%%`, which a batch file reads as a literal percent sign. **And the file those lines live in is checked before it is run.** `-updateTTP` only appends to `ttp_generated_checks.bat`, so a line written by an earlier version stayed and ran on every audit. Section 18 now runs the file only when `ttp_merge -VerifyBlocks` finds every line to be one this version writes; otherwise none of it runs, a WARNING names the line and says to run `-resetTTP` then `-updateTTP`. A file of the older "check clear." one-liners used to run with a warning; it no longer runs. `ttp_detect` already expanded `%TEMP%` and its like itself, as text.
- **The download took any line, from any address.** `tools\threat_list_sync.ps1` now merges a downloaded line only when it is plain printable ASCII of at most 400 characters (an escape sequence can redraw a console; a look-alike letter makes an indicator that matches nothing), and names the count it refused. It and `tools\self_update_check.ps1` fetch only an `https://` address, and send a GitHub token only to `raw.githubusercontent.com`. The version check prints the reply only when it is a version number: it used to print whatever came back into the console and the report.
- **The workflows used actions at a tag, with the default token.** `actions/checkout@v4` and `actions/upload-artifact@v4` are now pinned to the commits those tags named on 2026-12-24 (v4.4.0, v4.6.2); every workflow holds `permissions: contents: read`; no checkout leaves its token on disk. CI installed and downloaded nothing before, and that is now a rule.
- **A third review, of the tree that answered the second, found three more ways past the new checks.** A workflow value that opens a quote and does not close it made YAML read one long name where the lint read lines, and a `run: |` among those lines hid the rest of the file (an unpinned action, a write token) from every rule; triggers written as a list under `on:` were read by no rule; and the generated-checks verifier decoded a UTF-16 file as one harmless comment where cmd reads the command on the next line. The lint now refuses an unclosed quote, a key at the left margin that is not one of five, and a list item anywhere but under `branches:` or `paths:`; the verifier judges the file's bytes, refuses a byte-order mark, a NUL and a line longer than 2,000 characters. The download rule sees an option between a program and its verb (`apt-get -y install`, `git -c a=b clone`); more doors are named (`net user /add`, `netsh ... set`, a Defender policy write, `Invoke-Command -ComputerName`, `msiexec` with an address, `ExpandString`); a new batch file must be on a list. **Not fixed here:** `C:\SecurityAudit` gets no access rule of its own, so by Windows' default a standard user of the PC can write there, and the elevated audit reads its lists and calls its generated checks from there. Recorded in `docs\design\backlog.md`; it needs measuring on Windows first.
- **A hidden character was already in the tree:** a byte-order mark inside `CLAUDE.md`, where the text meant to show the escape `\uFEFF`. Harmless there; it is the class that makes source read one way and run another.
- **`tools\lint_repo_integrity.ps1` keeps all of it closed** (`-SelfTest`: 84 cases; `lint.yml`). Every tracked file is one of seven text kinds; none holds binary content, text that is not UTF-8, a hidden or control character, or a carriage return with no line feed; no symbolic link or submodule; a `.yml` only as a workflow; a `.json` only if named (an editor's tasks file or an assistant's hooks file runs what it says); `.gitattributes` says `-text` and nothing else. A workflow is held to a line grammar: outside a `run: |` script body every line is `key: value` with a plain key from a list of 26, a plain list item, or a comment, so a quoted or escaped key, a flow map, an anchor or a value carried onto the next line is a defect, never a pass. On top of that: only the triggers push, pull_request and workflow_dispatch; only `actions/checkout` and `actions/upload-artifact`, at a full commit id; only the two top-level lines `permissions:` / `contents: read`; only `${{ github.ref }}`, on a concurrency group line; `persist-credentials: false` directly under each checkout's `with:`; no container, service, `env`, secrets or matrix until its key is listed; and no install or download in any line, a commented one included (that last part is a list of known ways to fetch, and says so). A PowerShell file that calls the network, the name service, or a way of running text as code must be on a list in that lint (five tools reach the network: the version check, the list update and three VirusTotal lookups; `dns_probe` resolves names). A list entry nothing uses fails too, so the lists cannot grow stale. **What it is:** a way to make an addition visible in review. It reads direct calls from the syntax tree; a call through a variable (`& $x`) is not seen, and the two batch files are covered for downloads by `lint_readonly`, not by this lint.
- Two independent reviews shaped this. The first walked through the workflow rules eleven ways (a flow map, a quoted key, a job-level block, an expression in a comment) and found `Resolve-DnsName` in a tool the door list did not name. The fix allowed one form of each thing, and the second review wrote the key with an escape (`"u\x73es"`) and as a `? key`, which a rule that looks for the WORD never sees. Hence the grammar: a line the check cannot read fails. Each bypass is a self-test case.
- CI: the staging-path step plants a list naming this runner's own admin share (a file that exists, so "opened" would read as a match) and requires a named gap and no match; the generated-checks step sets a variable holding a quote and a command, names it in a feed row, and requires that no command ran; the helpers step requires a plain-http address to be refused by both download tools.
- **Not closed, and not closable from inside the repository:** `main` has no branch protection, so anyone holding a credential that can push can change it directly; and nothing a person downloads is signed. See the pull request for the settings an owner sets.

### CI: the Defender passive-mode experiment, on a runner image that already sets the value
- **What was wrong.** From 2026-12-22 18:07 every run of the Windows PowerShell 5.1 helpers job failed in the `ForceDefenderPassiveMode` experiment, on main as well as on pull requests: the `windows-latest` image now ships the value already set to 1, Defender stopped during the step, and the step blamed that on its own write -- a write of 1 over 1, which changes nothing. Every step after it in that job was skipped, so the services step and the crashing-service probe (and the machine-variable NUL readings added in #338) had not run since.
- **Now** when the image already holds the value at 1, the step reads Defender's state again with no write of its own, prints it as MEASURED, and declares a `[ SKIP ]` with that reason. Where its write is a real change, the experiment and its side-effect guard run as before.

### A NUL inside a machine environment variable, said
- **What was wrong.** Since the last change the services judgement filled a machine environment variable in only up to its first NUL, but said nothing about text hidden after one. Every other stored value that hides text after a NUL is at least a WARNING that shows it. And the `SystemRoot` value under `Windows NT\CurrentVersion` was still read whole, so an extra trailing NUL there read as a second Windows folder: a false "NOT performed in full" gap.
- **Now** every machine value the judgement reads (`Session Manager\Environment`, the Program Files and ProgramData values Windows fills its own variables from, and `SystemRoot`) is read up to its first NUL. One that hides text after it is a WARNING, said once per value in Section 7 and raised as its own ledger row (`Machine environment value hides text after a NUL`, marker `dz_cmdline_svc_env.txt`), never as a service: `[WARNING] Machine environment value 'X' (key) holds a NUL character, where Windows stops reading it: the N character(s) of text after it are hidden ... (hidden). What a service's line is filled in with: ...`. For a Windows-folder value the line says instead that the audit takes that folder from the one Windows booted, and for a value left out because two sources disagree, that it was left out. A value that only ends in NULs says nothing.
- **Measured** (CI, the crashing-service probe): a machine variable `dz-head` + NUL + `dz-tail`, set after boot, read two ways. Service E is cmd.exe as a service's program, saving the environment the service manager gave it; the second reading is `CreateEnvironmentBlock`, the Win32 call that builds an environment from the registry. Each that holds the variable must hold `dz-head`, and `dz-tail` must appear in neither, not even as an entry of its own. First run 2026-12-23 (in #339, once the job stopped failing earlier): both readings gave `dz-head` and nothing else, and a service's own process was given an environment built fresh (it held a variable set after boot, unlike a failure command); the probe pins all three. **Not measured:** the service manager's own environment, which a service's ImagePath is filled in from, is built at boot, and a runner cannot be rebooted mid-job.
- CI: the services step plants the variable with hidden text (said once, WARNING) and one that only ends in NULs (silent). Self-test: 6 cases; two weakened copies (N14, N15) each fail it. An independent review of the first draft found the ledger row naming a service, a CI gate that could pass on the tail becoming its own entry, and wording untrue for the Windows-folder values; all fixed.

### A NUL inside a stored command line, graded as Windows reads it
- **What was wrong.** A registry string read by a Win32 program is a C string: it ends at its first NUL, whatever length the value says it has. .NET hands the whole value back. So `C:\Users\Public\x.exe` + NUL + `C:\Windows\System32\ie4uinit.exe -UserConfig` runs x.exe, while a tool that prints the value whole shows Windows' own line. The shared judgement read every control character the same way, as `[WARNING] ... holds a line break or another control character -- not parsed`: a staging program hidden behind a NUL read WARNING where the same program alone reads CRITICAL. Found by the review of the failure-command PR.
- **Now** every source graded by the shared judgement (Active Setup, Run and RunOnce, a service's ImagePath, its failure command), and the ServiceDll grade beside it, cut the value at its first NUL. What comes before the NUL is graded in full, because that is what runs. Text hidden after it makes the line at least a WARNING that says so and shows the hidden text, cut at 160 characters: `... holds a NUL character, where Windows stops reading it: the N character(s) of text after it are hidden from Windows and shown by tools that print the value whole (...). What Windows reads: ...`. A value that BEGINS with a NUL reads as empty to Windows; what it hides is a WARNING. For a service the cut comes first, before every check of the program path (its `%` checks, the svchost and lsass host tests), so nothing hidden after a NUL can lower or skip what runs; two ServiceDlls are compared up to their NULs, and two whose only difference is text hidden after a NUL are both read and said; a machine variable holding a NUL is filled in only up to it (Win32's reading; what it hides is not yet said, and the service manager's reading is not yet measured -- a backlog row). A line with text hidden after a NUL is never deferred on a standard-user token.
- **A value that only ends in NULs hides nothing.** Some installers write the terminator twice. Such a value is graded as its text alone, and so is one whose NULs have between them only characters that show as nothing (spaces, line breaks, other control characters). That was a WARNING before, on a clean machine. A value of only NULs is `[INFO]`: Windows reads it as empty.
- **Measured** (CI, the crashing-service probe): a failure command with a NUL inside runs the command before it (nothing after a NUL can run either way: CreateProcess takes a C string), and an ImagePath with a NUL inside starts the program before it. Windows PowerShell 5.1 reads a REG_SZ with a NUL inside back whole. The Run, Active Setup and services steps plant a staging program before a NUL (CRITICAL, hidden text named) and Windows' own program with one extra NUL (`[OK]`); the services step also sets a machine variable holding a NUL and plants cmd.exe through it, told to run a staging program (CRITICAL). For Run and Active Setup, where the reader is Explorer at sign-in, the C-string reading is Win32's, not measured here.
- Self-test: 26 cases; thirteen weakened copies of the rules (N01-N13) each fail it. An independent review of the first draft found the service pre-checks, the lsass test and the machine variables reading past the NUL; the review of the fixes found a second ServiceDll with hidden text reading `[OK]`, a new case overwriting an older one's result, and benign CI plants that .NET would have handed over with no NUL (it drops one trailing NUL on read, so they now carry two and assert one survives). All fixed and pinned.

### Service failure commands (FailureCommand), graded
- **What was wrong.** A service's recovery actions can say "run a program" when the service fails, and the program is the service's `FailureCommand`, which Microsoft documents as started through CreateProcess "under the same account as the service" -- for most services, SYSTEM. Nothing read it: an attacker who can write a service key could leave a command there that runs as SYSTEM at the service's next crash, and every audit said nothing (ATT&CK lists FailureCommand under T1574.011, Services Registry Permissions Weakness; the lines are tagged T1543.003, the tag every other line of this check carries, because what is found is a service entry that runs a program).
- **Now** `-Part Service` reads every service key's `FailureActions` and `FailureCommand` -- drivers, per-user instances and keys with no type included, whose own lines are left elsewhere -- and grades the command with the same judgement as what the service runs (what runs AND what it is handed, default-deny), on its own line: `Service '<name>' failure command ...`.
  - **Run by a failure action** (a "run a program" action; one of a kind Windows does not document, or failure actions that could not be read, count as maybe-run and say so): graded in full, CRITICAL kept. Kind 4 counts as runs-nothing only on the Task Scheduler's own key, where it was measured; a value whose actions cannot be decoded (too short, a count it does not hold, a read that failed) is named and counts as maybe-run.
  - **Run by none** (the owner's rule): Windows' own measured texts are `[OK]`; anything the judgement would raise is a WARNING that says no failure action runs it today (someone wrote it there); the rest is `[INFO]`, listed.
  - **A `%variable%`** is read by hand (a WARNING that says so). Microsoft does not document whether the service manager fills one in; the CI step below MEASURED that it does not (`%SystemRoot%\System32\cmd.exe ...` failed with event 7032, file not found, while the full path ran), and that the command runs as SYSTEM with the service manager's environment from boot. A variable as the program therefore runs nothing, but `cmd /c %X%\y.exe` does, through cmd. It is ALSO graded as the machine's variables would fill it in, and the higher of the two stands, so `%PUBLIC%\x.exe` run by a failure action is CRITICAL, never capped by the variable. What the machine cannot fill in (the services snap-in's own `%1%` fail count, a lone `%`, an undefined name) is left unfilled and the rest is still graded -- never filled in from the auditing account's own variables, which Windows does not give a service. A value that could not be read at all is named as such, with the reason. A CI step now measures the service manager on a throwaway service (below).
- **Measured first** (runner-facts, Windows Server 2025, checked against `sc.exe qfailure`): 221 services have failure actions, 3 a command -- KPSSVC and WEPHOSTSVC hold the text `not used`, MSiSCSI `customScript.cmd` -- and none has a "run a program" action. The actions are at byte 20 of the value whatever its offset field says (four services' says 0x700F31F9); Task Scheduler's own first action is of kind 4, which Microsoft's list does not hold and which runs no command.
- CI: the runner's three are `[OK]`; real `FailureActions` values of each measured shape are planted with Windows' texts (`[OK]`), a run-a-program action with a program in `C:\Users\Public` (CRITICAL) and with an unsigned one (raised), the same staging command run by no action (WARNING, said), Windows' text under a value too short to read, under a count the value does not hold and under kind 4 off Schedule (each raised, said), Schedule's own shape with a staging command (the unarmed WARNING), a kind too large for an `[int]` (read, CRITICAL), and a driver key's failure command (graded). A new step measures the service manager itself: a compiled throwaway service that crashes three seconds after it starts, two run-a-program actions (`%SystemRoot%\...\cmd.exe` and the full path), and the environment each command was given. Self-test: 38 cases; seventeen weakened copies of the rules each fail it. Its first run (Windows Server 2025): the `%SystemRoot%` command was not run (event 7032, file not found) while the full path ran, as SYSTEM, without a machine variable set after boot; the step now pins all three, so a Windows that behaves otherwise fails CI instead of leaving the line's wording wrong.

### MSIX signature files: the certificate chain, checked offline
- **What was wrong.** A Store- or System-signed package's block map was checked against its signature file. That covered the signature over its content and the signer's name against the package's publisher, but not the signer certificate's chain. Anyone can make a certificate naming a publisher, so an administrator-level attacker who re-signed a package's block map that way had a program dropped into the package's folder read `[INFO]` as a signed vendor (THREAT_MODEL "Not closed (2)").
- **Now** the signer's chain is built by Windows' own engine, in a PRIVATE engine (`CertCreateCertificateChainEngine`) whose only trusted roots are Microsoft Root Certificate Authority 2010 and 2011, read from the machine's store by thumbprint. An administrator -- the attacker this check is for -- can add a root to the machine store, so the machine's own root list vouches for nothing here. The code-signing usage is requested (Windows' usage check, which counts a certificate with no usage list as valid for every use; the chain must still end at a pinned root). Built to stay off the network: engine and call are cache-only, with no fetching of missing issuers, no download of the root list and no revocation check -- `-readonly` promises no network connection -- and with an exclusive root store no root list is consulted at all. That follows from the documented flags; the wire itself was not measured.
- **An expired signer is never accepted as such.** An RFC 3161 timestamp is VERIFIED: its own signature, its signer chained to the same pinned roots as a time-stamping authority, and its imprint the hash of the package's signature value (read from the DER by `DzChain.SignerSignature`; the self-test cross-checks it against .NET's own `SignerInfo.GetSignature()` under PowerShell 7 -- Windows PowerShell 5.1's .NET has no such reading -- and the runner's 50 imprints all matched). The signer's chain is then built as at the timestamp's time. A timestamp attribute is not covered by the signature, so its mere presence proves nothing (the first draft accepted it; a review caught it).
- **A promise about an engine is checked, not taken:** the chain must be seen to END at a pinned thumbprint, and not by peer trust (a certificate in TrustedPeople is how a sideloaded package is trusted; that trust is switched off and its status bit refused). CI's positive control shows the engine trusting a throwaway certificate given as its only root, and refusing it under the pinned roots -- so the exclusive root store is what decides.
- Anything else -- a root not pinned, a wrong usage, a partial chain, an unverifiable timestamp on an expired signer -- and the program reads as not signed by its package ("whose signature file's certificate does not chain, offline, to a root this machine trusts", with the engine's status), a WARNING.
- **Measured first, twice** (runner-facts, running the audit's own functions): all 50 installed packages with a signature file (37 System, 11 Store, 2 Developer) chain to Microsoft Root CA 2010 (34) or 2011 (16); 44 of the 50 signers have expired; every timestamp verifies, and every chain is clean (status 0x0) as at its timestamp's time. A check takes a few milliseconds after a one-off compile.
- CI: the services step checks a real package's chain, and refuses a signature made by an in-memory self-signed certificate that names Microsoft's publisher. Self-test: the status rule and the two DER readers (a hand-built TSTInfo, a CMS signature value), with weakened copies of the rule.

### Services through the shared judgement (Section 7, `-Part Service`)
- **What was wrong.** `service_signature_check` judged only who signed a service's program. A Microsoft-signed program was clean whatever it was handed: `cmd.exe /c <payload>`, `rundll32 x.dll,Entry`, `powershell -enc ...` or `mshta <url>` registered as a service read clean. A service hosted in `svchost.exe` was graded as svchost, never by the ServiceDll it loads. And the path the registry named was opened whatever it was, so a network path made the elevated audit connect to it.
- **Now** `tools\boot_activesetup_check.ps1 -Part Service` grades every Win32 service's ImagePath with the judgement the Run keys and Startup folders use: what runs AND what it is handed, default-deny. The retrospective's ten hostile lines are all raised.
  - `[OK]` only for a line measured on a clean Windows (runner-facts, 2026-12-20). Another vendor's signed program is `[INFO]`, listed and not cleared, only when handed nothing but plain switches. A program in a staging folder is CRITICAL; unsigned, unreadable, or handed anything else is a WARNING; a network path is named and never opened.
  - **The hosts.** A service that runs inside `svchost.exe` is graded by the DLL svchost loads; so is one inside `lsass.exe` (measured: EFS, KeyIso, LocalKdc, Netlogon and VaultSvc run there by ServiceDll). `[OK]` only for one of the 194 measured Windows service DLLs, at its place, signed "Microsoft Windows", built under its name (15 are built under another name than their file's, so the rows are exact). The ServiceDll is read under Parameters, then on the key itself (DoSvc keeps it there). A svchost group Windows does not define, a group that does not list the service, or svchost handed any other argument is named.
  - **Whose variables.** A service is started with the machine's environment, so `%variables%` are filled in from it (Session Manager\Environment, the Program Files, ProgramData and Public folders from where Windows keeps them, and the Windows folder from Windows itself -- `GetWindowsDirectory`, never the registry's rewritable SystemRoot value, whose disagreement is raised), never from the auditing account's, whose own variables override the machine's -- a review found `%FOO%\spoolsv.exe` read `[OK]` for a System32 file while Windows would start one in ProgramData. A variable the machine does not define, a name two sources disagree on, a `%` left once the machine's variables are filled in, or more than 64 variables is named.
  - **The DLL a host loads** is graded whenever the program is svchost.exe or lsass.exe, whatever the line's form; a ServiceDll under Parameters and a different one on the service key are both named and both graded (a staging DLL in either keeps its CRITICAL). When a host's own line and its DLL are both raised, both are said under the worse severity. A program named without its folder is looked for on the machine's search path, not the auditing account's.
  - **NT-form paths** (`\SystemRoot\...`, `\??\...`) are how drivers are named; for a Win32 service what the service manager starts is not measured, and `C:\SystemRoot` is a folder a standard user can create, so the line is named, never rewritten into the Windows folder.
  - **svchost.exe itself** must be Windows' own (signed "Microsoft Windows", built as svchost.exe); otherwise no service is graded by the DLL it would load.
  - **A Windows program not on the table** (the runner is a Server; a PC runs services it lacks) is `[INFO]`, listed, when signed "Microsoft Windows", built under its own name, directly in System32 or SysWOW64, not a host or a launcher (conhost, userinit, fodhelper, wsl, Windows' own core processes and others start something else with no argument at all), handed nothing at all (a switch alone can be the harm: `auditpol /clear`, `reagentc /disable`), and only while every folder on the machine's search path is an administrator's -- under the Windows folder or Program Files; a folder directly under `C:\` is not, since Windows lets any signed-in user change one created there, and a search path that could not be read is not safe either (a program that loads a DLL from the search path would load one a standard user placed; the report says which folder when one is not) -- the owner's rule until a real PC's Section 7 is pinned. A copy in another folder under Windows is the moved file it would be anywhere else. A Windows service DLL under System32 or SysWOW64 (an ARM64 PC's spool\drivers\arm64 included) is listed the same way; anywhere else it is a Windows file moved.
  - Drivers are left to the driver audit (Section 18) and counted, as are keys holding no service, and a per-user instance only when it runs its template's line, carries no DLL of its own, has Windows' hex logon-session suffix, and its template is a real per-user template (graded itself). An instance carrying a DLL is graded, checked against its group under its template's name. A Type stored as anything but a number is named.
  - **Carried over from the old check:** an MSIX package's own signature for a program inside `%ProgramFiles%\WindowsApps` (Store/System is a signed vendor -- and only for a file the package's own block map lists with every block's SHA-256 matching, the block map itself being the one the package's signature file vouches for (checked offline: the signature over its content, the AXBM digest in the package's own hash algorithm, the signer against the package's publisher compared as names; both files go through the door first -- and, since the entry above, the signer certificate's chain, built offline), since a package's signature says nothing about a file put in its folder afterwards; Developer, Enterprise, None and an unlisted package are named; on a standard-user token a package only an administrator can look up is a counted deferral -- but only for the program handed nothing but plain switches). A certificate past its end with no timestamp counts as unsigned.
  - **Not carried over, on purpose:** asking a certificate's issuer whether it is revoked. That is a network connection, which `-readonly` promises this audit never makes; a certificate Windows itself distrusts already fails its signature check.
  - A service key or the svchost group list that could not be read is a raised gap on an administrator's token; a service key refused to a standard-user token is a counted deferral.
- **Measured on the runner, in a dry run of the judgement:** 264 services graded -- 243 `[OK]`, 17 `[INFO]`, 5 raised. The five are the runner image's own third-party software (Apache, MongoDB and nssm's nginx unsigned, dockerd unsigned in System32, PostgreSQL handed a value), and CI pins exactly that set: a Windows service raised there is a false positive.
- **Not yet:** rows from a real PC's Section 7. The runner is a Server image, so a Windows-client service it lacks reads `[INFO]` listed, not `[OK]`, until they are pinned.
- `service_signature_check.ps1` is retired; its CI steps, corpus proofs and done-marker lint entry moved to the new part. CI: a new Windows step (`.github/ci/service_states.ps1`) grades the runner's services by a 64-bit and a 32-bit PowerShell, plants every case above in throwaway keys read through a CI-only hook (no service is created), and a denied key and a missing group list.

### 18k: what #331's Windows run measured, acted on
- **A by-ID open that follows reparse points follows a symbolic link to a share** (measured: 21 s, then error 53, against a 21 s control). 18k follows a reparse point only for a file whose handle shows a storage one (deduplication, a cloud file kept here), and the gap before that open was declared. It is now held shut, as far as a share mode can.
  - The file is opened again, not following, sharing READ only. While that handle is held, nobody can open the file to WRITE it (measured on #332's run: a write open is refused), and a writer already holding it makes the hold fail ("in use": tried again, then named). A rename WAS allowed on build 26100 (cause not established); it changes neither the file's ID nor its data, and every open here is by ID, so the hold's guarantee is the content, not the name. A delete is measured on its own file (the first run measured it after a rename, which proved nothing).
  - Only then is it opened following its reparse point. The second handle must be the same file on the same volume, as before.
  - After the hash, the held handle must still show the reparse point that was checked; otherwise the hash is not used and the file is named as changed.
  - A plain file keeps full sharing, so a file another process is writing, letting others read, is still hashed.
  - **Not closed, and said:** a reparse point set through a handle holding only FILE_WRITE_ATTRIBUTES, which no share mode stops. Making a FILE a symbolic link also needs symlink rights. CI measures what the hold refuses and what it allows (a write open, a rename, a delete, each on its own held file) and asserts the write refusal. Also unexercised: the hold has never run against a real deduplication or cloud filter (the runner has neither). If such a filter's own reopen clashed with the held handle, each such file would become an "in use" gap: loud, never silent. A field run on a OneDrive PC would show it.
- **A CompactOS file is read through its first handle** (measured: no reparse point in the listing or on the handle, and its real hash matched). Its reopen path is a declared SKIP on the runner.
- **Pending deletion, as measured on build 26100:** the file opened, and its folder no longer listed it (POSIX delete semantics). The "access denied" answer the retry was written for is Microsoft's documentation of the older semantics. The retry stays, harmless, and the comments and case names now say which is which.
- **The dump search's short-name plant** sets the 8.3 name through a handle (`SetFileShortNameW` on the dot-ended folder opened with a `\\?\` path, under SeRestorePrivilege). Two earlier attempts stayed a SKIP, each measured: .NET's `Directory.Move` refused the `\\?\` destination, and `cmd move` renamed the folder but dropped its short name. A declared SKIP stays if this one fails too.
- **Self-test: 73 case lines** (70 before). Each of 47 weakened copies fails it.

### 18k walks by file ID: a swap after the listing leads nowhere
- **What was wrong.** Every open the file-hash IOC check (Section 18k, `tools\ioc_hash_check.ps1`) made was by path: the listing of each folder, each reparse-tag read, each hash read, and the "still there?" probe. A path open walks every folder above the item and follows a link.
  - A subfolder or file swapped for a link to `\\host\share` after its listing made the elevated audit connect to that host, offer it the auditor's credentials, and break `-readonly`'s "no network connections".
  - A lock held on what 18k opened told the attacker when to swap.
  - #330's review named it; the dump search had been fixed with a re-check scheme that narrows the race. The owner chose to close it here instead (2026-12-19).
- **The walk by file ID.**
  - Each priority folder (TEMP, Downloads, `%LOCALAPPDATA%\Temp`, `C:\Windows\Temp`, and the drivers folder's own files) is walked from its drive root first, by `Get-FolderRefusal`, pinned byte-identical from the dump search: it must be on a drive of this machine, with no link on the way that does not lead to such a path and no name read two ways.
  - Then the folder is opened once and LISTED THROUGH ITS HANDLE (`GetFileInformationByHandleEx`, FileIdExtdDirectoryInfo: each entry's attributes, reparse tag and 128-bit file ID come with its name).
  - Every subfolder and file is OPENED BY THAT ID (`OpenFileById`, never following a reparse point). No path below the root is looked up again.
  - What was opened is checked on its HANDLE. A folder or file that is a link now, a reparse point this check does not open, or not the kind of item it was listed as is named as changed (a raised gap), and is never listed or read.
  - The compiled `DozeSec.IdWalk` is the one door to the disk. The self-test reads its own syntax tree to prove the walk, the hashing and their judgements have no other. It checks allow-lists of commands, .NET types, method calls and `$script:`-qualified variables. A door is reached only through its parameter, which has no default and is never reassigned (a foreach variable included), and no variable named like a live door appears inside the walk. Not yet flagged: an unqualified name a pure function would reach through PowerShell's dynamic scoping (backlog). The helpers the walk trusts are held to the same lists. The reader takes its hash algorithm from PowerShell, so it compiles with Windows PowerShell 5.1's default references.
- **Names no longer hide anything.** A folder named with a trailing dot, a trailing no-break space or a device name (`stash.`, `NUL`) is entered and its files hashed, where it used to be a gap at best. CI plants a known-bad file inside each and requires the CRITICAL match.
- **"Gone" is asked of the folder that listed the item**, through its handle (or the parent opened by its ID), and never decided from an error's wording. A first "access denied" is tried once more, because Windows answers that for an item pending deletion. A file is retried out of the hashing's budget. A folder is retried only in this account's own folders, where its refusal would be a gap, and out of the walk's own budget, so system folders that deny administrators cannot starve the hashing.
- **Each file is hashed once, by volume and file ID**, so TEMP and its 8.3 form or a hard link count once. The drivers folder's `-Filter *.sys` also matched a file whose 8.3 short name ends in `.SYS`; extensions are now compared exactly.
- **A refused priority folder is a deferral only when it was a DENIAL** outside this account's own folders, on a standard-user token. A link to a share is a gap on any token.
- **This account's own folders count under their walked form too.** A profile that a junction relocates to `D:\` is walked under `D:\`. A refusal in that TEMP is a gap, never "another account's" context.
- **A FAT or exFAT priority folder** cannot be listed by file ID, and the gap line says so.
- **Without its compiler the check is NOT performed**, says so and raises its gap. Opening by path follows links, so there is no safe fallback. CI takes that path with `-NoReaderTest`.
- **Declared, not closed:**
  - the root's own path is opened once after its walk;
  - a CompactOS, deduplicated or local cloud file is read by a second open that follows its reparse point, and that open must reach the same file (by ID). The tag can change between the two opens. CI measures whether a by-ID open that follows reparse points follows a symbolic link to a share at all;
  - a FAT or exFAT priority folder is a gap.
- **CI** (`.github\ci\ioc_hash_states.ps1`, `.github\ci\lib\ioc_hash_byid_facts.ps1`). Before asserting, it prints:
  - the listing by handle;
  - a file's listed ID against its handle's;
  - what OpenFileById answers for a deleted file and for one pending deletion;
  - whether a by-ID open that follows reparse points follows a symbolic link to `\\192.0.2.5` (timed);
  - a control.

  It then requires:
  - a CompactOS file's real hash on the list to match, so its data, not its stub, was read;
  - the known-bad files inside the dot-ended, no-break-space and `NUL` folders to match;
  - a symbolic link to `\\192.0.2.4` to be named as not followed, with the walk faster than one failed connection attempt;
  - a run with the reader withheld to say NOT performed.
- **The dump search's short-name plant now runs.** #330's run measured that `fsutil file setshortname` cannot set a short name on a dot-ended folder (error 2). The short name is now set on a plain folder, which is then renamed to the dot-ended name through `\\?\`, and the step measures whether the short name survives; it stays a declared SKIP if not.
- **The independent review of this change** found two blockers before any push, both fixed:
  - the reader used a class Windows PowerShell 5.1's compiler is documented not to reference by default, so 18k would likely have been NOT performed on every machine;
  - "whose folder is it" compared walked paths against folders as written.

  It also found:
  - the rewrite had dropped the line that writes the standard-user deferral marker the bats count. It is back, and the lint step now fails without it;
  - a folder pending deletion was named rather than tried again;
  - the syntax-tree proof was a deny-list for types and did not look at method calls or at the helpers it trusted.
  Its re-review found the folder retry drawing on the hashing's budget, and three more ways around the syntax-tree proof (a live door passed as an argument, a door reassigned by `foreach`, a door given a default). All are fixed.
- **Self-test: 70 case lines on Linux**, plus the real-disk cases on Windows. Each of 42 weakened copies of the new rules fails it, the syntax-tree proof included (checked by hand, as for the dump search).
- **Not changed here, and named in the backlog:**
  - the 500-file cap;
  - a candidate is chosen by its listed write time and size, both of which its writer controls;
  - opening by ID fixes WHICH file is read, not what it holds when the read starts;
  - Add-Type compiles through a DLL written to `%TEMP%`, in every tool that uses it.

### Dump search: a folder Windows lists is never "gone" until its folder says so; a dump folder is opened only on a path walked to a local disk
- **#328 was merged with its last commit (c83a4be) unreviewed.** Two independent reviews of it, after the merge, found:
  - **A blocker c83a4be introduced:** it counted every "not found" from a subfolder's listing as churn. On Windows PowerShell 5.1, `Get-ChildItem -LiteralPath` answers "not found" for a folder that exists under a device name (`NUL`, `CON`, `COM1`, `nul.640` ...), which its parent lists. A dump hidden inside was skipped under an `[OK]` saying the folders inside had been searched. The commit before raised a gap there. That is CLAUDE.md's "a walk has three ways to read clean without looking", point 1, broken in the fix for it. This was read from PowerShell's source; this PR's CI prints what 5.1 actually answers.
  - **c83a4be treated bit 0x40000 as "data not on this disk" on any item,** and the offline bits did the same. On an item that is not a reparse point those bits recall nothing, and anyone can set them (`attrib +O`, extended attributes). Such an item turned a CRITICAL dump into a WARNING gap.
  - **None of c83a4be's new rules had a self-test:** the search was not a function.
  - **Older:** a dump folder taken from the registry (`LocalDumpFolder`, `DumpFolder`; anyone with that key chooses it) was opened whatever it was. A `\\host\share` there made the elevated audit connect to that host and offer it the auditor's credentials, which also broke `-readonly`'s "no network connections". A trailing space or no-break space was trimmed off the folder's name, so the decoy without it was searched. And a REG_EXPAND_SZ value was expanded in the auditor's environment, not SYSTEM's, where LSASS writes.
- **The re-review of the first round of fixes** found its new folder check could be walked around three ways, each ending in a network connection:
  - a folder on the path that did not answer was let through;
  - a device name on the path was not refused (asked for by name, `C:\x\NUL` is the device, so a link at that name was followed by the next step);
  - a `/` brought in by a `%VAR%` was never split.

  It also found that the DEFAULT dump folders were never checked: any user can create `C:\Windows\Temp\Silent Process Exit`, and as a link to a share it would be followed.
- **The review of the second round** found two blockers:
  - the default folders' shortcut still connected on a standard-user token. A folder on a default path that did not answer passed the rest of the path. A standard user cannot list `C:\Windows\Temp`, so a link planted there with its attributes denied would have been followed;
  - the CI step's own junction was named like the program's dump subfolder, which the new rule raises.

  It also found that 18k's fallback name walk dropped a device-named folder with an extension, and that a volume mounted on a folder (a profile disk: FSLogix, remote-desktop profile disks) would raise false gaps.
- **The review of the third round** found that both of its additions made things worse, so both were taken out again:
  - **Following a volume mounted on a folder.** Windows PowerShell's `.Target` reads a relative link exactly like a volume, so a relative link named `Volume{...}\x` was approved while Windows resolved it beside the link, to a share. A volume target is now refused, a declared gap on a profile-disk machine. The proper fix (reading the link's reparse data) is in the backlog.
  - **A guard for listings that answer with items outside the folder.** .NET names the items of a folder given by its 8.3 short name (TEMP on the CI runner, and on many PCs) by their long names, so every such folder became a gap. It guarded only against a device answering for a name, and device names are never asked for by name now.

  All the other findings are fixed below.
- **The search is now `Find-DumpFiles`, pure, with its listers injected:**
  - "not found" is churn only when the folder, listed again, no longer holds the name (compared by character code, without case). Still listed: a raised gap;
  - a device-named entry is never asked for by name: a folder so named is a gap, and a dump-named file is an unread dump;
  - the program's name is matched literally (`[` `]` are not wildcards).
- **What is opened is decided by `Get-OpenKind`,** pinned in both tools. Only a reparse point can keep its data off this disk, so an ordinary file or folder is opened whatever its offline or extended-attribute bits say.
- **Links inside a dump folder:**
  - a folder link is named in `[INFO]` with where it points, and the all-clear counts it. Windows writes a dump into the folder it is set to, and a broad dump folder holds Windows' own compatibility junctions;
  - a folder link named like this program's dump subfolder, any other reparse point, and a folder whose data is not on this disk are raised gaps;
  - a dump-named file that is not opened (a link, a cloud placeholder, a hiding or device name) is still CRITICAL. The line says why it was not opened and, for a link, where it points. "Its first bytes could not be read" is kept for a read that was tried and failed.
- **`Get-FolderRefusal` (pure)** walks every dump folder from the drive root, configured or default, BEFORE anything is opened:
  - it must be on a drive of this machine (fixed, removable, disc or RAM: none of them can make the audit connect anywhere);
  - no name on the path may end in a character .NET drops, be a device name, or be `.` / `..`;
  - a link on the path is followed only by walking its target, which must be written with a drive letter and pass the same test (at most 8 links). A junction relocating a profile to `D:\` is fine. A link to `\\host\share`, a relative link and a volume mounted on a folder are refused, and the line says where the link leads;
  - not closed, and said in the tool: a folder turned into a link between this walk and the listing that follows it (narrowed later: the dump folder is asked again just before its listing, so a blind swap in that moment remains, as does a swap of a folder above the dump folder, which nothing asks again);
  - a folder on the path that does not answer refuses the whole path, default or registry-named. A denial is a deferral on a standard-user token outside the profile, which is what that token's run already showed for the system profile's folders;
  - a refusal is a raised gap (or a deferral, for a denial), except that the every-program WER folder refused for any other reason (a share a policy set, say) is named in `[INFO]`: it is a general setting this check does not grade.
- **`Get-ConfiguredFolders` (pure):**
  - the value is read as stored (`DoNotExpandEnvironmentNames`);
  - `%TEMP%`, `%LOCALAPPDATA%`, `%APPDATA%` and `%USERPROFILE%` are searched both as this account's and as SYSTEM's;
  - nothing is trimmed;
  - a `/` is read as a separator after expansion.
- **18k, the same classes:**
  - a device-named folder, and a device-named file of a hashed kind, is named as not opened and never asked for by name. In the fallback walk, which knows only names, every device name is named;
  - a file or folder with offline bits but no reparse point is hashed or entered. `attrib +O` on a known-bad file had turned its CRITICAL hash hit into a gap.

  Self-test: 64 cases (61).
- **The review of the fourth round** found two more holes:
  - **A list-then-open race a standard user can win** (Developer Mode). The search listed a folder, then later listed each subfolder and read each header by name, and both follow a link. A held lock on something the search opens (a junction's target read, a header read) tells the attacker when to swap the next item for a link to a share. The header read had had this shape since before c83a4be.
  - **An 8.3 short name in a registry-set path.** The name checks saw `DUMPS~1`, while the search reached `dumps.` (a decoy without the dot was searched) or `nul.abcd` (a device name).

  Fixed in the round after it:
  - every step of a dump folder's path is also checked under the name the disk stores (`FindFirstFileW`), and the walk goes on under it (made to work for the `~` form in the round after: see below);
  - the search lists the path that was WALKED, a link on it replaced by its checked target, so it reaches nothing the walk did not see;
  - each subfolder is re-checked by its attributes alone just before it is listed. An open for attributes alone breaks no lock, so it gives no signal to wait on (it does walk the whole path, which is why the folders above are asked first, below), and a subfolder that has become a link is a gap;
  - a header is read through `CreateFileW` with `FILE_FLAG_OPEN_REPARSE_POINT`, and a handle that turns out to be a link is not read (a dump that was not opened, saying so). A folder in the file's place fails to open and reads "its first bytes could not be read", still CRITICAL;
  - a link's target is read only after every listing and read is done.

  Declared, not closed: a swap made blind in the moment between a check and an open, a swap of a folder above the dump folder itself, and 18k's walk, which lists and hashes the same way (backlog, its own PR). Also in that round:
  - Removable, CDRom and Ram drives are walked like a fixed one, since they cannot make the audit connect anywhere, so a TEMP on a USB stick raises no gap. A network drive and one whose type Windows will not say are refused;
  - where a refusal goes is decided by a pure function (`Get-RefusalRoute`), with a case;
  - default folders read `/` as `\`;
  - new cases for the link cap's boundary and `%TMP%`.
- **The review of the fifth round** found it short in two places:
  - **The short-name check never ran for the usual `~` form.** .NET expands `DZCISN~1` in an ordinary path and then drops the trailing dot of `dz_ci_sn.`, so the first attribute query answered "not found" before the name on disk was read, and the folder was reported as absent. The walk's queries, the re-checks, the name reads and the header reads now go through `\\?\`: .NET still expands a `~` name there, but keeps the trailing dot, so the real name reaches the name check. (The listings themselves take the walked path, whose names have all been checked.) 5.1 read a `\\?\` path in #329's own run.
  - **The header read checked only the file.** The folders above it had last been checked before all the reads began, so a subfolder swapped for a link after its listing was read through. Every folder a file is reached through (the dump folder, and its subfolder) is now checked again immediately before the read, against what its listing showed.

  It also found:
  - **a folder the walk found missing fell back to the path as written.** It is now named absent, and nothing is opened;
  - **a compressed, deduplicated or locally kept cloud file would have been reported as "now a link"** (and a dump-named non-dump there as CRITICAL), because any reparse bit was taken as a swap. A file or folder is now compared against what its listing showed: one listed as such a reparse point must carry the same tag, and is read as Windows reads it;
  - **the denied-step CI plant set an inheritable deny,** whose cleanup would have walked the link. Its denies are now set by `icacls` and never inherit, and the link's own deny is set with `/L`;
  - **smaller items:** a folder written two ways (an 8.3 TEMP and its long form) is searched once; if the name reader cannot compile, every refusal says so, and CI fails on it; the default folders are built by a pure function with a case.
- **The review of the sixth round** found one more blocker: reading where a link points (left until after every read, so the search's own opens give no earlier signal) went through the dump folder and its subfolder with no re-check. Those folders are now asked again first, as before a header read, and a link whose folder changed is named without reading where it points. Also from that review:
  - a file read THROUGH its reparse point (one listed as a compressed, deduplicated or locally kept cloud file) is re-checked first. It must keep its tag and still be a kind this check opens: a cloud file that became a placeholder would be downloaded by the read;
  - a wildcard or a character no file name holds, in a folder named by the registry, is refused. Through `\\?\` the disk would match the first name that fits;
  - CI: the denied-step plant denies only the folder's own listing, so the walk is refused the step's name on disk and the "access denied" wording is asserted. Under an 8.3 TEMP the step asserts that dumps are found under the walked long path (a declared SKIP when TEMP has no short name). It also calls the compiled reader directly: a link to a share reads -1 without connecting, a dump 1, a non-dump 0, and TEMP's name on disk is read.
- **The review of the seventh round** found no blocker, and one real path: everything inside a subfolder is reached THROUGH the dump folder, and the search listed each subfolder (and asked its folder again, after a not-found) without asking the dump folder itself again. A dump folder swapped for a link after its listing was walked by every later listing, and an attacker who could swap it back and forth had one try per subfolder. So:
  - the dump folder's own state when its search begins is the baseline. One that has become a link since the walk is a gap and is never listed; one that does not answer is handed to the caller as its listing failing would be (named absent, or classified by token);
  - the dump folder is asked again before each subfolder is listed and before a not-found subfolder is checked against a fresh listing, and it is among the folders asked again before every header read and every link-target read, one level down included;
  - **the first failed re-check -- a change, or a folder an item is reached through that no longer answers -- stops the search of that dump folder.** No later subfolder is listed and no later file or link target is read; each file named like a dump that was not read is named, saying the search stopped and why, and one gap says what changed and names the subfolders not searched. A change seen mid-search is the finding, and every further open would be another try at the swap. (A subfolder that does not answer its own re-check before its listing is handed back as a failure for the token to explain, and the search goes on.)
  - a folder link whose dump folder changed during the search is a gap, never `[INFO]`;
  - a compressed file that does not answer when asked again before its read through its reparse point says so, rather than "its reparse kind is not the one it was listed with";
  - the wildcard rule's test covers `<`, `>`, `"`, `|` and a control character as well; the timing proof covers the compiled reader's direct read of the link to a share.
- **The review of the eighth round** found no blocker, and the same class once more: reading a reparse tag (FindFirstFileW on the item's own path) lists the folder above by its full path, and the search read one for every link or other reparse point in each listing with nothing asked in between -- thousands of junctions in a dump folder meant thousands of unchecked opens through it. Every tag read now comes right after the folders it passes through are asked again, and none is read once the search has stopped (the item is named, saying its kind was not read). Also from that review:
  - the audit no longer enumerates a dump folder before its search begins (a `Test-Path` fallback that followed a link); the search's own first question, its attributes, answers absent or not answering, and nothing is opened before it;
  - the subfolders a stopped search did not open are named (those named like the program's own dump subfolders first; past twenty, counted), never only counted;
  - a folder that does not answer its re-check is said not to have answered, never to have changed;
  - every place the search stops is now asserted by a case, and the case for the folder's own listing failing fails its listing for real.

  Its re-review found no blocker and one missing case: no case flipped a folder back to its listed state after the search stopped, the very swap the stop exists for. One does now: nothing is asked again or read.
- **Self-test: 147 passing case lines** (42 before), as CI counts them. Each of 84 weakened copies of the new rules (81 here, 3 in 18k) fails one of the two self-tests. This was checked by hand, not yet scripted (backlog).
- **CI plants, Windows (5.1):**
  - a subfolder named `NUL` holding a dump. It must be named as a device name, and the step prints what `Get-ChildItem` and a `\\?\` listing answer;
  - a dot-ended dump file;
  - a dump-named link to `\\192.0.2.1\...`;
  - two junctions to a folder holding a dump, which must not be reported: one named in `[INFO]`, one named like the dump subfolder (a raised gap);
  - a WER `DumpFolder` on `\\192.0.2.1`;
  - the runner's own default `%TEMP%\Silent Process Exit` as a link to a share (only when the runner has no such folder), which must be refused, naming where it leads;
  - the SilentProcessExit folder as REG_EXPAND_SZ `%TEMP%\...`, which must print as stored;
  - a third test image: a folder named by an 8.3 short name (`fsutil file setshortname`) whose real name ends in a dot, which must be refused naming both; and a folder behind a step this account is denied, with a directory link to `\\192.0.2.2` past it, which must be refused as unchecked. Each is a declared `[ SKIP ]` if the runner cannot make it;
  - on a second test image, a dump folder reached through a junction to a local folder (searched) and one reached through a directory link to a share (refused, naming where it leads). The step prints what 5.1 reads as each link's target.

  A warm-up run, before anything on the network is planted, compiles the tool's reparse-tag reader. A control times one connection attempt to an unanswered address before the runs (198.51.100.1) and another after them (203.0.113.1): #329's first run asked the same address twice, and the second answered in 0 s from Windows' memory of the first failure, which voided the proof. When the faster of the two is slow, each run must take under half of it, or something tried to connect. When it is fast, the timing proof is declared `[ SKIP ]` with the reason. The step also prints whether this Windows build still opens a device name with an extension (`con.x`) as the device.
- **The step's cleanup** runs every removal whatever an earlier one printed. It removes junctions and links with cmd before `Remove-Item -Recurse`, and the WER `LocalDumps` key when the runner had none (its presence alone turns on local dumps for every program).
- **Smaller changes:**
  - the dropped-character list is a pinned function (`Get-DroppedAtEnd`), because the lint pins functions only;
  - two 18k script variables named like `Invoke-HashWalk`'s parameters were renamed;
  - the gap's ledger row reads "LSASS dump settings or dump search NOT performed in full - a key or folder not read".

### 18k walks one folder at a time; a CI step can no longer read success from a dead body
- **#327 was merged with two defects its own Windows run had shown.**
  - **A folder named with a trailing dot (or no-break space) stopped 18k's walk.** Windows PowerShell 5.1's `Get-ChildItem -Recurse` threw a Win32Exception there ("The system cannot find the file specified"), and `-EA SilentlyContinue` did not silence it. One such folder in TEMP could therefore cut the file-hash check short.
  - **The step that tested it read SUCCESS although its body died before any assertion.** The cause, measured on pwsh and reproduced on 5.1 by the new canary: a statement-terminating error inside `try { } finally { $ErrorActionPreference = 'Continue' }` resumes AFTER the finally, and the body ran its own `exit 0`. This happens whether the body is dot-sourced or called with `&`. 25 bodies switch the preference in a finally.
- **The walk (`Invoke-HashWalk`, pure, with its listers injected)** lists one folder at a time, as `file_walk_check` does.
  - When a folder's listing fails, its names are read without .NET's normalisation and each entry is fetched alone, so one bad name never hides its neighbours.
  - An entry that cannot be fetched alone while its folder still lists it is a raised gap, never an `[INFO]` count.
  - A dot-ended name is named and never entered.
  - A folder link is never followed; it is named in an `[INFO]` line. (Whether 5.1's old `-Recurse` followed one was never measured; the new walk does not depend on it.)
  - A folder whose data is not on this disk, or of a reparse kind the check does not open, is a raised gap.
  - A priority folder that stops answering during the walk is a priority-folder gap.
  - A long path is listed again through `\\?\`.
  - Bit 0x40000 counts as cloud-only data only on a reparse point: on an ordinary item it means extended attributes (WSL metadata).
  - A subfolder that refuses to list is named. Inside this account's own folders it is a raised gap, since the token does not explain it and a deny there is how a payload hides; elsewhere it is named context.
  - The walk has a declared time budget (300 s, `-WalkBudgetSeconds`). Spent, it is a raised gap naming how many folders were not listed.
  - Names in the gap lines print every character outside printable ASCII, and trailing spaces, by number (`<U+00A0>`). Printed as text, the trailing no-break space vanished and the line named the decoy. CI requires the numbered form.
  - Candidates and the lists are de-duplicated by character code. `Sort-Object -Unique` compares by language rules, where a soft hyphen weighs nothing, so `update.exe` and `up<U+00AD>date.exe` collapsed into one and the other was never hashed.
  - A file denied outside the profile, on a standard-user token, is a counted deferral rather than a gap.
  - A dot-ended FILE is named only when it would have been hashed.
  - A listing that fails halfway is not handed over twice when it is retried through `\\?\`.
  - Self-test: 61 cases (41 before this PR).
- **CI plumbing:**
  - every `.github/ci` body a step runs, dot-sourced or `&` (58), now starts with `trap { ... exit 1 }`. That includes the two that run in `Continue`, because an error inside a `try` leaves the try under any preference;
  - lint.yml fails on a body without the line, and proves it can fail on a copy with one line removed. The count it checks is derived from the scripts that exist, never a constant. Inside CI, a tool a body runs in-process now stops at an error it would carry on past in production (traps apply in child scopes): the safe direction, and recorded here;
  - a canary at the end of the 5.1 helpers job reproduces the failing shape, prints the MEASURED exit codes, and requires that a trapped body neither read success without reaching its end nor fail where its plain twin finished;
  - the 18k step also checks a done-file its body writes as the last act inside its `try`.
- **The 18k step now MEASURES** how 5.1 lists a folder holding the odd names, one folder and recursive, before asserting.
  - It plants a directory junction to a folder holding a known-bad file, which must not be hashed through it.
  - It asserts that known-bad files beside the odd folders and in a subfolder after them are still matched.
  - It uses the right compact flag (`/EXE:XPRESS4K`).
- **The standard-user job's 18k gap on main (62aa9c1) is not yet explained:** its log did not name the file. `noadmin_smoke` now prints the report's NOT performed lines with the assertion.
- **Measured on 5.1 by this PR's own run:**
  - **The canary reproduced the false success:** a plain body exited 0 without reaching its end, for a failed `[int]::Parse` call and for the real trailing-dot walk; the trapped body exited 1. A dot-sourced trapped body is now checked too.
  - **`Get-ChildItem` lists the parent** of a trailing-dot folder (5 items) and fails only on the descent into it.
  - **A CompactOS-compressed file is not listed as a reparse point** (attributes 0x20 after an 8:1 compression), so the walk hashes it like any file. The step's old `[ SKIP ]` wording, which claimed compact had done nothing, now prints that measurement.
- **The standard-user job's intermittent Section 12 red:**
  - **Cause:** `lsass_dump_config` printed its settings all-clear only with no deferral, so a SYSTEM crash-dump folder a standard user cannot list (present on some runner images, and on any PC where a service once crashed) hid the verdict.
  - **Fix:** unlistable folders are their own list. The all-clear still prints, naming only the folders searched and counting the deferred ones. An unreadable registry key still suppresses it.
  - **The dump search reads one level of subfolders too.** Microsoft documents only the folder, and a writer that puts each dump in a subfolder of its own would have been missed under an `[OK]`. CI plants such a dump.
  - Nothing in a dump folder is skipped in silence. A subfolder whose name ends in a dot or space, or that is a link or keeps its data off this disk, is named as not searched (a raised gap); a dump-named file with such a name is reported as a dump whose first bytes could not be read; churn is any not-found answer. A file whose data is not on this disk is never opened to read its header. CI plants a dot-ended subfolder.
  - Self-test: 42 cases (36 before this PR).
  - The standard-user assertion now prints the whole subsection when it fails.
- **The full-run job's resume-entry assertion raced the entry itself.** It required Section 5 to list the audit's RunOnce resume entry as its own unless a second audit had logged "already running".
  - Windows deletes a RunOnce value before it runs it. A firing whose second audit wrote no console log therefore read as "did not fire", while Section 5 had nothing to list. That happened on this PR's run at 6983529.
  - Both bats' exit handlers now say in the report whether the entry was still there: `RUNONCE RESUME ENTRY: present at exit` or `already gone at exit`.
  - The job requires that line, and requires the own-entry listing only when the entry was present at exit.
- **The re-review of those fixes** found the dump search still skipping odd names and links without a word, and opening a cloud file's header. Fixed above. Two small 18k items rode along: a time-budget gap counted one folder too many, and a drive-root TEMP was compared as `R:` (that drive's current folder) instead of `R:\`.
- **The review of the final tree** found the look-alike names collapsing, the unnamed refused subfolders, the gap line that named the decoy, the missing time budget, the standard-user file denial raised as a gap, and dump subfolders never searched. All are fixed above.
- **Still open (backlog):** the 500-file cap cuts by walk order under an `[OK]`, so junk files can push a payload past it.
- **The independent review** found the wrong diagnosis (my first fix blamed `LASTEXITCODE`, and would have written the done-file exactly where the failure resumes), a canary that would have died on its own stderr, and the unfetchable-file and root-failure holes. All are fixed.

### Mutation run: each weakened copy stops at its first failed case
- **The step that weakens each rule of `boot_activesetup_check` cost 89 minutes of CI** for 283 copies on #326, because every copy ran the whole self-test (1252 cases) twice, even after its first failure had answered the only question asked of it.
- **`-SelfTest -FailFast`** stops at the first unmet expectation, printing the case and a summary `[FAIL]` line and exiting 1. `tests/boot_activesetup_mutations.ps1` passes it to every copy.
- **No verdict changes:** a copy is caught or not, a copy that passes still runs every case, and the canary still has to survive and be reported. Measured locally on four copies: 66 s without it, 41 s with it.

### Startup folders graded by the same judgement (Section 5, PR B of 4)
- **8 of 10 hostile Startup shortcuts used to read clean.** `startup_eval` judged only a shortcut's target and read `[OK]` for any Microsoft-signed one, so a shortcut to `powershell.exe -File C:\Users\Public\x.ps1` was clean; it also opened whatever path a shortcut named. This account's and the all-users Startup folders are now graded by `tools/boot_activesetup_check.ps1 -Part Startup`: a shortcut as the command it starts (target AND arguments), through the judgement Active Setup and the Run keys use. Every quoted hostile line of the Active Setup tables, re-run as a shortcut, reads exactly as it does as a Run value (144 pairs).
- **The owner's rules (2026-12-12):** a program or script file placed directly in a Startup folder is named whatever its signature (installers place shortcuts there, not programs); an Internet shortcut (`.url`) is named with its address printed, and a `file:` or network address is graded as that path too (CRITICAL in a staging folder, a network path never opened); other accounts' Startup folders come later, in their own PR.
- **A Startup folder is opened only when it is a plain folder on a local fixed drive**, through the same door as every program path, so a redirected Start Menu on a server is named as a gap, never contacted. A folder this account may not open is a raised gap; on a standard-user token the all-users folder refused is a counted deferral. A shortcut whose target cannot be read (an advertised installer shortcut) is a WARNING that says so. The Startup folder itself is not "own AppData", so a signed program kept inside it is named.
- **`startup_eval` reads AppCert DLLs only.** The bats raise the new markers (`dz_cmdline_startup*`) under `5 T1547.001`, a CRITICAL with its own message; the harness's benign Startup twin is now a shortcut to Edge with a plain switch (a shortcut to Notepad in System32 is named, by the owner's rule for Microsoft tools there).
- **Tests:** 224 self-test cases (144 Run/Startup pairs); 33 new weakened copies of the tool, each caught (283); a Windows step (`.github/ci/startup_states.ps1`) that prints the runner's own Startup items and the signers they lean on before asserting, grades them by a 64-bit and a 32-bit PowerShell, plants benign and malign shortcuts, placed files and Internet shortcuts, and denies a folder two ways; the full-run job fails on any Startup row on a clean run; four new corpus entries, and the signed-shortcut entry re-pointed at the Edge twin.
- **Carried from #325's review:** each browser-switch self-test row now asserts the switch is named in the line, not only that it is raised.
- **The review of the final tree found one blocker and nine smaller holes, all fixed before push.**
  - The blocker: a shortcut or Internet shortcut that is itself a symbolic link to a server would have been opened, and that host offered this account's credentials. Every item is now described from the folder's own listing first; a link or cloud placeholder is named and never opened. Planted in CI.
  - An Internet shortcut is read from its own `[InternetShortcut]` section (a decoy `URL=` before it was what was read), its `file:` address is %-decoded the way the shell decodes it, and a plain path is graded as one.
  - `desktop.ini` is skipped only by its exact name AND hidden and system, as Windows writes it.
  - A shortcut to something that is not a program (an installer package, a control-panel item, a document, a folder) opens through its file association, which is not graded, so it is named; an installer's advertised shortcut says so.
  - Run's `%variable%` rule, the shortcut's working folder (CRITICAL in a staging folder, named where a standard user may write) and an icon on a network path are read.
  - A Startup folder moved through `User Shell Folders` is named, and a program kept inside the folder being read is never "own AppData".
  - The folders are looked up without Windows first touching them (`DoNotVerify`), the reader stops past the item limit (anything that can write the folder cannot stall the audit), and a 32-bit PowerShell hands the part to the 64-bit one, which reads shortcuts without the 32-bit shell's view of Program Files.
- **The re-review of those fixes found one more blocker and six holes, all fixed.**
  - A document is never signed, so a shortcut to one read "not validly signed" instead of "opened through its file association": the wording now follows the target, whatever its signature (the self-test's pretend disk had called a PDF signed).
  - The new checks ran before the attack and staging rules, so one unset `%variable%` added to encoded PowerShell turned "treat as an intrusion" into a WARNING. Every shortcut AND every Run value is graded first now, and a CRITICAL stands; the Run part had the same ordering from #325.
  - A working folder is read as Windows reads it (quotes off, variables filled in; `C:\ProgramData` and a folder made under `C:\` are not an administrator's), an icon written in quotes or through `%LOGONSERVER%` counts as a network path, a UTF-16 or UTF-8 Internet shortcut is read with its byte order mark, a missing shortcut reader marks only the shortcuts, and a moved folder is compared as a path (the default written out in full is the default). The CI symlink plant uses `mklink`, which never touches its target.

### Run and RunOnce keys graded by the Active Setup judgement (Section 5)
- **9 of 10 hostile Run values used to read clean.** `persistence_eval` looked only for attack-shaped text and three staging folders, never at which program a value starts or who signed it, so an unsigned program in `C:\ProgramData`, `powershell -File <script>`, `wscript <script>`, `rundll32 <dll>` and `msiexec /i https://...` all passed. This account's and the machine's Run and RunOnce keys are now graded by `tools/boot_activesetup_check.ps1 -Part Run`: the program is found the way Windows finds it, its signer and built-in name are read, and what it is handed is judged. The ten census lines are a pinned self-test list and every one is raised; every hostile Active Setup line is re-run through Run's words in both hives.
- **Run values can now be CRITICAL** (attack-shaped content, or a program in a staging folder). `persistence_eval` never went above WARNING for them. A script host, rundll32, msiexec or a Microsoft tool in System32 is named whatever it runs; so is an unsigned program, a program handed a path or an address, and one in a folder a standard user can write to.
- **What ordinary software keeps is listed, not raised** (the owner's choices, 2026-12-12): a validly signed program handed nothing but plain switches is `[INFO]`, including one in this account's own AppData from its own Run key (Signal, Brave's updater, Docker Desktop) and one of Microsoft's applications outside the Windows folder (OneDrive, Edge, Copilot). `[OK]` is only a line a clean Windows keeps, with its identity: SecurityHealth (measured on the runner; also on the owner's PC), Azure Arc's tray program on Server (`[INFO]`: it has no built-in name), and Windows 10's default-profile OneDriveSetup line (RECALLED, so it must match every field). The owner's fifteen real autoruns from 2026-09-20 are pinned verbatim and none is raised. A value of only quotation marks (deviceTRUST writes `""`) is `[INFO]`, "Windows starts nothing".
- **The review of the final tree found four ways the first draft was wrong, all fixed before merge.**
  - The audit raised its own RunOnce resume entry on every run that was not `-readonly` (CRITICAL when run from Downloads). The bats now tell the tool that entry's exact name and path, and only that name with one of the two exact commands the bats write is listed as the audit's own.
  - "Plain switches" let values through: `msedge.exe --gpu-launcher=evil` (which starts a program), `--proxy-server=host`, `--remote-debugging-port=9222`, and a word after a switch (`wt.exe --focus cmd`) read `[INFO]`. A Run line is listed now only when every argument is a plain switch and none of a short list that weakens a browser (`--headless`, `--no-sandbox`...).
  - rundll32, regsvr32 and msiexec in System32 handed a signed file read `[INFO]`, and Active Setup's `[OK]` lines (ie4uinit, IEHardenUser) cleared Run values too. Active Setup's stock table no longer applies to Run: those tools are named, as the owner decided.
  - A copy of PowerShell 7 under another name read as "one of Microsoft's applications". `pwsh.dll` (its built-in name) is a script host now. A Microsoft program is listed only when built under the name it carries, and never Office or a build tool (Word runs a macro given `/m<name>`). Git's `git-bash` and `mintty` are interpreters. A program in Outlook's attachment cache is not "this account's own AppData".
  - Also: a plain-text (REG_SZ) value holding a `%variable%`, and a variable Windows does not set for every account, are read by hand rather than filled in from the audit's own environment; Group Policy's Run keys (`Policies\Explorer\Run`) are read; HKLM's RunOnce is said to run at an administrator's sign-in (Microsoft: only then); a CRITICAL Run row has its own ledger message.
- **The re-review of those fixes found two more, also fixed.** The new full-run check required the own-entry line even on a run where Windows had already fired (and so deleted) the entry before Section 5; it now requires it only when the entry did not fire. And Firefox's `--remote-debugging-port` (no value: it then listens on 9222), `--marionette` and `-start-debugger-server`, Chrome's `--ignore-certificate-errors` and Edge's `--silent-debugger-extension-api` read `[INFO]` as plain switches; they are on the never-plain list now, and a third pass added Electron's `--inspect-brk-node` and Chrome's `--extensions-on-chrome-urls` and two that switch off phishing and download protection. A list of bad switches is never complete; what keeps a missed one from mattering is that such a line is only listed, never cleared. Also: Chromium's `/prefetch:<digit>` is accepted, exactly; the audit's own resume entry is listed as its own only when this run wrote it and only as a plain-text value; a Microsoft program kept off the list by its built-in name or its arguments says which; new Outlook's attachment folder is not "own AppData"; Section 5's raw dump shows Group Policy's Run keys; and a Squirrel-style updater (Discord, Teams classic) is planted in CI instead of promised.
- **The resume entry is written intact from a folder whose name holds `&` or `^`** (`Tom&Jerry\doze_sec.bat`). INIT 8 put the path outside cmd's quotes, so `&` ended the command and the stored value was truncated: the entry never worked from such a folder, and the Run-key check then reported the truncated value. It is expanded late now, in both bats.
- **A network path is named and never opened**, a value that is not text is named, a key that cannot be read is a raised gap (a counted deferral when a standard-user token is refused a machine key), and a missing done marker is a raised "produced no verdict". New markers `dz_cmdline_run*.txt`; both bats raise them under `5 T1547.001`.
- **A staged program's "when:" line now carries the file's times**, for Active Setup too: the grader used to leave the file off for a program in a staging folder.
- **`persistence_eval`'s default part reads IFEO only.** Its Run loop is gone; `-Part OtherAccounts` still grades other accounts' Run keys with the old rule (named in the backlog as the remaining gap). The IFEO ledger message no longer says "Run-key autorun", and no longer carries the words `top_findings` used to explain it as the accessibility hijack.
- **Tests:** 123 named self-test cases plus 478 hostile re-runs; 47 new weakened copies of the tool, each caught (250); a Windows step (`.github/ci/run_keys_states.ps1`) that prints the runner's Run values and the signers they lean on before asserting, grades the runner's own keys by a 64-bit and a 32-bit PowerShell, and plants malign and benign values in throwaway HKCU and HKLM keys; the harness's benign Run twin is now Windows' own SecurityHealth line (a script host in a Run key is named now, and the benign corpus' `[run-script-host]` says how to read one); `lint_helper_done` tells the tool's two calls apart; the standard-user smoke job checks the Run part states what it did.

### Main green again after #323, and the Windows steps it never ran
- **#323 was merged with the Windows PowerShell 5.1 job red** (main 5f67955). The new `lint_ps_traps`'s own self-test failed 9 cases there. Its helper returned `@(...)`, so a single defect reached each assertion as a lone object, and on 5.1 that object has no `.Count` and no `[0]` (pwsh 7 supplies both, so every Linux run passed). The lint's scan was right; the helper now returns its list behind a comma.
- **The 34 steps after it in that job had never run** for #323's tree, because a failed step skips the rest of its job. They include the elevated audit's no-`-Elevated` run, the recycle-bin cases, the pinned content list and the docs and report lints on 5.1. They run now, and the trap-lint step moved to the END of the job so a newer gate cannot hide the older ones again.
- **`safety_invariants`:** the count of `$LeftByDesign` writes now catches braces and any scope or `variable:` prefix, a type, an index, a member write and a multiple assignment, with two mutations (13). (A method call such as `.Remove()` is not an assignment and is not counted; it can only empty a reason, never lift coverage.) The backlog records that cold coverage of a removal target is still a text mention.

### Retrospective fixes: five live defects and the gates that would have caught them
- **Elevated audits deferred a gap they should have raised** (`tools/boot_activesetup_check.ps1`). The token's state was written to `$script:elevated`, which IS the `[int]$Elevated` parameter: names ignore case, so -1 ("ask the token") became 0 before the token was asked. Both bats call the tool without `-Elevated`, so on every elevated audit a PATH folder the check could not read was a quiet deferral instead of a raised gap. CI passed because its step always passed `-Elevated`; the I4b step now also runs without it, and the mutation test gains two entries (203).
- **A process running from the recycle bin was never graded** (`tools/proc_path_grade.ps1`, Section 4 in both bats). The pattern was `\Recycle`, which never matches `C:\$Recycle.Bin\`. Now anchored to `\$Recycle.Bin\`, so the bare word in a vendor folder stays out of scope; cases for signed, unsigned and the bare word, a CI real-dump case and an argv case.
- **`make_usb_stick -Iso` retired no earlier image once the laptop store held two manifests.** A list returned behind a leading comma was piped into a filter, so the filter saw one object. `Get-IsoManifestsToRetire` takes the assigned list; five cases on a real temp store; a self-test count beside it that was always 1 now counts an assigned result.
- **The cold cleanup could report a plant it never removed as gone** (`tests/cleanup_selftest.ps1`, the recovery after an interrupted harness run). Two removers answered ABSENT on any error, two printed REMOVED after a failed removal, and the inline blocks did both. Every item now goes through `Invoke-Removal`: ABSENT only on a not-found answer, REMOVED only when a check after the removal finds it gone, otherwise FAILED with exit 1. Services are asked through `sc.exe`'s exit code, the Guest account by its SID, the portproxy rule where Windows stores it. It removes only by marker (`dz_selftest`, `dz_evil`): a `\Users\Public\` alternative used to remove any AppInit DLL, screensaver or logon script there as "ours", and those are now kept and named. Three values it used to delete whatever they held are judged: WDigest's `UseLogonCredential` only when it is the unsafe 1 (with a note that it may not be ours), `UserInitMprLogonScript` only when it points at the plant, and script-block logging, which the harness turns ON, is named and left (an owner's policy looks the same), declared as `left:` in the harness and in `$LeftByDesign`, which `safety_invariants` reads from the syntax tree (assigned exactly once) and allows only for a name on the gate's own list, tied to the exact target it may leave, with an empty Affects. An empty Affects alone does not prove a plant harmless, and a name alone could be borrowed by another plant; 11 mutations. Defender is judged by a pure function with a case for every branch: not installed is ABSENT; installed but not running reads Defender's stored settings, because Defender keeps an exclusion while it is off and applies it again when it starts; a store or a running Defender that will not answer is FAILED. Notes print under `-Quiet` too. `-SelfTest` covers every outcome, rejects an answer decided outside `Invoke-Removal` and any empty `catch`, and on Windows runs the real removers against two throwaway keys this account is denied. It runs in CI for the first time: the pure cases on Linux, all of them on Windows 5.1. `docs/recovery.md` describes FAILED.
- **Every saved baseline's header split the capture time onto a line without `#`** (`tools/baseline_diff.ps1`): in an array literal the comma binds before `+`. Harmless to Diff (the line held no `|`), now a pure function with two cases.
- **New gate `tools/lint_ps_traps.ps1`:** a comma-returned list piped or wrapped in `@()`, a sum inside an array literal, and a write that turns a script's `[switch]`/`[int]`/`[bool]` parameter into another kind (or a script-scope loop variable named like a parameter). Run over the tree before these fixes it finds exactly the sites above and one deliberate demonstration (now marked). It scans `.github/` too (183 files); lint.yml runs it on pwsh, the Windows helpers job on 5.1.
- **One attack-content list:** `baseline_diff`, `persistence_eval`, `persistence_extra` and `startup_eval` kept four copies in step by a comment, and two had lost `mshtml,runhtmlapplication`. Now `Get-StrongContentPatterns`, pinned by `lint_shared_copies`. The staging-folder pattern (16 definitions, 9 contents) is a detection change and stays in the backlog, measured.
- **`lint_docs_drift`:** rule 8 checks THREAT_MODEL's "the manifest maps N techniques; the M-technique difference"; rule 9 fails a backlog row that says DONE while its status says open (nine did, now set to done); the header lists all nine rules.
- **`runner-facts.yml`:** a workflow started only by hand that prints a clean runner's raw state (Run keys, Startup folders, Winlogon and Lsa values, Active Setup, tasks, services, PATH, stock signatures) so a rule about "a clean machine" is written from a measurement. It adds no check to a pull request.
- **A script's `param()` default that needs its own path** (`$PSScriptRoot`, `$PSCommandPath`) is empty on Windows PowerShell 5.1 under `powershell -File`. `lint_ps_traps` shipped that way and failed its first 5.1 run; sixteen scripts had the shape and worked only because their Windows callers passed the path or ran them in-process. All sixteen now default to `''` and derive the path in the body, and `lint_ps51_portability` rule 5 fails the shape.
- **CLAUDE.md:** the three PowerShell traps, and what the cold cleanup may call "gone".

### Indicators for developer supply-chain attacks (Section 18)
- **Added 102 entries** to seven lists, each copied from a primary source this session could read and checked against the saved page; hashes were read out of the page text by script, never typed:
  - **npm, 2026:**
    - axios 1.14.1 / 0.30.4 (Datadog, Microsoft, GTIG): the renamed PowerShell `%PROGRAMDATA%\wt.exe`, the `6202033` dropper and payload in %TEMP%, the `MicrosoftUpdate` Run value, `sfrclak.com`, two Windows script hashes;
    - Mastra (Microsoft, Sapphire Sleet): the `NvmProtocal` Run value, `%PROGRAMDATA%\NodePackages`, two domains, two PowerShell hashes;
    - AsyncAPI / Miasma (Microsoft): `%LOCALAPPDATA%\NodeJS\sync.js`, its command line, the `miasma-monitor` Run value;
    - Shai-Hulud 2.0 (Microsoft): `setup_bun.js` and `bun_environment.js` in command lines;
    - ChainDrop (Datadog): a fourth C2 domain and its lock file in %TEMP%;
    - @injectivelabs/sdk-ts, a dependency-confusion wave and a typosquat wave (Datadog, Microsoft): their C2 hosts, and the dependency-confusion payload names in %TEMP%;
    - LiteLLM 1.107.0 (Datadog): the lookalike host `www.litellm.dev` (a bare `litellm.dev` would also match a company's own gateway named `litellm.dev.<company>`).
  - **Tampered vendor updates, 2026:**
    - UNC7017 against AOMEI and EaseUS (GTIG, 2026-10-15; EaseUS added 2026-11-30): the `RadminComponentRuntime` and `\NitroRuntime` tasks, the `--runtimechk` argument GTIG says to alert on, the `Radmin\csvc` staging folder, the ADAPTAGENT launcher `NitroPromotion.exe` in %TEMP% and `%LOCALAPPDATA%\Nitro Pro`, the actor's two staging hosts, 9 Windows program hashes;
    - SoftwareOK's Q-Dir and DesktopOK, tampered "on the vendor's official SoftwareOK download and update channel" (Microsoft, 2026-12-02; how upstream remains unconfirmed): the `DeviceSyncUpdate_b2` Run value, the `\UPnp\MicrosoftEdge_dcntel` task, the RAT's folder and scripts, two backdoors in `C:\Temp` and `C:\Users\Public`, two domains, 25 hashes (the 18 tampered programs among them).
  - **Earlier npm campaigns against Windows:** MUT-4831 (Vidar, Datadog 2025-11): `bridle.exe`, its hash, 14 C2 hosts. MUT-8694 (Datadog 2024-11-22): three stealer hashes and the operator's replit.dev host.
- **Left out, each with its reason in the list:**
  - `C:\ProgramData\system.bat`, a generic name where a hit is CRITICAL;
  - shared services, and `update.easeus.com`, the vendor's own origin;
  - C2 given only as an IP address;
  - JavaScript, wheel, archive and .ini hashes, which Section 18k never hashes;
  - real Windows or vendor names as process names (`backgroundTaskHost.exe`, `RobloxPlayerLauncher.exe`);
  - `SHA1HULUD`, which also names the checkers people run;
  - node-ipc's exfiltration host, which it resolves through public resolvers directly, so the Windows DNS cache never holds it;
  - `Eztwain4.dll`, a real scanning library Nitro's own programs load.
- **What the lists can and cannot see is written beside them:** the axios dropper and payload delete themselves, the Mastra scripts run from memory, and Section 18k hashes only recent files in Temp, Downloads and Windows\Temp, so most backdoor hashes match only a copy found there; their programs are found by path.
- **`tests/ioc_list_twins.ps1`:**
  - every new entry matches its attack sample;
  - new benign twins pin what the names sit beside: Windows Terminal's `wt.exe`, Windows' own `backgroundTaskHost.exe`, node running a person's own `sync.js`, Windows' UPnP task, Defender running from ProgramData, a setup program in `C:\Users\Public`, `pythonw`, `C:\ProgramData\Microsoft\DeviceSync`, a file in `C:\Temp`, Radmin, Nitro, Q-Dir, a company's own `litellm.dev.<company>` gateway, and the vendors' and services' own domains;
  - seven self-test weakenings prove they bite (34 cases).
- **Not covered:** GlassWorm and the Open VSX extension waves (Koi, Socket and others refused this session's network), and payloads that land in `node_modules` with no fixed path. The research record names every source that could not be read.

### Indicators for AI-enabled attacks (Section 18)
- **Added 68 entries** to eight lists, each copied from a primary source and checked against the saved page (and one narrowed form of an existing entry, below):
  - **Google GTIG (2025-11):** PROMPTFLUX (an "Experimental" VBScript dropper that logs Gemini's replies to `%TEMP%\thinking_robot_log.txt`; one variant has Gemini rewrite it hourly; a lure name, a hash), PROMPTSTEAL / LAMEHUG (APT28; a hash), FRUITSHELL and PROMPTLOCK (hashes).
  - **Microsoft (2025-11):** SesameOp, a backdoor using the OpenAI Assistants API as C2: its loader's marker and error log under `C:\Windows\Temp`.
  - **Anthropic threat report (September 2026):** GTG-30006 (a fake font-driver folder under ProgramData, a `Whost` Run value, two scheduled tasks, the VBScript dropper by its full name, its process name), GTG-20006 (whose agents were designed to rebuild its implants until undetected: three process names, 28 domains, two hashes) and GTG-50014 (11 domains, including the operator's own host under oast.fun).
  - **Apiiro (November 2026): MIOU**, trojanized Python MCP servers and crypto tools on GitHub (36 repositories, a few of them MCP servers). Running one, or an MCP client such as Claude Desktop, Cursor or Cline starting the server, installs a clipboard clipper. Added: its file under `%LOCALAPPDATA%\Microsoft\EdgeWebView`, its DLL name in a command line (quoted or not, any folder, any ordinal), its hash, the stealer's `CrHlp_<hex>` pipe, three C2 domains.
  - **Microsoft (2026-08): ChainDrop**, an npm worm that commits loaders into repositories' `.claude` and `.vscode` folders: its three C2 domains.
- **Only names nothing legitimate uses go where a hit is CRITICAL** (file paths, command lines). An agent's own switches (`--dangerously-skip-permissions`, `--yolo`) are deliberately not indicators: that is how a developer runs their own agent. Each name left out has its reason in the list:
  - shared services an attacker borrowed (duckdns.org, b-cdn.net, workers.dev, oast.fun, api.telegram.org);
  - generic names (`MyTask`, `DiagHost.exe`, `C:\ProgramData\info\info.txt`);
  - `version.dll`, a DLL name and never a process;
  - GTG-50014's carding-shop hosts: `policenationale.cc`, which the source believes was the storefront's branding, and the `soraki` hosts, named for the "Soraki" platform it says the shop was "backed by" (`soraki.work` would also match any `<name>.soraki.workers.dev`). A visit to the shop is not a compromise of the PC;
  - Mini Shai-Hulud's `.claude` files, which Microsoft says are committed into repositories, at no fixed path.
- **Removed or set aside, found while checking every list against the new test:**
  - `bypass -nop` (command lines, CRITICAL) also matched `-ExecutionPolicy Bypass -NoProfile` and `-ep Bypass -NoProfile`, which installers, management agents and hand-written agent hooks use. It is now `bypass -nop -` (the short `-nop` switch followed by another switch). **Lost with it:** a long-switch hidden download cradle (`-ExecutionPolicy Bypass -NoProfile -WindowStyle Hidden -Command "iwr ...|iex"`) and `-ep bypass -nop <script>` are no longer matched by Section 18g.
  - The AppleJeus and Akira rows in `ioc_hashes.txt` could not be traced to any source and look typed. They are quarantined like the DBUtil row. A made-up hash never matches, but it claimed coverage.
- **New test, `tests/ioc_list_twins.ps1`:**
  - It reads every list the way its Section 18 check does, builds the lines that check reads (a process line with its name and PID, every line `ipconfig /displaydns` prints, CNAME data included; a key-only registry entry is hit from a key under it), and requires that no entry matches a set of representative benign twins. The twins cover software a developer runs (Claude Code, Claude Desktop, Cursor, VS Code, Codex, Gemini CLI, MCP servers, Ollama, LM Studio, Bun, a self-hosted runner, the folders these keep) and the Windows look-alikes (`fontdrvhost.exe`, `MicrosoftEdgeUpdate.exe`, the per-user WebView2 runtime).
  - Every new entry must match its attack sample.
  - An invalid regex in the pipe or service list, a path variable the test does not know, and a quarantined hash put back each fail.
  - Its `-SelfTest` proves it can fail in each of the eight checks.
  - On Windows CI, `-Live` reads the runner's own processes, command lines, DNS cache, tasks, services and pipes, asks the runner's registry every 18h entry the way 18h does, and tests every 18d path. Nothing may match, and a source it cannot read fails. One exception is named, with its measurement: one runner carried an explicit `RunAsPPL=0` and the next did not, so a hit on the `Lsa|RunAsPPL|0` row is printed by name with its value (the audit still raises it there as an 18h WARNING) and counted in the verdict line, not failed. No other row is excused. Controls give it list copies with an entry the runner certainly carries, for each of the eight checks it reads live (registry by value name, by bad value and by key alone), and each must fail by name. Its first Windows run had thrown before checking anything: a variable named `$live` was its own `-Live` switch, since PowerShell names ignore case.
  - The twins are representative, not measured: a pass says no entry matches them, not that none can match a developer's PC.
- **Not covered, and said in THREAT_MODEL:** persistence through an agent's own configuration (Claude Code hooks, MCP servers, skills). It is the agentic attack on developer PCs that most of the 2026 reports read here describe, and a list cannot hold it; a check that reads those configurations is planned.

### BootExecute and Active Setup are graded (Section 5)
- Section 5 printed BootExecute under the heading "SAFE: autocheck autochk * only" and dumped every Active Setup StubPath, but compared neither with anything. Neither could raise a row, so Section 5 read CLEAN whatever they held.
- **Now:** `tools/boot_activesetup_check.ps1` grades both, default-deny: `[OK]` only for what the check can account for in full, everything else named.
  - **BootExecute and the six sibling values Session Manager also reads** (T1547.001):
    - `[OK]`: only Windows' own disk check (`autocheck autochk *`, and the forms chkntfs writes), and only while `autochk.exe` itself is Microsoft's and not another of its tools under that name.
    - WARNING: any other signed program, Microsoft's own included (a native tool does what it is told; `autofmt` formats a volume). The line says the entry runs at the next start of Windows and not to restart before reading it.
    - One exact form gets an explanation instead: the entry Windows Update leaves in SetupExecute while an update waits for a restart.
    - CRITICAL: an unsigned or staged program.
  - **Active Setup StubPaths** (T1547.014, new to the audit), in three tiers:
    - `[OK]`: only a line Windows, Edge or Chrome is known to keep (tables in the tool, measured on the CI runner or marked recalled). The file must also be the program its place and name say: full path, own location, signed under its maker's whole name, built under the name it carries, known arguments only.
    - `[INFO]`, listed and not cleared, and counted apart in the closing line:
      - a validly signed line that is not on record;
      - another vendor's signed program under Program Files whose every argument is a plain switch;
      - `msiexec` by product code;
      - a stale entry;
      - Windows' two argument-only entries;
      - an entry that is switched off and would not be raised.
    - WARNING, each named:
      - an unsigned program; a script host, an interpreter or a script;
      - a Microsoft program that is not on record, or is under another name or in another folder;
      - anything after a `rundll32` entry point, or any argument a known program cannot account for;
      - anything but plain switches handed to another vendor's program (a path, a number, an address, a word on its own);
      - a signed program or file in a folder users can write to;
      - a missing program where a file placed later would run; a name without its folder; a relative path; a path inside each user's own profile;
      - an address where a program belongs;
      - a switched-off entry that would be raised if it ran.
    - CRITICAL: attack-shaped content, or a staging folder in the line, in the program's real path, or in a file it is handed.
  - **How a line is read:**
    - The program is found the way Windows finds it: every reading of an unquoted line is tried, whatever the extension.
    - Paths are judged as Windows reads them, and the part that exists is named the way the disk names it, so `C:\Users\.\Public` and a short (8.3) name are the folder they name.
    - Every comparison is by character code. A soft hyphen, a look-alike letter (U+212A for k) or a Turkish regional format cannot change what a rule matches. Such a character is printed by its number (`<U+00AD>`).
    - `cmd.exe /D /C start <full path>.exe ...` is graded as that program. Any other `cmd` line is a script-host WARNING.
    - `[OK]` and `[INFO]` lines print the raw command.
  - **The audit never opens a path that is not a plain file on a local fixed drive.** A network path, a mapped or removable drive, a device name, a stream, a path through a link or under a folder whose name ends in a space is named instead. Opening one could connect the audit to a server the entry's author chose.
  - **Gaps are raised, never an all-clear:** a key or component that could not be read; a folder on the search path that could not be looked into (reached through a link, for instance); the check stopping at its limit. A search-path folder that only a standard-user token is refused is a deferral on that token (`[DEFERRED - ADMIN REQUIRED]`, counted, no row); the same refusal on an administrator's token is a gap. A done marker backs them with a "produced no verdict" row. A value that is not text, or longer than any real command, is a WARNING and is not parsed.
- **Reworked three times (2026-11-28), after the first version had merged (#317).** Each earlier version read `[OK]` or `[INFO]` for attack lines with its tests green:
  - Version 1: 11 of 17 hostile lines (`cmd /D /C start rundll32.exe <payload>`, a Microsoft-signed program told to run another).
  - Version 2: eleven more classes (a staging folder spelled `C:\Users\.\Public`, `ssh.exe` under Program Files, a renamed `cmd.exe`, `autofmt` in BootExecute).
  - Version 3: text compared by language rules (a soft hyphen in a path read `[OK]`); `[OK]` given by folder and file name alone; other vendors' programs let through unless an argument looked bad; and a boot line that advised a restart, which is when the entry runs.
- **Tests:**
  - 510 self-test cases on a pretend disk that answers "absent" unless a file is listed, 241 of them hostile lines that must be raised. The tables run a second time under a Turkish regional format.
  - The self-test reads the tool's own code: a function that judges registry text may use only a short list of commands, types, methods and comparison operators.
  - `tests/boot_activesetup_mutations.ps1` removes each of 197 rules from a copy of the tool; every copy must fail the self-test. Writing it found 33 rows of the hostile table that tested nothing; they are fixed, and the table now checks its own rows.
  - The Windows CI step prints the facts the rules lean on before it asserts, runs the same keys through a 32-bit PowerShell, and covers what only exists on Windows (links, short names, a folder whose name ends in a space, real signatures).
- The detection harness plants an Active Setup entry, so both bats are tested end to end for T1547.014. There is no BootExecute plant: it would run at the next boot.
- The raw values still follow the verdict, as context.

### Persistence locations no longer read as empty when they could not be read (Section 5)
- Several checks decided "nothing there" with `Test-Path`, which answers false for a path or key this account may not open. All of these now ask with `-ErrorAction Stop`, and the failures are raised:
  - **PowerShell profiles:** a denied profile folder read "[OK] No PowerShell profile scripts present". The ISE and VS Code host profiles, and PowerShell 7's own profile folder, were never read; they are now.
  - **Print port monitors, time providers and netsh helpers:** these keys exist on every Windows. A key reported missing or unreadable read "All 0 registered ... [OK]"; it is now a raised gap.
  - **Startup folder:** a folder Windows reports but this account could not open read "Startup folder not present".
  - **AppCertDlls:** a missing key is still stock Windows. Only a key that is there and unreadable is a gap.
  - **IFEO Debugger values:** they were read with `-EA SilentlyContinue`, so a value this account could not read was skipped uncounted. Each is now counted under the existing administrator-gap / standard-user-deferral rule.
- **Also:** the IFEO read used `-Path`, which treats `[ ]` in a subkey name as a wildcard. It now uses `-LiteralPath`.

### Browser extensions (Section 15): a profile or policy key it could not read is raised, not "no extensions"
- `tools/browser_extensions.ps1` ran with `$ErrorActionPreference = 'SilentlyContinue'` and used `Test-Path` to decide what was absent. As a result:
  - a `User Data` folder, a profile listing or a force-install policy key this account could not read looked like a browser that is not installed;
  - an unparseable profile printed an unraised `[SKIPPED]`;
  - the summary read "No browser profiles with extensions found", and Section 15 read CLEAN.
- **Now:**
  - every read that decides something asks with `-ErrorAction Stop`;
  - a path is absent only when its folder answers without it;
  - anything there but unreadable is `[WARNING] ... NOT performed` with its own row;
  - a done marker backs it with a "produced no verdict" row.
- Brave's force-install policy key is read too. It was missing, although Brave's profiles were read.

### Fixed: the AMSI-bypass, service-install and password-spray checks read no events (regression in #313)
- The change that added the Security-log listings passed every other event check a field list of `@($null)`. PowerShell counts that as one element, so the shared event reader believed it had fields to fetch. As a result:
  - it stopped rendering event messages, so the AMSI-bypass, service-install (Event 7045) and Script Block checks saw no text;
  - it stopped reading the account name the password-spray check counts.
- All of those checks read clean, apart from an `[INFO] ... NOT examined` line. Windows CI caught it:
  - the end-to-end job: "SECTION 18 DID NOT DECLARE THE EXCLUDED RESIDUE COUNT";
  - a planted spray of eleven accounts reported as "[OK] No password-spray pattern".
- **The first fix was not enough.** Its helper returned `,@(...)`, and the reader calls it as `@(Get-FieldList ...)`. `@()` around a comma-returned array is one element holding the array, so the count stayed 1. Its self-test called the helper bare, so it tested a different expression from the one the code runs.
- **Now:** the helper emits a plain pipeline. The self-test asserts the reader's exact `@(...)` expression, and a mutation with the comma return fails it. CI also checks that listed Script Block records carry their rendered text.
- **Same review:**
  - firewall access-denied is decided by error code, not by English message text;
  - the printed Security-log `Command:` lines carry `-Label`, so they run.

### Listings that read English Windows output now read field names, objects and SIDs
- **Seven Security-log listings piped `wevtutil /f:text` through `findstr` on English labels:** Events 4672, 4624, 4625, 4698/4702 (scheduled tasks created or changed), 4769 (Kerberos tickets), 4776 (NTLM) and 4648 (explicit credentials). The labels they matched were "Account Name", "Task Name", "Ticket Encryption".
  - On a non-English Windows each one printed nothing under its heading. So did a log that could not be read, and nothing was raised either way.
  - They now go through `event_scan_check -Check SecurityList`. It reads each field by its name in the record's XML, which Windows does not translate.
  - A log that could not be read is a raised gap, or a counted deferral on a standard-user token. No events is said.
- **Firewall rules (Section 8).** The inbound ALLOW and outbound BLOCK dumps were `netsh ... | findstr "Rule Name"`, so they were empty on a non-English Windows. A standard-user token skipped them entirely.
  - `tools/firewall_rules_list.ps1` reads `Get-NetFirewallRule` and its filters by property, on both tokens. Only the `netsh` profile dump stays deferred.
  - A read that failed is a raised gap.
- **TCP views (Section 3).** The ESTABLISHED and LISTENING views were `netstat | findstr` on English state words, so they were empty on a non-English Windows (HERGESTELLT, ABHOEREN).
  - Now `tools/system_listing.ps1` uses `Get-NetTCPConnection`, with the state read by property. netstat remains as a fallback, parsed by column.
  - Nothing read is a raised gap.
- **Group members (Section 2).** `net localgroup administrators` and "Remote Desktop Users" used the English group names, so a German PC (Administratoren) got only an error.
  - Both groups are now read by SID, with `net localgroup <the SID's own name>` parsed by position as the fallback.
  - An Administrators group read as empty is a gap: the built-in Administrator is always a member.
- **OS summary (Section 1).** It was `systeminfo | findstr "OS Name"`, which is empty on a non-English Windows; it is now read from CIM.

### A check that could not run is raised, and an unreadable ledger never makes a section CLEAN
- **Section 4, masquerading.** Each of `masquerade_check`'s six "could not run" exits printed an unraised `[SKIPPED]` and wrote no marker, as did the report's own "nothing could be graded" and "snapshot incomplete" lines. A missing or unreadable process tree therefore lost the CRITICAL "LSASS copy running" signal, and the wrong-parent checks, while Section 4 read CLEAN.
  - Each is now `[WARNING] Masquerading... check NOT performed` with its own ledger row.
  - On a standard-user token, a run where no system-process path is visible is a counted deferral.
  - A done marker backs it with a "produced no verdict" row.
  - A missing tool is a raised row; the bat used to run it without checking that it was there.
- **Section 9, Defender status and exclusions.** Both tools now have a "produced no verdict" backstop, read from the state line they write on every path. Before, a tool that died left no row at all.
- **Section 9, `edr_presence`.** When `root\SecurityCenter2` could not be queried, it printed an unraised `[SKIPPED]`; it is now a raised gap. The audit refuses Server editions, so this namespace exists everywhere it runs.
- **Section 11, PowerShell 2.** "Not determined by any of the five methods" was an unraised `[SKIPPED]`; it is now a raised gap on either token. The registry key and the v2 launch need no admin, so the token does not explain it. A missing tool and a tool that wrote no state are raised too.
- **Six missing tools printed `[INFO] ... skipped` and raised nothing:**
  - `cross_api_check` (the rootkit cross-check)
  - `log_gap_check`
  - `audit_policy_check`
  - `boot_chain_check`
  - `cbs_integrity_check`
  - `browser_extensions`

  Each is now a raised WARNING row. `tools/lint_helper_done.ps1` fails on any `[INFO]` or `[SKIPPED]` "tools\X.ps1 not found" line in either bat, outside a reasoned allowlist; the only entry is the optional threat-list updater.
- **CI.** The Security Center assertion in `.github/ci/i1_gap_states.ps1` assumed a Windows Server runner has no `root\SecurityCenter2`. The windows-latest image (ProductType 3) does answer it, so the assertion failed on a correct result. It now fails only on a raised gap, or on the Server wording printed on client Windows, and it logs what it measured.
- **Section verdicts.** `:dz_section_clean` read the ledger with `findstr ... && set not-clean`, so a ledger whose appends had failed made every section CLEAN.
  - The ledger is created by the first finding, so a missing ledger now counts as "nothing raised yet" only while the findings count is 0.
  - Otherwise each section prints `[WARNING] Section N verdict NOT determined` and is never reported CLEAN.

### VirusTotal lookups, the baseline diff, the process-path scope and this account's own files say what they did not look at
- **VirusTotal (18j files, 18l addresses, the INIT pre-flight check)** printed `[OK] VirusTotal: no malicious matches in N candidate files.` when every lookup had failed (no network, a proxy, a 5xx), and `[INFO] ... skipped` or `[INFO] ... aborted` for a missing or rejected key or a rate limit -- after the person had asked for the check with `-vt`. A candidate that was not looked up is now `[WARNING] ... NOT performed in full -- N of M ...` with its own ledger row; `[OK]` only when every candidate was answered. The pre-flight check exits 2 for "not verified" and the bats raise it. A VirusTotal-flagged file or address is now a CRITICAL row, as the report prints it (the row was WARNING). A missing tool is a raised row, not an `[INFO]`.
- **18l's connection list.** `Get-NetTCPConnection -State Established` throws when nothing matches, so a quiet machine fell back to `netstat`, whose parser matched the English word `ESTABLISHED` -- German Windows prints `HERGESTELLT` -- and read `[OK]` having parsed nothing. The CIM query filters by the `State` property, netstat is parsed by column, and a fallback that recovers no TCP row is a raised gap.
- **`baseline_diff` (`-baseline`)** read every category in an empty catch: a service query that failed at Diff time turned every saved service into REMOVED, one that failed at Save time made a baseline whose next Diff reported every service as NEW, and neither run said so. A category that could not be read is now named and raised; Save records it in the baseline (`# NotCaptured:`) and Diff compares nothing in it, in either direction. The netstat and `net localgroup` fallbacks parse by column and position, not English words (`LISTENING`, "The command completed"), and **local Administrators membership is read by SID (S-1-5-32-544)**: `-Group 'Administrators'` failed on every Windows where the group has another name (`Administratoren`, `Administrateurs`), and so did the fallback, so a new administrator could never show up as NEW there.
- **Section 4's process-path checks** grade only processes whose path this token can read, and `[OK] No processes from suspicious locations` did not say how many that was. `proc_snapshot` now writes the count from the same query: `[INFO]` elevated (protected processes such as System and csrss), a counted `[DEFERRED - ADMIN REQUIRED]` on a standard-user token, where it is every SYSTEM process and every other account's.
- **The PowerShell history (Section 11) and the cloud CLI credential files (Section 18)** were existence tests: `if not exist` and `Test-Path` both return false for a path this account may not read, so a denied history file read "No PS history file found" and a denied token file read `[OK] No cloud CLI credential files found`. `tools/account_files_check.ps1` asks for each with `-ErrorAction Stop` and calls it absent only when its folder answers without it; anything else is a raised gap. The history check reads every `*_history.txt` in the folder (VS Code's and the ISE's too, not only the console's), prints each command indented so none can pose as a severity tag, and both checks state their scope: this account only.

### Generated CTI checks, the driver and hash walks, and root certificates no longer read clean without looking
- **The checks `-updateTTP` generates** (run in Section 18) were cmd and PowerShell one-liners. The file-path, named-pipe and WMI ones printed `[OK] <name> check clear.` when their query failed; the registry, event-ID and process ones printed no verdict; and a hit printed `[SEV]` into the report and raised nothing, because the generated file cannot reach the bat's `:dz_finding`. Each block now calls `tools/ttp_detect.ps1`, which asks with `-ErrorAction Stop` and says hit, clear, not performed or deferred, and writes a ledger row the bat raises once the generated file returns. The feed's name, ID and actor fields are reduced to a safe alphabet before they are written into the bat line. A file written by an older doze_sec is said and raised: `-updateTTP` only adds to that file, so run `-resetTTP` and then `-updateTTP` to replace it.
- **`tools/driver_audit.ps1`** printed `[OK] ... none known-bad` with hash matching silently off when `ioc_hashes.txt` was missing or empty, skipped a driver whose hash failed, and walked the drop folders with `-EA SilentlyContinue`. Each is now said and raised (a standard user refused `C:\Windows\Temp` is a counted deferral). The bat passes the runtime list in `IOCDIR`, the one `-updateTTP` refreshes and 18k reads.
- **18k, `tools/ioc_hash_check.ps1`**, skipped a file it could not hash and a folder it could not list, and printed `[OK] ... no matches`. Both are named and raised now, the candidate cap is declared when it cuts files off, and the tool has a `-SelfTest`.
- **Section 17 root certificates** were judged by `NotBefore`, the date a certificate says its validity starts, which whoever made it chooses: a fake root backdated two years and planted yesterday read `[OK]`. `tools/root_cert_check.ps1` judges each root by when Windows wrote its registry key (the machine, Group Policy, Enterprise and current-user Root stores); roots rewritten together, the shape of a Windows update or image build, are `[INFO]`; a store that could not be read is a raised gap; and the limit (an administrator can rewrite a key's write time) is said in the report.

### Registry settings and event listings say when they could not be read
- **Seven registry settings** -- Mark-of-the-Web, PowerShell module and transcription logging, LsaCfgFlags (Credential Guard), AutoRun, Windows Script Host, SmartScreen and Kerberos encryption types -- were read with `reg query ... 2>nul` and `if errorlevel 1 (echo [INFO] ... not set)`. reg.exe exits 1 for a value that is not there and for one this account may not read, so a refused read printed "not set -- the default applies", Mark-of-the-Web printed `[OK] ... -- default.`, and the SmartScreen-off test printed nothing at all. `tools/policy_value_check.ps1` reads each value in four states; a key that could not be read is a raised gap, never "not set" and never `[OK]`. The findings (Mark-of-the-Web off, SmartScreen off) keep their wording and rows.
- **Mark-of-the-Web read the policy backwards.** In AttachmentManager.admx, "Do not preserve zone information in file attachments" writes 1 when enabled (downloads are not marked) and 2 when disabled (they are). The check raised on 2, the protective value, and read the common `SaveZoneInformation=1` tweak, which silences "This file came from another computer", as `[OK]`. It now raises on 1.
- **The Event 4688 time filter is built in the invariant culture.** It was formatted with the system culture, so on a locale whose time separator is not `:` the XPath was malformed and the listings were silently empty -- now they would have raised a false gap instead.
- **The five elevated Event 4688 listings** (process creation, LOLBins, discovery commands, download cradles, ransomware precursors) printed nothing under their heading when the Security log could not be read. They now raise that as a gap, and an empty result says it is empty (the process-creation listing also says its filter reads English field labels).
- **INIT.** Safe Mode detection read "[OK] Normal mode boot." when CIM and wmic both gave nothing; it now uses `SAFEBOOT_OPTION` as a second source and says when the boot mode was not read. `-resetTTP` checks that its deletes happened, and `-updateTTP` says `[OK]` only when the merge exited 0 and wrote its blocks file.
- README and THREAT_MODEL technique counts: 93 (two techniques are now referenced by the new gap rows).

### Driver signing and drive health are asked of what Windows is doing, not of text it prints
- **Section 13, driver signature enforcement.** It was `bcdedit /enum | findstr "testsigning Yes"`: bcdedit prints its values in the system language and needs administrator, so a non-English Windows, a standard-user token and a bcdedit that failed all read `[OK] Driver signature enforcement active.`, and the no-admin bat deferred the check outright. `tools/code_integrity_check.ps1` now asks the running kernel (`NtQuerySystemInformation`, code-integrity options): test signing is a WARNING, enforcement off is CRITICAL, an attached kernel debugger is a WARNING, and a kernel that did not answer is a raised gap. A standard user can read it, so it is no longer deferred.
- **The driver-signing tile** re-ran bcdedit; it now states Section 13's verdict (`CODEINT_STATE`), and the test-signing fix in the remediation script triggers off the ledger.
- **`tools/boot_chain_check.ps1`** read nointegritychecks and the debugger flags from bcdedit's English text. It now reads the boot configuration store by element ID, and bcdedit's text only when it is English; a configuration it could not read is a raised gap with its own row (`dz_bootchain_gap.txt`), no longer an unraised-looking `[SKIPPED]` counted as a weakness. When Section 13 has graded the kernel, the nointegritychecks setting is context here, not a second CRITICAL.
- **Drive health (INIT 14).** The WMI fallback was read through a `for /f` backtick from two silenced queries; a query that did not answer read "All drives healthy" and the tile PASS. `smart_health -Mode State` now writes `ok`, `warn` or `gap`, read with `set /p`; a gap is a raised row and the tile reads NOT graded. The SMART tile is WARN, matching the ledger's WARNING row (it was CRIT).

### Section 16-18 checks no longer read clean when they could not look
- **Section 16, Event 7045 listing.** It was `wevtutil /f:text` piped through `findstr` on the English labels (`Service Name:`), so on a non-English Windows it matched nothing and printed `[OK] No recent service install events (7045) found.`; a log it could not read was `[INFO] ... skipped`. It now reads each record's fields by position (`tools/event_scan_check.ps1 -Check ServiceInstallList`), and a log it could not read is a raised gap (a counted deferral when a standard-user token is denied).
- **18d, staging files.** `Test-Path` reads "access denied" as "not there". Each path is now asked for by name, and is absent only when its folder answers without it or does not exist. A path that could not be checked is named and raised (`dz_iochit_18d_unread.txt`); on a standard-user token, a folder outside the user's profile that refuses to list (`C:\Windows\Temp`) is a counted deferral. A file its folder lists but that cannot be opened by name is a match.
- **18e, scheduled tasks.** The task list was read with `-EA SilentlyContinue`. A failure is now a raised gap (a deferral when a standard-user token is refused), and the `[OK]` says how many tasks it read and, on a standard-user token, that it covers only those.
- **18a and 18g, processes.** A standard-user token is not shown the path or command line of another account's or an elevated process, and the `[OK]` covered them while they were matched by name alone. `tools/ioc_proc_snapshot.ps1` writes the same snapshot lines and counts those it could not see: an `[INFO]` for an administrator (protected processes), a counted deferral for a standard user.
- **ADFS and Azure AD Connect.** `sc query <name> && set HIT` read any failure as "not installed". Only the service manager's 1060 means that now; any other answer is a raised gap, and a standard-user token refused the service is a counted deferral.
- **CI:** a folder that refuses to list must raise the 18d gap beside a match; a planted 7045 record must print from its fields; the standard-user job asserts the 18a/18g deferrals and the 18d scope.

### Sysmon, service-signature and hidden-service checks no longer read clean when they could not look
- **`tools/edr_presence.ps1` (Section 9).** Sysmon's three service names were looked up in empty catches, so a Sysmon whose service this token could not open read "Sysmon is not installed". They now go through the tool's own service-manager probe: only the SCM's 1060 means not installed. Anything else is the tool's existing gap when elevated, or deferral on a standard-user token. The tool gains its first `-SelfTest`.
- **`tools/service_signature_check.ps1` (Section 7):**
  - A service list that could not be read printed `[INFO] Service enumeration unavailable.` It is now a raised gap with its own row (`dz_svcgate_gap.txt`).
  - A certificate check that could not run at all (the PKI cmdlet missing) counted as a valid certificate. It is now "could not verify", listed with the binaries not verified and never clean; in a staging folder it is still a finding. A check that ran and failed keeps its old verdict, because `-EA Stop` turns every failed chain check -- an expired but timestamped certificate, an offline revocation check -- into an exception, and the tool's expiry rule already judges those.
  - The `[OK] All N services ... pass` line no longer claims binaries it could not verify: it says how many it could.
- **`tools/cross_api_check.ps1` (T1014):**
  - A service key that could not be read was silently left out of the SCM-versus-registry comparison, which is where a service hidden behind a restrictive ACL would sit. It is now named: a raised gap elevated, a counted deferral on a standard-user token. Each key is read whole, so a key with no `Type` value is not an error.
  - A scheduled-task node that could not be read was dropped, and the closing `[OK] No hidden scheduled tasks (... all carry a security descriptor)` printed beside an `[INFO]` count of tasks never inspected. The closing line is now decided by a pure `Get-TaskSummary`. Tasks it could not inspect are a gap elevated, a deferral on a standard-user token, and the `[OK]` says how many tasks it covers.
- **CI:**
  - A denied node in the synthetic task tree must raise the gap.
  - A clean runner must raise no Sysmon, service-list, service-key or task-node gap.

### Logon, profile and COM persistence checks no longer read clean when a key could not be read
- **`tools/logon_persistence.ps1`** covers Winlogon Notify, network providers, credential providers, LSA packages, the screensaver and the logon script. Four of its six checks printed an unraised `[SKIPPED]`; the others read with errors silenced, so a key that could not be read printed the same `[OK]` as an empty one. A credential provider whose COM registration could not be read was skipped as "stale".
  - Each key is now asked with `-ErrorAction Stop`. A missing key is the ordinary answer.
  - A key that could not be read is named in `[WARNING] ... NOT performed in full` and raised as its own row (`dz_logon_gap.txt`).
  - Providers with no COM registration are counted in an `[INFO]` line.
  - The tool gains its first `-SelfTest`.
- **`tools/persistence_extra.ps1`:**
  - A PowerShell profile that could not be read printed `[OK] ... empty/unreadable`. It is now a raised gap (`dz_psprofile_gap.txt`).
  - Print-processor entries that could not be read printed a `[WARNING]` that raised nothing, under an `[OK] All N ... signed` line. They now raise the existing gap row, and the `[OK]` needs every entry read. A key that was read but has no `Driver` value cannot load anything, so it is counted in an `[INFO]` line, not raised.
  - On a standard-user token, "No BITS transfer jobs queued" now says "for this user", followed by the same scope line the tool prints when jobs exist.
- **`tools/com_clsid_check.ps1`:**
  - A CLSID tree, or entries in it, that could not be read printed `[OK] No user-level COM CLSID overrides.` They are now counted and named, and raised as their own row (`dz_com_gap.txt`).
  - The tool now writes a done marker, and `tools/lint_helper_done.ps1` covers it.
- CI plants each failure through the real reader: a denied throwaway key for the logon and COM checks, and a PowerShell profile held open with no sharing. A clean runner must raise none of these gaps.
- `Test-KeyMissing` and `Get-PropValue` are now pinned shared helpers.

### A helper that died partway no longer leaves its section reading CLEAN
Nine helpers had markers the bats read, but nothing checked that the helper had finished:
`persistence_eval` (Run keys and IFEO), `startup_eval`, `persistence_extra`, `logon_persistence`, `module_inspect`, `service_signature_check`, `edr_presence`, `hosts_check` and `bits_history`.

A helper that antivirus quarantined, that threw, or that had a parse error wrote nothing, and the section then printed CLEAN. A missing helper printed `[INFO] ... skipped`.
- Each now writes a done marker as its last act, and also at the early returns that follow a raised gap, so a gap is never also counted as "no verdict".
- In both bats, a missing helper is a raised `[WARNING] ... NOT performed` row. A helper that ran without reaching its end raises "produced no verdict".
- `service_signature_check`'s return when WMI fails still writes no marker. The row then says nothing was graded; group F of the survey turns it into a named gap.
- A `lint.yml` step checks all 18 call sites and each helper's source, and fails on a copy with one backstop removed.

### The matcher's "no match" no longer covers "could not read" (`tools/select_lines.ps1`)
Every caller branches on the matcher's exit code: 0 matched, 1 nothing matched, 2 nothing to match with. Exit 1 also covered a missing input file and any crash: the reader had no `catch`, and Windows PowerShell 5.1 returns 1 for an unhandled error under `-File`. So an input file held open by antivirus, or a read that threw, reached each caller's `[OK]`:
- Section 4: "No processes from suspicious locations" (and its PASS tile) and "No LOLBin processes";
- Sections 18a, 18f and 18g, the IOC matches.

The matcher now exits 2 for a missing input and for any error, which each of those callers already reports as a raised NOT-performed gap. A file locked by another process is pinned on Windows (17 cases). The Event 4688 listings that ignore the exit code are recorded in the backlog.

### The covert-monitoring check no longer reads clean when it could not look (Section 10)
`tools/stalkerware_check.ps1` is the check written for someone who may be watched by a person with access to their PC. Every source it reads was silenced:
- the sign-in screen's hidden-account list, the RDP shadowing policy and the camera, microphone and location permission stores were read with `-EA SilentlyContinue` inside an empty `catch`;
- so were the process, service, installed-program and scheduled-task searches for monitoring products.

Each that could not be read printed the same `[OK]` as one that held nothing ("No accounts are hidden from the sign-in screen", "No known consumer monitoring/spouseware products detected").
- Each source is now asked with `-ErrorAction Stop`. A key that does not exist is still the ordinary answer.
- A source that did not answer is named in `[WARNING] ... NOT performed`, raised as its own row (`dz_stalkerware_gap.txt`), and no `[OK]` is printed over it. A hit and a gap are both raised.
- A missing tool is a raised row, not `[INFO] ... skipped`, and a run that never reached its end raises "produced no verdict".
- The self-test covers each source failing alone and together, and a hit beside a gap (40 cases). CI denies read on a throwaway copy of the hidden-account key and requires the gap, and requires a clean runner to raise none.
- The backlog records the rest of the 2026-11-22 survey: about 40 instances in five more groups.

### Five places where the audit could read clean without having looked
Found by the whole-repo documentation audit (2026-11-21) and the review of its PR.
- **Scheduled tasks (Section 6).** A task list that could not be read printed `[INFO] Get-ScheduledTask unavailable`, wrote no marker and raised nothing, and the dashboard tile then read PASS. `tools/scheduled_tasks_full.ps1 -Mode Suspicious` now treats it like this:
  - a failed or empty task list is a raised gap, `[WARNING] Scheduled-task check NOT performed`;
  - a refusal on a standard-user token is a counted deferral;
  - the tool writes a state the tile states instead of re-measuring (`SUSPTASK_STATE`); a missing verdict reads "NOT graded";
  - a missing tool is a raised gap; the `schtasks` listing that replaces it is ungraded.
- **Accessibility binaries.** Section 13 graded the seven accessibility binaries' signatures a second time, so a replaced `sethc.exe` raised two rows. The Section 13 block is gone; Section 17's `accessibility_backdoor_check` is the one measurement. Both had accepted any valid signer whose subject merely contained "Microsoft"; the tool now requires the organisation `O=Microsoft Corporation` exactly, and the self-test pins three look-alikes as CRITICAL and Windows' own subject as clean.
- **Office identities (Section 17).** A failed `reg query` printed `[OK] ... (Midnight Blizzard check clear)`. It now says the key is absent or could not be read, and that the listing says nothing about token replay.
- **Downloads HTML listing (Section 14).** The inline walk silenced every error. It is now `file_walk_check -Check DownloadsHtml`. A hit is still an `[INFO]` listing, because a saved web page is ordinary there, but a folder it could not read is a raised gap. It reads Downloads where Windows says it is, so a redirected folder is the one read.
- **Six uncounted `[SKIPPED]` lines.** Section 4's suspicious-path, LOLBin and masquerading checks, and Section 17's VPN-client listing, printed `[SKIPPED] ... NOT performed` when the process list or the matcher failed, and raised nothing. Each is now `[WARNING] ... NOT performed` with its own gap row.
- CI drives each change through the real readers: the runner's task list must be graded; the Downloads listing must list a planted 300 KB `.HTA` without raising, and must raise a gap on a folder it is denied.

### Documentation brought back in line with the code
A whole-repo audit (2026-11-21) found about 25 places where the documents described an older tool. No audit behaviour changes here.
- README: `-resetTTP` works in `doze_sec.bat` only; the baseline comparison is automatic (there is no `-diff`); the "Admin Required" column says Partial for the sections a standard user's run now grades in part (3, 4, 5, 8, 9, 12, 17, 18); the section table names the checks added since (Defender detection history, WinRM and OpenSSH, the PowerShell v2 engine, the NTLM level, Sticky Keys, other accounts' Run keys); most checks that could not run print `[WARNING] ... NOT performed` and are counted, and the six inline lines that still print an uncounted `[SKIPPED]` are named (README, THREAT_MODEL and the backlog).
- THREAT_MODEL: 281 indicators; the tactic table no longer credits a listing as a detection (Kerberoast 4769, discovery commands, PsExec pipes, tunnelling tools); the passages about `[SKIPPED]` and the "left as plain [OK]" checks describe what the tools do now.
- The backlog marks finished items done and dates its counts. `docs/second-machine.md` quotes the real `field_test` failure lines.
- Tool headers list every mode and marker (`file_walk_check`, `office_macro_check`, `event_scan_check`, `asr_lsass_events`, `defender_detections_check`).
- Analyst notes: added for `No ASR rules configured` and the four LSASS-rule gap lines; three keys no line prints any more were removed, and the VirusTotal key now matches the line the tool prints.
- `tools/lint_docs_drift.ps1` gained three rules so this cannot return unseen: a switch must be handled in the script the README names, THREAT_MODEL's indicator total must equal the lists, and a tool's header must name every `-Check` / `-Part` value it accepts. Its new `-SelfTest` proves each rule fails on a mutated copy.

### Defender ASR rules (Section 9): a standard-user run no longer grades what Defender hides from it
The ASR check was a staged block that asked `Get-MpPreference` and graded whatever came back. Defender answers a standard-user token with masked values (its exclusion lists read "N/A: Must be an administrator"), so an empty rule list there is not evidence. The block still printed `No ASR rules configured` and `Key ASR rule not in Block mode`, raised a row, and told Section 12 the LSASS rule was "not configured".
- `tools/asr_rules_check.ps1` replaces the block in both bats. Elevated, `Get-MpPreference` decides as before, with the same wording and the same row.
- On a standard-user token it uses any rule `Get-MpPreference` does show, and reads the rules from where Windows stores them: the Group Policy key, the MDM policy value and Defender's local key. A rule found in any of them is graded. A rule found in none is "not in Block" only when every store answered and the PC is not MDM-managed; otherwise it is a counted deferral, and the LSASS rule's mode is passed to Section 12 as ungraded.
- The report line names which stores answered.
- CI drives the standard-user path through the real readers on throwaway keys, and the standard-user job sets an ASR rule in Audit mode as administrator and asserts the run never reports it missing.

### Defender's own detection history is graded (Section 9)
Section 9 used to print a raw `Get-MpThreatDetection` table, with no verdict and no row. So when Defender recorded a Severe Trojan on WIN11-02, nothing was raised, and malware Defender found and failed to remove would have read the same.
- `tools/defender_detections_check.ps1` grades each detection, following the owner's decision (2026-11-20):
  - a detection Defender did NOT remove is CRITICAL: a failed action, a threat still active, Allowed, a failed quarantine or remove, or a status code the tool does not know;
  - a detection it removed is a WARNING;
  - each line names the threat, its severity, every file, the action, the time, the user and the process.
- An empty history is `[OK]`. A history that could not be read is a raised gap. On a standard-user token it is a counted deferral. When another antivirus is in force and Defender does not answer, the line is INFO.
- A dashboard tile reads the section's verdict, and the analyst notes cover the new lines.
- CI plants a real detection, the standard antivirus test file found by a Defender file scan (`MpCmdRun`), and asserts it is named by its path.

### Defender no longer reads `tools/event_scan_check.ps1` as malware
On a real Windows 11 PC with Defender's real-time protection on, the AMSI scanner blocked `tools\event_scan_check.ps1` as `Trojan:PowerShell/Fleisnam.D`. Its source held the names of the bypass techniques it searches for and, as self-test data, a textbook bypass line. PowerShell refused to run it, so the AMSI-bypass, service-install, password-spray and Script Block checks each produced no verdict. The backstop rows declared that rather than reading clean. CI never saw it: GitHub's runners run Defender with real-time protection off.
- The words and the test data are now assembled at run time. The checks' behaviour and their 30 self-test cases are unchanged.
- `tools/lint_amsi_text.ps1` (in `lint.yml`) fails on any tracked text file holding the contiguous form.
- A helpers step asks AMSI itself to scan every `.ps1`, once it has shown the scanner detects Microsoft's own test sample. If the scanner does not, the step is a declared `[ SKIP ]`.

### Defender's LSASS-read check (Section 12): a refusal on a standard-user token is a deferral, and each gap names its own cause
A clean standard-user run raised `Defender LSASS-read records NOT checked - its log unreadable`. `tools/asr_lsass_events.ps1` raised four different causes through one gap marker, all under that wording. The causes are an unreadable log, an unreadable per-rule exclusion list, records it could not parse and a rule mode it does not know. Its exclusion read had no deferral branch, so a standard-user token, which Defender's own settings refuse, raised a gap that the token explained.

- A refused exclusion read on a standard-user token is now `[DEFERRED - ADMIN REQUIRED]`, counted, with no row. The all-clear is still withheld. Elevated, or for any other failure, it is still the gap.
- Each cause writes its own marker (`dz_asrlsass_gap`, `_exgap`, `_recgap`, `_modegap`). Both bats raise each one as its own row, worded for what could not be read.
- `tests/noadmin_smoke.ps1` prints what that token was shown of the rule and asserts there is no such gap row on a clean standard-user run.

### The standard-user CI job prints its ledger rows
On run 437 the standard-user job counted 13 findings on a clean runner, one more than before #290, and its log could not say which row was new: `tests/noadmin_smoke.ps1` asserted the counts but never printed the rows. It now prints each row (`MEASURED: run 1 ledger row <n>: ...`) for both runs, so a count that moves can be explained from the log alone. Test-only; no change to the tool.

### Sticky Keys (Section 13) and system-path DLL signatures (Section 18): a failed read is a gap
**Before.**
- **Sticky Keys.** The check read only the signed-in user's setting while saying "Shift x5 activates at login screen". The logon screen uses the system's default profile instead. A read that failed printed `[INFO] Sticky Keys flags not set in registry`. The dashboard tile read the setting again, and a failed read there was PASS.
- **System-path DLLs.** The check counted a signature it could not read as an unsigned DLL, a finding it never observed. It also passed any valid signer whose name merely contained "Microsoft".

**Now.**
- **`tools/sticky_keys_check.ps1`** grades the logon screen's own setting (`HKEY_USERS\.DEFAULT`), as the owner chose.
  - Grades: on, or not set (Windows' default is on), is the same WARNING and row; off is `[OK]`; the user's own setting is `[INFO]`.
  - A key that could not be read is a raised `NOT performed` row on any token. Users can read the logon screen's key, so a refusal there is the tampering shape, not the token's limit.
  - The remediation fix now acts on the setting that is graded. It turns the logon screen's shortcut off even when the value is absent, and changes the user's own setting only when it is on. Its undo puts back exactly the values the audit saw. It triggers only off the finding row, never a gap row; `lint_remediation` accepts an UNDO built from those values only when the same line assigns it.
  - The tile states Section 13's verdict.
- **`tools/system_dll_sig_check.ps1`** requires a valid signature from `O=Microsoft Corporation`.
  - Any other signer, NotSigned, HashMismatch or NotTrusted is the same WARNING, with each file's status, signer, size and time.
  - A signature or folder that could not be read is a raised gap, never counted as unsigned. So is finding none of the nine names anywhere, which is a failed look on any Windows.
  - CI plants a Microsoft-signed `version.dll`, a `winhttp.dll` with one byte changed, and a non-PE file.

### Secure Boot (Section 13) and the password-spray check (Section 17): a failed read is a gap
**Before.**
- **Secure Boot.** The check printed `[INFO] Secure Boot query not supported (may be legacy BIOS)` for any failure, on any token, so Secure Boot switched off went unseen whenever the query failed. The no-admin bat skipped it on a standard-user token.
- **Password spray.** The check read the Security log with errors silenced and printed `[INFO] No 4625 events or insufficient privileges` for a log it could not read. Its standard-user deferral was printed but never counted.

**Now.**
- **`tools/secure_boot_check.ps1`.** It reads the firmware type (`GetFirmwareType`, no administrator needed). Elevated, it also runs `Confirm-SecureBootUEFI`. On any token it reads the boot-time record `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State\UEFISecureBootEnabled`, which a standard user can read, so the check runs on both tokens.
  - **Grades:** off is the same WARNING, raising the same row. Legacy BIOS stays INFO, now said as a fact. A state nobody could read is a raised `NOT performed` row.
  - **Sources:** each line names the source that answered. A disagreement between the firmware and the record is `[INFO]`.
- **`event_scan_check -Check Spray`.** It uses the existing tested event reader and takes each failed sign-in's account name from the record's own field, which is not localized. More than ten names is the same WARNING, now listing the names and the time span. An unreadable log is a raised gap; a refusal to a standard-user token is a counted deferral.
- **CI.** It plants eleven real failed sign-ins (made-up names against the runner's own IPC$) and must find them as the spray.

### Unquoted service paths (Section 7): graded by whether they can be exploited
**Before.** The check listed any service whose command line was unquoted and contained a space anywhere, arguments included, as a bare table with no severity. It raised nothing, so an unquoted service path never reached the ledger, `FINDINGS COUNTED` or the exit code. A failed `Get-CimInstance Win32_Service` printed an unraised `[SKIPPED]`. cmd also ate the `^` in its "starts with a quote" test, so a path with a quoted argument was skipped.

**Now.** `tools/unquoted_service_check.ps1` reads each process service's `ImagePath` from the registry, which a standard user can read and which leaves no service out. It walks the command line in Microsoft's documented CreateProcess order: each prefix is tried as-is when its last part has a dot, with .exe appended when not. The program is the last try that exists, so a path with no .exe and arguments (`svchost -k netsvcs`) never reads its own program as planted. Every earlier try is a place Windows looks first, and each is graded (T1574.009, the owner's choice):
- **CRITICAL** when a file already sits at one of those places. The file's size, times and signature are printed beneath.
- **WARNING** when anyone other than SYSTEM, Administrators or TrustedInstaller may put a file there: they may create files, rewrite the folder's permissions, or own the folder. A folder that does not exist yet is judged by the nearest one that does. The line names who can.
- **INFO** when only administrators can. The line gives the path, since quoting it is the vendor's fix.

A space only in the arguments is not graded, and neither is a driver. A folder whose permissions could not be read is a raised gap, never "only administrators". A Services key that could not be listed is a raised `NOT performed` row; a service key refused to a standard-user token is a counted deferral. CI builds the three cases on real folders whose permissions are set with `icacls`.

### Port forwarding (portproxy, Section 17): read from where Windows keeps the rules
**Before.** The Volt Typhoon portproxy check ran `netsh interface portproxy show all | findstr /c:"Listen"` and printed `[OK] No netsh portproxy rules.` when the word was not found. netsh's column headers are localized, so on a non-English Windows a rule never matched, and a netsh that failed read the same. `doze_sec_noAdmin.bat` skipped the check on a standard-user token. The dashboard tile ran netsh again and graded a rule CRIT where the section graded WARNING, and the remediation keyed off the tile's text.

**Now.**
- `tools/portproxy_check.ps1` reads the rules from `HKLM\SYSTEM\CurrentControlSet\Services\PortProxy\<v4tov4|v4tov6|v6tov4|v6tov6>\tcp`, where netsh stores them. CI adds a real rule with netsh, finds it there, deletes it, and reads it gone.
- Any rule is the same counted WARNING (17/T1090), with each rule listed listen -> connect, whether its port is listening now and the IP Helper service's state. The empty key Windows leaves once rules are deleted is not a finding.
- A key that could not be read is a raised `NOT performed` row; on a standard-user token a refused key is a counted deferral. The check runs on both tokens.
- The tile states Section 17's verdict (WARN, as the section; NOT graded when it was not read), and the list-only fix triggers off the ledger.

### Defender on a standard-user token (Section 9): checked, not skipped
**Before.** `doze_sec_noAdmin.bat` jumped past the whole of Section 9 on a standard-user token with one "Defender cmdlets require administrator" line. Defender's real-time status, the policies that disable it, an EDR agent installed but stopped, exclusions and ASR rules were never reported on a standard-user run, and the Defender dashboard tiles read deferred. In both bats, a Defender query that failed printed `[SKIPPED] ... NOT evaluated` and raised nothing.

**Now.**
- Section 9 runs on both tokens; only Defender's detection history (`Get-MpThreatDetection`) is deferred, and counted. (Superseded by the detection-history entry above: that check is now a tool that runs on both tokens and defers by itself.) The dashboard tiles state Section 9's verdict on both tokens.
- `defender_core_check` and `defender_exclusions_check` take the token into account. A query refused to a standard-user token is `[DEFERRED - ADMIN REQUIRED]`, counted. Any other failure is a raised `NOT performed` row, unless Windows Security Center names another enabled antivirus, which is `[INFO]` naming it.
- A standard user's `Get-MpPreference` answers with "N/A: Must be an administrator to view exclusions" in place of each list. That text is a deferral, never an exclusion; on an administrator token it is a gap.
- **Measured on a runner:** `Get-MpComputerStatus` shows a standard-user token real-time, on-access and Tamper Protection as OFF while the administrator token reads them ON. On that token a FALSE for those three is not graded: real-time comes from Windows Security Center's own entry for Defender (absent on Windows Server, where it is a counted deferral), and on-access and tamper are deferred. A TRUE is trusted. The second CI round measured `Get-MpPreference` too: it shows that token `DisableRealtimeMonitoring` as SET on the same clean runner. On a standard-user token the disable flags are graded from their Group Policy values (readable by any account, and how a policy turns Defender off), the raw value Defender showed is printed, and the local settings are a counted deferral.
- The tiles state WHY a Defender check was not graded (refused to this token, another antivirus registered, or a failure) instead of guessing "a third-party AV may own protection". The disable-flags half has its own gap row, so the ledger never says core status was not checked when only the flags were.
- "Windows Security Center names no other antivirus" is said only when Security Center answered; where it could not be asked (Windows Server) the line says that.
- The ASR block, now reached on a standard-user token, raises its unread case (a deferral, a gap, or nothing when another antivirus is registered) instead of an unraised `[INFO]`.
- `edr_presence` asks the service manager (`sc.exe query`) about a service `Get-Service` cannot find: only its own 1060 means "not installed". A service this token cannot check is a counted deferral, or a raised gap when elevated.
- Found by the per-`goto` search of the no-admin bat, which also listed four smaller items for later (see `docs/design/backlog.md`).

### Office Trusted Locations: the "policy locations only" setting is read
**Before.** #285 did not read the Group Policy setting "Allow mix of policy and user locations". When that policy is Disabled, Office allows only Trusted Locations defined by policy, yet each location the user had set was still raised as a WARNING saying its macros run unprompted.

**Now.** The value (`allow user locations` under `Common\Security\Trusted Locations`) is read from Cloud Policy, Group Policy and, for the audit's own account, machine-wide Group Policy. A source that cannot be read stops a lower one deciding. When it is 0, a user-set entry is `[INFO]`, not in force; policy entries, and machine-setting entries (Microsoft does not say), are still graded. The three switch value names are now cited: Microsoft's page names the policies only, and the DISA Office STIG checks quote the ADMX value names.

### Office Trusted Locations and Trusted Documents (Section 13): a folder whose macros run unprompted is a finding
**Before.** The audit graded Office's macro settings but never read Trusted Locations. Microsoft documents that files in a Trusted Location skip Protected View, File Block and the block on macros from the internet, so a Trusted Location on Downloads defeated every setting the audit graded, unseen. Office's record of the documents whose macros a person enabled was not read either.

**Now.** `tools/office_macro_check.ps1 -Part Trust`, a second block in Section 13.
- Every Trusted Location is read from Cloud Policy, Group Policy, the user's setting and the machine-wide keys, for the audit's account and every other signed-in account.
- Any entry that is not one of Office's own defaults (Microsoft's tables for Access, Excel, PowerPoint and Word) is a counted WARNING (T1204.002). The owner decided that any non-default entry counts. The line names the app, the path as written, whether subfolders are included, where it was set, and a risky shape (Downloads, Desktop, Temp, Public, the profile, a drive, a network share).
- A network location while network locations are not allowed, and every entry under a policy that disables all trusted locations, are `[INFO]`, not in force.
- Each Trusted Documents record whose macros were enabled is listed with its path and date. One for a file in Downloads, Temp or an email-attachment cache is a WARNING: that is how most macro attacks begin.
- A key that cannot be read is a raised `NOT performed` row. Another account's registry refused to a standard-user token is a counted deferral.

### Proxy settings (Section 3): a proxy in effect is a finding, WinHTTP is read, and a failed read is a gap
**Before.** Section 3 listed `ProxyEnable`, `ProxyServer` and `AutoConfigURL` with no severity, so a proxy carrying every web request through someone else's server reached no ledger row. A failed read of Internet Settings printed `[OK] No proxy settings in registry`, and the HKLM line printed `[OK] Not configured` for a key it had not opened. It read only the audit's own account (an administrator's, when the audit is run from a separate admin account) and never read the machine-wide WinHTTP proxy that Windows Update and Defender use.

**Now.** `tools/proxy_check.ps1`.
- A proxy server or auto-config (PAC) script in effect is a counted WARNING (T1090) naming the account, the address and where it was read. The owner decided that any proxy counts, because one set by someone else reads or redirects all web traffic; one `[INFO]` line says who sets one on purpose. Automatic detection alone (the Windows default) and a `ProxyServer` value that is not switched on are `[INFO]`.
- For the audit's own account Windows is asked what is in force (`WinHttpGetIEProxyConfigForCurrentUser`). For other signed-in accounts (the owners of explorer.exe) the connection-settings record and the values are both read, and a proxy in either is graded.
- Group Policy `ProxySettingsPerUser=0` makes the machine's setting the one graded.
- The machine-wide WinHTTP proxy, asked of Windows (`WinHttpGetDefaultProxyConfiguration`) and read from the 32-bit record too, is its own WARNING.
- A key or record that could not be read, or one that does not parse, is a raised `NOT performed` row, beside any finding. Another account's registry refused to a standard-user token is `[DEFERRED - ADMIN REQUIRED]` and counted. When Windows cannot be asked for the audit's own account, the report says why.
- The accounts signed in at this PC could not be listed (a broken WMI query): a raised gap, on any token. `tools/office_macro_check.ps1`, which this list-reading code was copied from, had the same hole (only the audit's own account read, in silence) and is fixed the same way.
- `ThreatLists/ioc_registry.txt` no longer lists `AutoConfigURL`: Section 18h raised the same value a second time and contradicted Section 3 under a machine-wide policy. Section 3 now reads it for every signed-in account, on what is in force.
- CI plants a real per-user proxy in the runner's own HKCU and a real WinHTTP proxy, asks Windows, and restores both afterwards, failing the step if they are not gone. Beside the per-user plant is the record Settings leaves when a proxy is switched off, which must not raise.

### Other accounts' Run keys (Section 5): graded, a failed read is a gap, and signed-out accounts are read
**Before.** Section 5 listed the Run/RunOnce values of the accounts loaded under HKEY_USERS as `[INFO]` and graded none of them, so an encoded-PowerShell autorun in a second account was never a finding. A failed read of HKEY_USERS or of a key printed `[OK] No Run/RunOnce entries in other-user hives.` A `-notmatch '^PS'` filter hid any value whose name starts with "PS". The audit's own account was counted as "another". An account that was not signed in was never seen, although its Run keys fire at its next sign-in.

**Now.** `tools/persistence_eval.ps1 -Part OtherAccounts`, beside the existing HKCU/HKLM evaluation.
- Every other account's Run, RunOnce and Wow6432Node twins are graded with the rule HKCU's are, and a hit is a counted WARNING that names the account. The values are still listed as context.
- A key or an account's registry that could not be read is a raised `NOT performed` row, beside any finding. On a standard-user token, another account's registry refused is `[DEFERRED - ADMIN REQUIRED]` and counted: that registry denies other users by design.
- **Signed-out accounts, opt-in (`-readSignedOut`).** Off by default, refused with `-readonly`, elevated only, and warned before it starts: if shadow-copy storage is full, Windows deletes the oldest restore point to make room, and on a work PC security software or IT may raise an intrusion alert. With the switch, each signed-out account's `NTUSER.DAT` (or `NTUSER.MAN`) and its log files are copied into TEMP **from a Volume Shadow Copy** (`esentutl /y /vss`, built in), so the account's own file is never opened: a plain copy opens it, and a sign-in during that copy gets a temporary profile. The copy is mounted as `HKU\dz_sec_<pid>_<n>`, read, unmounted and deleted, one account at a time, after checking TEMP has room for it. A snapshot that fails is a gap for that account, never a fallback to a plain copy. A run stopped halfway leaves a mounted copy and a temp folder; the account's next sign-in is unaffected. The next run removes both (a `-readonly` run names the mount instead of unloading it), and `tools\unload_audit_hives.ps1` does it on its own. The copy folder is made fresh, admits only Administrators and SYSTEM, and is never followed if it is a link. Section 18's LOLBin listing sets aside the audit's own `esentutl` calls by their exact shape and says how many. Without the switch, signed-out accounts are named as not read.
- A profile entry with no registry file (a deleted profile folder) is `[INFO]`, not a gap. On a standard-user run each signed-out account is `[DEFERRED - ADMIN REQUIRED]` and counted; on a `-readonly` run it is named as not read.
- A finding shows the raw value (`%USERPROFILE%\...`), not the auditing account's expansion of it. A failed IFEO read is now a raised gap, no longer followed by the all-clear line.
- The HKCU/HKLM Run-key loop no longer skips a key it could not read: that is a raised gap too.

### Registry IOC match (Section 18h): a key that could not be read is named and raised
**Before.** Each `ioc_registry.txt` entry was looked up inside an empty `catch{}`. A listed key this account could not read, and an entry under a hive the check cannot read, were dropped without a word, and the block printed `[OK] No suspicious registry IOC matches.` On a machine with no registry at all (the Linux CI run), every lookup failed and the block still printed `[OK]`.

**Now.**
- An entry whose key could not be read is named with the reason, and raised as `Registry IOC match NOT performed in full`, beside any match. An entry under any hive other than HKLM or HKCU is named the same way.
- A key that does not exist is an answer, as before.
- A refusal is a gap on every token, standard user included: each key the shipped list names is one a standard user can read, so a refusal is a deny rule on the key, which is the shape that hides persistence, not a limit of the token.
- A value is matched by its exact name from the key's own value list. `Get-ItemProperty -Name` accepted wildcards.
- The comment filter's caret was eaten by cmd, so any list line containing `#` anywhere was skipped as a comment. It is now anchored, in 18h and in the same filter in 18b-18e. A line of spaces is no longer read as an entry.
- `tests/section18_gaps.ps1` now holds 18h to "NOT performed in full" where there is no registry, and to no unread key on Windows with the shipped list.

### Office macro policy: a setting that could not be read is no longer "defaults apply"
**Before.** Section 13 read each Office application's `VBAWarnings` and `blockcontentexecutionfrominternet` with errors silenced, and skipped any Office version whose key it could not see. A key this account could not read was therefore "not set", and the block printed `[INFO] No explicit per-app macro settings found ... platform defaults apply`. It read Group Policy and the user's own setting, but not Cloud Policy, and it did not read Project or Visio.

**Now.** `tools/office_macro_check.ps1`.
- It reads three sources in the order Office applies them: Cloud Policy, then Group Policy, then the user's own setting (Microsoft: Cloud Policy settings take precedence over Group Policy). The source that holds the value decides, and the line names it. A lower source that disagrees is `[INFO]`, never a grade.
- A source above the deciding one that could not be read is a raised `NOT performed` row: what is in force is then unknown. A finding and a gap are both raised.
- `VBAWarnings=1` (every macro runs without asking), `blockcontentexecutionfrominternet=0` (the block on macros in files from the internet turned off), and a value Office does not define each print a `[WARNING]` line, and together raise the one counted row "Office macro protection weakened". These lines used to print the application's name before the tag; they now open with it.
- It reads every Office version present under any source, so a policy written before Office was first started is still read. The applications are the seven Microsoft's internet-macro block covers (Word, Excel, PowerPoint, Access, Publisher, Visio, Project). Outlook is no longer graded on two values it does not use; its own macro setting is not graded (Microsoft does not document that value's registry meanings). Office 2013 and 2010 settings get an `[INFO]` line: those versions predate the internet-macro block.
- The settings are per user, and a household PC is usually audited from a separate administrator account. The audit's own settings are read and named. When elevated, it also reads the settings of every other account signed in at the PC, through that account's own registry, and its lines name the account. A signed-in account whose registry could not be opened is a raised gap. On a standard-user token another account's registry is out of reach: a session it cannot identify is counted as `[INFO]`, and an account it can name is declared `[DEFERRED - ADMIN REQUIRED]`. The user's own settings are never deferred.

### The ransomware-extension walk and two file listings: a folder that could not be read is no longer an all-clear
**Before.** Section 18's ransomware-extension check, a CRITICAL finding, walked the user profile, `Users\Public` and TEMP with errors silenced: a folder it could not read was dropped and the block printed `[OK] No files with known ransomware extensions`. The browser credential-store and token-cache listings did the same.

**Now.** `tools/file_walk_check.ps1 -Check RansomExt|TokenCache|CredStores`, the walker already used for the TEMP checks.
- Each of the three ransomware folders is walked on its own; a folder that is missing or could not be read is named and raised as `NOT performed in full`, beside any finding.
- The finding keeps its wording and CRITICAL row, and lists the files by name. A file is matched by its extension, so a name that only contains a ransomware word ("lockbit-report.txt") is not.
- The walk goes three folder levels deep, as before, and now says so: deeper files were never examined, and the line no longer lets that pass unsaid.
- It now also looks inside hidden folders, including the profile's `AppData`, which the old walk never entered. Links in the profile (the legacy `Application Data`-style junctions) are not followed, and one `[INFO]` line names them.
- Those junctions deny their own listing to everyone, by Windows' design, and Windows PowerShell 5.1 could not tell that they were links. The first Windows run of this walk counted all 19 in the runner's profile as folders it could not read, a false gap that would have been raised on every PC. A folder that is a reparse point is now classified by its reparse tag, read from its parent's listing, so the junction's own ACL never applies. A tag that cannot be read is a named gap.
- The two listings stay `[INFO]` (context to correlate, not findings). A store or cache that is there and cannot be read is a raised gap; one that does not exist on the PC is an answer.

### Remote-access tools are now findings
A running or installed remote-access tool (AnyDesk, TeamViewer, ScreenConnect, RustDesk, Splashtop and others) was printed and counted nowhere.

**Before.** Three checks did this job, and none reached the findings count or the exit code:
- **Section 4** matched nine product names as substrings anywhere in the process list, so "Atera" matched a process or path containing "Lateral". Matches were printed untagged.
- **Section 17** asked for processes by product name. ScreenConnect runs as `ScreenConnect.ClientService` and Splashtop as `SRService`, so most products were missed. A hit printed `[RMM RUNNING]`.
- **Section 17** searched the installed-programs list with errors silenced. A failed read printed `[OK] No unexpected RMM software found.`; a hit printed `[RMM INSTALLED]`.

**Now.** `tools/rmm_check.ps1` runs once, in Section 4, from that section's own process snapshot and the Uninstall registry keys.
- A running tool and an installed tool are each a counted WARNING (the owner's decision). The line names the product, the file, its PID and who signed it; an installed copy names its version and publisher.
- Process names are matched from their start, so the portable and quick-support forms (`AnyDesk (1).exe`, `TeamViewerQS.exe`, RustDesk under its download name) are found, and also by the product's own install folder. Program names are matched at word edges. A name that only contains a product name ("Lateral") is never a match. LogMeIn Hamachi, a VPN, is not graded as remote control.
- A snapshot or an Uninstall key that could not be read is a raised `NOT performed` row, beside any finding.
- Section 17 states Section 4's result instead of measuring again.

**Behaviour change to know about.** Someone who installed one of these tools on purpose now sees a WARNING on every audit. The line says these are legitimate products, and `tests/benign_corpus.txt` catalogues the case.

### Event logs, the accessibility backdoor checks and OpenSSH: a log, key or service that did not answer is no longer an all-clear
A search of every staged PowerShell block in the scripts found 15 where a failed read still printed `[OK]`. This fixes the six where a miss costs most; the rest are listed in `docs/design/backlog.md`.

**Before.**
- **AMSI-bypass traces and Event 7045 service installs (Section 18), and the Script Block listing (Section 16):** an event log that could not be read printed `[OK] No AMSI bypass patterns`, `[OK] No suspicious service installations` or `[OK] No PS Script Block events found.`
- **Accessibility IFEO debugger (Section 13, read again in Section 17 and a third time by the dashboard):** a registry key that could not be read printed `[OK] No IFEO Debugger hijacks`. Section 17 also printed `[OK] No ... detections on record` when Defender could not be asked, and printed nothing when `sethc.exe` or `utilman.exe` was missing.
- **OpenSSH Server (Section 18, and a raw dump in Section 10):** a service manager that did not answer printed `[OK] OpenSSH Server not installed.`

**Now.**
- **`tools/event_scan_check.ps1`** reads the three event checks. "No matching events" is an answer; anything else is a raised `NOT performed` row. `[OK]` says how many events were read, and the AMSI check adds that an empty log is weak evidence when Script Block Logging is off.
- **`tools/accessibility_backdoor_check.ps1`** reads the IFEO keys once, in Section 13. Section 17 and the dashboard state that verdict. A key that could not be read is raised beside any finding. Defender's history is always asked; a failed query is a gap when Defender is the active antivirus and is said as "not consulted" otherwise. A missing accessibility binary is a WARNING; a signature that could not be read is a gap.
- **`tools/sshd_check.ps1`**: only the service manager's own "does not exist" (`sc.exe` exit 1060) reads as not installed. Section 10's raw dump no longer prints a verdict.
- Existing findings keep their wording and ledger rows.
- The AMSI check sets aside its own script block by exact path. The tool file holds every pattern it searches for, and PowerShell logs a script as it starts.

**Behaviour changes to know about.**
- On a standard-user token, a denied event log or service query is counted as deferred, as other system-level reads already are.
- Section 17 no longer prints the IFEO value itself; it points to Section 13, which lists it.

### RDP and the three file walks: a key or folder that could not be read is no longer an answer
These were the last four rows of the silent all-clear table in `docs/design/backlog.md`.

**Before.**
- **Section 10, RDP:** a failed read of `fDenyTSConnections` fell through to the NLA read and could print `[OK] RDP enabled with NLA.` without knowing whether RDP was on. Only the local setting was read; a Group Policy value, which is the one in force, was ignored. The tile re-read the registry and the fix keyed off the tile's text.
- **Section 14, alternate data streams in TEMP, and Section 17, large HTML/HTA in TEMP and recent Outlook `.msg`/`.oft`:** each walk silenced its errors, so a folder or file that could not be read was dropped and the block printed `[OK]`.

**Now.**
- **RDP:** `tools/reg_policy_check.ps1 -Check Rdp`.
  - The Group Policy value decides when it is set, otherwise the local value. The line names which one answered, and says when the two differ.
  - A key that could not be read, or a value Windows does not define, is a raised `NOT performed` row. A missing `fDenyTSConnections` is its own WARNING.
  - The service state and a listener on 3389 are printed as context and never decide.
  - The tile reads Section 10's verdict. The NLA fix triggers off the ledger, and is not queued when Group Policy is what switches NLA off: a local change would have no effect.
- **The walks:** `tools/file_walk_check.ps1 -Check TempAds|TempHtml|OutlookMsg`.
  - Findings keep their wording and rows.
  - Folders or files that could not be read are counted, named and raised as a `NOT performed in full` row, beside a finding or alone, on either token. These are the user's own folders, so a denial there is never deferred as "needs administrator".
  - A folder or file that "was not found" a moment after it was listed counts as ordinary churn only when its parent no longer lists it. A name Windows lists but will not open (a trailing dot or space) is raised as unread.
  - A missing TEMP folder is a gap. A missing Outlook folder is `[OK] No Outlook data folder for this user`.
  - A run that never reaches its end raises a `produced no verdict` row.
  - A path too long to print whole keeps its start and its end, so the file name is never the part cut off.

**Behaviour changes to know about.**
- Each walk has a time budget: 180 seconds for the stream check, 60 for the other two. Running out is a raised `NOT performed in full` row, never `[OK]`. Before, a very large TEMP had no limit and no statement.
- Junctions and symbolic links are not followed. Each one skipped is counted and named in an `[INFO]` line. The old walk followed them.
- Hidden and system files are now included.

### Winlogon, AppInit_DLLs, Script Block Logging and UAC: a failed read is no longer an answer
The retrospective's backlog listed five dashboard tiles that re-read the registry. The section lines behind them had the same hole. The backlog missed those because each is a two-line block, with the silenced read on one line and the verdict on the next, and the search was per line.

**Before.**
- **Section 5, AppInit_DLLs:** a failed read printed `[OK] AppInit_DLLs empty.`
- **Section 13, UAC:** two failed reads printed `[OK] UAC enabled with elevation prompt.` The raw dump above it raised "value MISSING" whenever `reg.exe` failed for any reason.
- **Section 5, Winlogon Userinit and Shell:** a failed read printed an unraised `[SKIPPED]`.
- **Section 11, Script Block Logging:** a failed read printed "NOT enabled", a finding the tool had not observed.
- **The tiles contradicted their sections.**
  - A failed Userinit or Shell read was `CRIT ... MODIFIED:` with no ledger row.
  - A failed AppInit read was PASS.
  - `ConsentPromptBehaviorAdmin` 1, 3 or 4 was `WARN not fully hardened`, while Section 13 printed `[OK]`.

**Now.** `tools/reg_policy_check.ps1` grades all three sections with the four-state registry reader from the WDigest fix.
- **What an absent value means is decided per value:**
  - A missing Userinit or Shell is a WARNING, because they exist on every Windows.
  - A missing or blank AppInit_DLLs is `[OK]`.
  - No logging policy key is the ordinary "not configured" finding.
  - A missing UAC value keeps its "value MISSING" row.
- **A key that could not be read** is a raised `NOT performed` row in each check.
- **Existing findings** keep their wording and rows.
- **Userinit** is judged against this PC's own Windows directory, not a hardcoded `C:\Windows`.
- **A set AppInit_DLLs** stays CRITICAL, and now says whether Windows is configured to load it.
- **The tiles** read the sections' verdicts.
- **The four fixes** trigger off the ledger.

**CI.** It plants the benign and malign twin of every state through the real registry reader.

### WDigest and the NTLM level: absent is the default, unreadable is a gap
**Before.** Section 12 could print an all-clear from a failed read, and the dashboard could contradict the section.
- **The evaluated lines.** They read `UseLogonCredential` and `LmCompatibilityLevel` with `-EA SilentlyContinue`. A read that failed and a value that was simply absent both came back empty, and empty printed `[OK]`.
- **The raw dump above them.** It did the same in cmd: `reg query ... 2>nul`, then `if errorlevel 1 echo [OK]`.
- **The dashboard tiles.** They re-read both values. For NTLM, the tile contradicted its section: level 3 or 4 was `[OK] NTLM level 3 (NTLMv2)` in Section 12, but `WARN NTLM partially hardened` on the tile, with a queued change to level 5. That change can break sign-in from an old NAS or printer, for a value that is the Windows default.

**Now.** `tools/cred_settings_check.ps1` tells four states apart: value present, value absent under a key that was read, key does not exist, key could not be read.
- **Absent stays an answer.** WDigest caching is off by default on Windows 8.1 and later, and an unset NTLM level is level 3.
- **Findings.** WDigest 1 is the CRITICAL and NTLM 0-2 the WARNING, with wording and rows unchanged. Any other nonzero WDigest number is CRITICAL too. A value stored under another type cannot dodge either.
- **Other values.** A WDigest value that is not a number, or an NTLM level outside 0-5, is a WARNING that names it.
- **Gaps.** A key that could not be read is a raised `NOT performed` row. So is a missing `Lsa` key, since that key exists on every Windows.
- **Tiles.** They read Section 12's verdict.
- **Fixes.** They trigger off the ledger. The NTLM fix now states its undo (restore the level the audit read) and warns what level 5 can break. Level 3-4 queues nothing.

**CI.** It plants every state through the real registry reader on throwaway keys, the benign twin (level 3) beside the malign one (level 1).

### Retrospective: the silent-all-clear sweep is not finished
A three-pass retrospective checked the project's claims against the code.
The claim that every check whose failed query read as clean had been fixed
was wrong: the sweep had only looked for lines that printed `[SKIPPED]`.
Six section lines (WDigest, NTLM, RDP, and three file walks) and eight
dashboard tiles that re-measure the registry are still as they were, in both
scripts. Nothing changes in behaviour here; they are now listed, with line
numbers and the caution that an absent registry value is a real answer, in
`docs/design/backlog.md`. CLAUDE.md gains the four lessons of the last
eleven pull requests that it did not hold: a failed query that reads as
empty reads as clean; weigh sources only when they measure the same thing;
defer the command that needs administrator, never the section; and a branch
whose pull request has merged is not that pull request any more.

### The WinRM check: a service that could not be queried is a gap
**Before.**
- Section 10 read `Get-Service WinRM -EA SilentlyContinue`. When that query failed (a broken service manager, a denied query, a cmdlet that would not load), it printed `[OK] WinRM not running.` without having looked, and remote-PowerShell exposure (T1021.006) read clean.
- The dashboard ran the query again.
- The fix keyed off the dashboard's wording.

**Now.** `tools/winrm_check.ps1` reads `Get-Service`.
- **Running** is the WARNING finding, with the wording and row unchanged.
- **Get-Service fails:** the service manager is asked by name, and only its exit code is read, because the text `sc.exe` prints is localized:
  - 1060 means the service does not exist, which reads `[OK]` not present;
  - 5 (access denied) on a standard-user token is a counted deferral;
  - anything else is a raised `NOT performed` row that prints what each probe said.
- **Listeners** on TCP 5985/5986 are printed as context and never decide.
- **Dashboard and fix:** the tile reads the section's verdict, and the fix triggers off the ledger.
- **CI:** measures the runner and drives a service name that does not exist through the real readers.

### The firewall and SMBv1 checks: a state that could not be read is a gap
**Before.**
- Section 8 read `Get-NetFirewallProfile -EA SilentlyContinue` and Section 10 read `Get-SmbServerConfiguration -EA SilentlyContinue`. When either query failed, the check printed `[SKIPPED] ... unavailable` and raised nothing. For SMBv1 that happened on every standard-user run, because the cmdlet needs administrator.
- The firewall query read the LOCAL policy store, so a Group Policy that turned a profile off was not seen.
- The dashboard ran both queries again for its tiles.
- The remediation script queued its fixes off the dashboard's wording, not the ledger.

**Now.**
- `tools/firewall_state_check.ps1` grades the EFFECTIVE profile state from `Get-NetFirewallProfile -PolicyStore ActiveStore`. A disabled profile is the CRITICAL finding, with the wording and row unchanged.
  - The `HNetCfg.FwPolicy2` COM API decides only when ActiveStore cannot be read, and the verdict says so: Microsoft documents that it reads the local setting, which Group Policy can override. Where the two disagree, the difference is printed as INFO and not graded.
  - A stopped `mpssvc` service is its own CRITICAL row, with its own fix: start the service and set it to Automatic.
- `tools/smb1_check.ps1` lets the SMB server configuration decide, because it is what the server accepts.
  - A component that is installed but configured not to accept SMBv1 (a documented mitigation) reads `[OK]`, with the removal advice as INFO.
  - The optional feature decides only when the configuration cannot be read. An installed component is then a WARNING that says the setting was not seen, never the CRITICAL.
  - A feature query that lists nothing is no answer.
  - The registry value is printed as intent and never decides.
- A state neither tool could read is a raised `NOT performed` row with its own wording, or a counted deferral when an access-denied standard-user token explains it.
- The tiles read the sections' verdicts and say `NOT graded` rather than PASS.
- The two fixes trigger off the ledger.

**CI.**
- Measures every source on the runner and drives the failures through the real readers: a service that does not exist, no profile source, and a CIM class that does not exist.
- Plants SMBv1 on the runner, then restores it.
- The standard-user job states what each check did on that token.

### Secrets audit: no keys or passwords; personal names taken out of test data
The repository was audited for exposed credentials in four passes. Two scanners ran: a credential-pattern scanner (cloud and service API keys, private-key blocks, JWTs, credentials in URLs, password assignments, `-AsPlainText`, `net user ... /add`, auth headers) and detect-secrets 1.5.0 (high-entropy strings). The passes:
- both scanners over the 125 tracked files;
- both over all 1152 blobs reachable from the 257 commits on every branch, plus every commit message;
- a check of every file name ever committed.

No secret was found:
- every high-entropy hit was a registry path, a Windows AutoLaunch value name, or the throwaway password CI uses to build its password-protected test archives;
- no key, certificate or password-database file has ever been committed;
- the workflows use no repository secrets;
- the CI standard user's password is generated fresh on every run.

The audit did find the owner's Windows username and PC name in self-test fixtures copied from field reports, on 25 lines in 9 files. They are now `alice` and `DESKTOP7`, and every affected self-test prints the same output as before. Published history was deliberately not rewritten, so older commits still contain the original names.

### The Guest-account check: accounts that could not be read are a gap
Section 2 read `Get-CimInstance Win32_UserAccount ... -EA SilentlyContinue`,
so a CIM query that failed printed `[OK] Guest account is disabled or
absent.` having looked at nothing -- a broken or tampered WMI repository
turned an enabled Guest account into an all-clear.
`tools/guest_account_check.ps1` asks two independent sources (CIM, then
`Get-LocalUser`), names the one that answered, says "disabled" and "absent"
apart, and only when neither could be read -- or both returned no accounts,
which never happens on Windows -- prints a raised `NOT performed` gap. The
enabled-Guest wording and ledger row are unchanged. CI pins the runner's
state from each source alone and drives the failure through a CIM class that
does not exist.

### The C2 named-pipe checks: a pipe list that could not be read is a gap
The Cobalt Strike (Section 17) and Sliver / Havoc / Brute Ratel (Section 18)
pipe checks wrapped `Get-ChildItem \\.\pipe\ -EA SilentlyContinue` in a
`try/catch`. With errors silenced a failed listing is not an exception, so
the catch never ran and the check printed `[OK] No Cobalt Strike default
named pipes.` having looked at nothing -- and the catch's `[SKIPPED]` would
have raised nothing anyway. The dashboard tile re-listed the pipes with a
shorter pattern list than the section's and graded a hit CRIT where the
section raised WARNING. `tools/named_pipe_check.ps1` lists with `-EA Stop`,
keeps both sets' patterns, wording and ledger rows, gives a failed listing its
own gap row, and writes the state the tile now reads. CI drives the failed
listing through the real reader with a pipe directory that does not exist.

### New accounts and WMI persistence: a read that failed is a gap, never an all-clear
Found by hunting the false-all-clear class this project bans, with no field
report behind it.

- **New local accounts (4720) and privileged-group additions (4732), Section
  16.** The section itself read the Security log with `-EA SilentlyContinue`,
  so an elevated run whose read failed printed `[OK] No new local account
  creation events (4720).` having checked nothing, and the dashboard tiles
  re-read the log the same way and printed PASS. `tools/account_events_check.ps1`
  now opens the log first, so "could not be read" is never "no events": that
  is a raised `NOT performed` gap for an administrator and a deferral for a
  standard user. The tiles read its state.
- **WMI permanent subscriptions (T1546.003), Section 17.** A query that failed
  printed `[SKIPPED] ... NOT performed` through `:dz_ps_scan`, and `[SKIPPED]`
  never raises -- so a broken WMI repository, a known way to hide a
  subscription, reached neither the ledger, the verdict nor the exit code.
  The dashboard tile re-ran the query with errors silenced, printed PASS when
  it failed, and graded a hit CRIT where the section raised WARNING.
  `tools/wmi_subscription_check.ps1` keeps the section's three checks, its
  allowlist and its tables, gives a failed query its own gap marker (so the
  row never reads "Non-default WMI EventFilter" for a query that found
  nothing), and the tile reads its state.

CI drives the failed-read path of both through the real readers, with a log
and a namespace that do not exist.

### The log-clear check prints its times with their UTC offset
Between two WIN11-02 reports the same Security-log clear read 23:00:23 in one
and 02:00:23 in the next: the VM's time zone had been misconfigured and then
corrected, and nothing on the line said which clock it was on. The times
`log_clear_check` prints (the clear, the install date, the rename) now carry
the offset, e.g. `2026-10-18 02:00:23 +03:00`, so two reports of the same
record can be compared. Other tools' time formats are unchanged.

### The CBS log is read fast enough for the budget to cover it
The re-run after the gap fix scored clean -- no "corrupt system binary" row,
the gap worded as a gap -- and showed the gap itself again: on WIN11-02 the
system-file check ran out of its 20 s budget on both runs, so part of
Windows' own corrupt-file record was never read there. The cause was the
reader, not the budget: it walked the log one line at a time in PowerShell,
three `IndexOf` calls and a clock read per line. A 150 MB CBS-shaped log took
11.3 s under pwsh 7 that way (Windows PowerShell 5.1 is slower still). The
reader now scans 4 MB chunks, finds each phrase with .NET's ordinal
case-insensitive `IndexOf` (the old filter's own rule) and widens each hit to
its line: 1.0 s for the same log. The first attempt, one regex anchored to the
line start, backtracked across every noise line and was only 2.4x faster.
Found by the review before the push: hits go into the shared list as each
chunk is scanned, so a read that fails part-way -- a bad sector, the very
thing this check reports on -- keeps the corrupt-file lines it already found;
lines end at CR or LF as `ReadLine` split them; and a file with no line ends
stays bounded and budget-checked. The budget stays 20 s; every run now prints how many MB it scanned in how many
seconds, CI proves a 150 MB log is read in full within the default budget on
5.1 with its last line found, and the self-test drives the reader through
real files: chunk edges, LF, CRLF and CR-only, a last line with no newline, a
file with no line ends, a failure part-way that keeps its hits, and a fake
clock for the cut-short path.

CI then showed what I had not predicted: the runner's REAL CBS logs read at
64.3 MB in 12.4 s, about 13 times slower per MB than the synthetic fixture on
the same runner. Before deciding anything, a read-only CI step now measures
each real log cold and warm, with its NTFS compression flag and the tool's own
scan time, and prints whether the time is the disk or the scan; the tool's
`Scanned` line also names the slowest file, so a field run says where its
budget went.

### A time budget that ran out is a gap, never "a corrupt system binary"
The re-run on a freshly built WIN11-02 (the owner's template, 2026-10-24)
completed with no CRITICAL, and its ledger held a row the report did not
support: "Windows servicing recorded a corrupt system binary that was never
repaired" (T1554). Section 13 had printed only `[BUDGET] 1 CBS log file(s) cut
short` and an `[INFO]` line -- no corrupt file at all. `cbs_integrity_check`
raised its FINDING severity when its 20 s budget ran out, so the bat filed
missing coverage under the finding's wording. Nothing caught it: Section 13
had other findings, so the per-section gates were satisfied; `[BUDGET]` is
not a severity tag, so no tag-reading lint saw a raised gap; and the CI step
accepted a WARNING marker on the runner "because the runner may run out of
budget" -- the branch that accepted the misworded row. Budget exhaustion now
prints `[WARNING] System-file integrity check NOT performed in full ...`,
raises through the gap marker, and never prints the all-clear; CI drives both
budget paths through the real reader and a clean runner may write no finding
marker at all. The review found the same hole one branch over: a CBS log
that could not be opened beside a readable one printed an `[INFO]` line
under an `[OK]`; it is a raised gap now too.

The same run showed an ADVISE explaining the wrong account: the OpenAI Codex
sandbox entry matched every hidden-account line, so cloudbase-init's line
carried a note about CodexSandbox accounts. For the check written for someone
who may be in danger, an ADVISE now names only lines that list exactly the
accounts it knows; `cloudbase-init, <anything else>` gets none.

Misses first, against the predictions written before the results: 11 rows,
not 8-10 -- BitLocker off and Sticky Keys on (known VM classes I left out)
and the T1554 row above. Held: no CRITICAL, exit 4 (reboot pending), the
template's log clear read as image preparation, field_test OK, Defender on,
LSA Protection on, PSv2 disabled. The clone was installed seven days after
the template's clear, which is why the review's suggested lower bound on the
date was declined: it would have read this real image as CRITICAL.

### A log cleared while a Windows image was being prepared is not graded as an intrusion
The second-machine run on WIN11-02 completed this time and raised one
CRITICAL: "Security event log was CLEARED ... Treat as active compromise",
with the dashboard telling the owner to isolate the machine and image its
drive. The records said otherwise. The 1102 and three 104 records (System,
Application and Setup cleared within 20 ms) were written by the built-in
Administrator under the computer name WIN-EIH5CPD9P56 -- Setup's random name
-- before cloudbase-init renamed the VM WIN11-02. The owner confirmed it is
their own image. An image build clears every log before capture; an intruder
covering tracks does not rename the computer afterwards.

`tools/log_clear_check.ps1` now grades both events and reads the name of the
computer each record was written under. A clear under this PC's own name
(NetBIOS or DNS host name, any case) stays CRITICAL. A name alone is not
enough, though: an owner who renames DESKTOP-XXXX months after buying it
moves the name, not the history, and a real clear made before that rename
would have read as image preparation (found by the review, before the push).
So a clear is graded as image preparation only when every record names
another computer AND it was made no later than 24 hours after the OLDEST
install date the PC records AND the PC was not renamed more than 24 hours
after that date (an image is cleared before the clone's first boot sets the
install date, and the first-boot rename follows within minutes). The second
review found why "oldest" matters: a feature update resets
`Win32_OperatingSystem.InstallDate` while the Security log carries over, so
with the current date an owner's rename plus a routine upgrade would have
turned an intruder's earlier clear into image preparation. The tool now takes
the oldest of that value and each `Source OS (Updated on ...)` key's
InstallDate, and a real Security-log clear on the CI runner is pinned
CRITICAL.

Measured on CI, unprompted: GitHub's own runner image is the same shape.
Packer cleared every log at 21:17:38 under the build name `pkrvm7m03zjoygf`,
and the clone's install date is 21:45:34, 28 minutes later; the runner
grades `sec=prep`. On main that clear was CRITICAL and took a TOP FINDINGS
slot, so moving it down surfaced a finding with no analyst note (Process-
creation command-line logging DISABLED), which the full-run job caught; it
now has one. It is then a WARNING that names both names and the install date,
asks whether the PC was ever called the old name while in use (if so: a
compromise), and says to treat it as one if the reader did not build the
image or get it from a trusted source -- still counted, never silenced. An
unreadable install date, a record with no computer name, or no name of our
own to compare keeps it CRITICAL. Every Event 104 now names the log it
cleared, since a cleared Sysmon or PowerShell log is not the routine
System-log clear, and the ledger row reads "Event log cleared (Event 104)".
Dates print as `yyyy-MM-dd HH:mm:ss` whatever the culture (the first draft
printed `10.17.2026` on de-DE).

Found while reading: the dashboard tile re-read the Security log itself with
`-EA SilentlyContinue`, so an elevated run whose read failed printed PASS
"Security event log has not been cleared" having checked nothing. (The first
draft of this entry said a standard user saw that PASS; it did not -- on
`doze_sec_noAdmin.bat` the tiles sat inside the dashboard's admin gate.) The
tiles now read the section's state, outside that gate, so a standard user
sees NOT graded (deferred) for the Security log and a real verdict for Event
104; the standard-user path runs the check too (the System log is readable
there). An unreadable Security log is a raised gap for an administrator and a
deferral for a standard user; an unreadable System log is a raised gap on
either token; and a tool that ran but wrote no verdict is a raised gap, not
an ungraded tile.

Misses first, against the predictions written before the results: exit 8 and
10 rows, not 0-2 and 3-6 (the image-prep clear, and the cloud image's own
agents); LSA Protection read ON, not off; the unknown lines came from the
cloud image (cloudbase-init's hidden account, unsigned QEMU-GA and
cloudbase-init services, the build-time clear), not from the preview build.
Held: the run completed from a fresh ZIP (the CRLF fix works on a real
download), PowerShell v2 disabled, Defender on with 6-day-old signatures. The
three cloud-image lines are catalogued in `tests/benign_corpus.txt`.

### A downloaded ZIP runs; an LF-only bat refuses instead of dying at a goto
The owner's first second-machine run stopped at INIT 8: `The system cannot
find the batch label specified - runonce_done`. The label is there. The copy
came from GitHub's Download ZIP, and the repository stored every file with
Unix (LF-only) line endings and had no `.gitattributes`, so the ZIP's batch
files were LF-only -- and cmd.exe cannot find `goto` labels reliably in such
a file. Nothing on that machine changed (a read-only run that stopped in
INIT), but no audit ran either. CI had never run a bat from a ZIP: the stick
script converts line endings, and the readonly job asserted the archive's
bat was LF-only only to prove that conversion. The path CI exercised was not
the path a person takes.

The bats and the threat lists are now STORED with CRLF (`.gitattributes`
`-text`), so every route hands them over that way byte for byte: a clone,
the Download ZIP, and the raw.githubusercontent.com link the self-update check
prints (a review before the push found that link would still have served an
LF-only bat had the repo only converted on checkout). Both bats check their
own line endings before their first `goto` and, on any bare LF, print
`[FATAL] ... LF-only line endings ...`, name the fix and exit 1, having
written nothing. CI fails on a bare LF in any stored or archived bat or list,
and runs an LF-only copy of each bat to see it refused.

### The tool can travel as a read-only ISO image
`tools/make_usb_stick.ps1 -Iso <file.iso>` builds the same copy the stick
gets -- the harness and the checker left off, text files CRLF, no Mark of the
Web, every file read back -- into an ISO image with Windows' own IMAPI2 (ISO
9660 + Joliet + UDF; nothing to install). On the PC, right-click > Mount
mounts it read-only, so nothing there can change the tool while it runs, and back home
`-Iso <file> -Verify` checks the image's one SHA-256 against the manifest
kept on the laptop (`[OK]`; `[WARNING]` changed, exit 1; `[UNVERIFIED]`, exit
2). The owner asked for a bootable image too and chose to have it later, with
the offline audit mode that would make booting useful: today a booted image
would audit itself, and booting other media can push a BitLocker PC into
recovery. So the image is never bootable, and that is enforced by reading the
volume descriptors of the image just written -- a boot record fails the build
-- and by a self-test that finds no boot-image name in the script.

Found while planning it: files on a mounted image are marked ReadOnly (the CI
step measures and prints it), and
`Copy-Item` copies it, so the IOC lists `threat_list_seed` copies into the
runtime folder would have come out read-only and `-updateTTP` could never
have refreshed them. The seed now clears the attribute on its own copies.

A read-only review before the push found that `-Iso -Refresh` would have
deleted any file at the path -- someone's other `.iso`, or a changed image
that is evidence -- so it now replaces only an image this laptop made that is
still exactly what it made. It also found a rollback (an older image put back
read `[OK]`): making an image now retires every earlier manifest for that
path, and `-Verify` calls an older image older. The image's file count is
checked against what was staged, IMAPI2's objects are released before the
staging folder is removed, and the stream copy cannot run past the size IMAPI2
reported. The bats' fallback copy of the lists (used only when
`threat_list_seed.ps1` is missing) clears ReadOnly too.

CI runs the read-only field test from the mounted image, built from the
LF-only, marked download it already used for the stick: writes to the image
are refused, the audit passes every proof line from it, the runtime lists come
out writable, and a one-byte change to the image reads changed or UNVERIFIED.

### A process-isolated Windows container is graded inside its own container
A process-isolated Windows container (the default on Windows Server) runs its
own smss, csrss, wininit, services and lsass on the host. Section 4's parent
rules -- one wininit, services and lsass, all in session 0 -- flagged every
one of them: on a container host, six WARNINGs and a ledger row for a
healthy machine. The corpus entry for it had no proof.

Measured first, on a windows-latest runner (build 26100, Docker 29.7.2,
Nano Server ltsc2025, `--isolation=process`). Misses first: I predicted the
container's processes would report a `\\?\Volume{...}` image path the host
could tell apart. They report the container's own view,
`C:\Windows\system32\lsass.exe`, so **the path cannot tell a container from
the host**. And the container did not get a new session number above the
desktop's: it got session 1, with its smss.exe in host session 0 under the
host's smss. What does separate them is the kernel: every container process
carries a non-zero server silo ID (484 on that run), read with
`NtQueryInformationProcess(ProcessMembershipInformation)` through a
limited-information handle, while every host process reads 0. The silo is
the kernel's record, not a name a process picks -- but an administrator can
run a container and SYSTEM can create a silo, so it is a guard against
reporting a real container as an intrusion, not a barrier against an
administrator (THREAT_MODEL says what that leaves).

`tools/masquerade_check.ps1` now credits a process to a container only when
the kernel reports its silo, the creation time read through the same handle
matches the snapshot (a reused PID is never credited), every system-named
process in its session belongs to that same silo (one host process there, or
a system process that could not be read, and the session is not credited at
all), the session has a container's shape (one csrss and one wininit of that
silo, services and lsass started by that wininit, and a smss of that silo in
session 0 under the host's smss -- one process alone in a silo is not a
container), and the Host Compute Service (vmcompute.exe, session 0,
System32) is running. LsaIso.exe is never credited: a container runs no
virtualization-based-security trustlet. A credited process
is graded within its container: one of each per container, in the
container's own session. The report names each container in an `[INFO]`
line. The kernel is asked only when a one-of-each name runs outside session
0 (a container's never run in session 0), so a machine without one compiles
and opens nothing, and a session-0 impostor never gets a container note. Where the kernel cannot answer (builds before Windows 11 22H2
and Server 2025, or a token that cannot open the processes), every line
stays and the report says container membership could not be read.

Proven in both directions: 25 self-test cases built from the measured tree
verbatim (no runtime, a runtime the kernel would not confirm, unreadable
reader, a host process in the container's session, a reused PID, two silos
in one session, a second lsass or an LsaIso inside the container, one lsass
alone in a silo, a silo session the host's wininit started, no container
smss, a busy container whose other processes ended, the reader never called
on a clean tree or for a session-0 impostor). A read-only review before the
push found the shape gap (a lone silo process was cleared) and the LsaIso
case; both are closed and pinned. And a helpers step that
runs a real container and, beside it, a copy of PING.EXE named lsass.exe in
the runner's own session: the container raises nothing and is named, the
impostor is flagged by path and as a second lsass.exe, and no container PID
appears in a finding line.

### A self-extracting archive is graded like any other archive
Section 14 read an archive only when its signature sat at byte 0, and its
coverage line said self-extracting `.exe` archives were not examined. A
self-extracting archive (SFX) is a Windows program with the archive appended
after its code (the PE overlay): WinRAR's SFX, 7-Zip's `-sfx`, a ZIP SFX. Any
archiver opens it, and a double-click unpacks it, so a password-protected SFX
made on the machine is the same staging shape as a password-protected `.rar`.
It was invisible.

`tools/archive_staging.ps1` now reads the program's own header, following
Microsoft's PE format specification:
- the PE header that `e_lfanew` points to;
- the section table, whose furthest section marks where the code ends;
- the certificate table in data directory 4.

It then looks for archive signatures in the first 64 KiB of what follows.
That window allows for 7-Zip's installer SFX, which puts a configuration
block before the archive. Each signature is a candidate, checked by its own
format:
- 7z's StartHeaderCRC;
- RAR 5.0's block CRC32, or RAR 4.x's HEAD_CRC;
- a cabinet's size, file-table offset and version;
- for a ZIP, an end record that resolves.

A cabinet or ZIP that fails is dropped. A 7z or RAR that fails is still
graded, because an archiver may open an archive whose header CRC is wrong,
and a zeroed CRC must not hide one; the check only breaks ties. Every
candidate is graded and the most severe kept: a password beats "not
determinable" beats "no password". A decoy in front of the real archive
therefore cannot clear it. Each archive is read at its own offset, since the
RAR, 7z (including the compressed-header decode), ZIP and CAB readers all
take a base offset now. A ZIP whose offsets count from its own start rather
than the file's is read the way archivers read one: the central directory
ends where the end record begins.

Installers are the benign twin at scale, since `%TEMP%` is full of them. A
publisher signs the whole file, archive included, and appending an archive
afterwards breaks the signature. So a program with a VALID Authenticode
signature is left out and counted, and a signature that cannot be checked
counts as unsigned. A program with no certificate table is never asked,
because hashing a large unsigned file would spend the run's time for
nothing. The exception is the certificate table itself: Authenticode does
not hash it, so bytes padded into it keep a signature Valid (CVE-2013-3900).
Padding past the WIN_CERTIFICATE's own signature blob is scanned, as is a
table that is not a WIN_CERTIFICATE at all, and an archive found there is
graded whatever the signature says.

Everything else is graded by the existing table: no password and one volume
is context, a password made here is WARNING, and credential-class names
escalate. The format line says where the archive starts. A program whose
header cannot be read is counted and named as NOT checked, never as checked.

Each offset in the program header is checked against the 4 KiB read. An
`e_lfanew` past it, 1000 sections, or no PE header at all is not parsed and
never throws. The stated limits: an archive further than 64 KiB past the
code, or inside the program's resources (as IExpress packages keep theirs),
is not examined, and the report says so.

The self-test builds minimal PE32 and PE32+ programs with RAR, 7z, ZIP, CAB
and plain payloads behind them. It covers:
- both ZIP offset conventions;
- a certificate-only overlay;
- both edges of the 64 KiB window;
- four decoys;
- an archive padded into a valid certificate;
- an unreadable header;
- the Valid, HashMismatch, unverifiable and never-asked signature cases.

**The read-only review before the push found that the first version was
defeatable.** Its findings:
- The earliest signature won, so `MSCF` and sixty zero bytes in front of a
  password-protected RAR made it read as a plain cabinet.
- The certificate table was never scanned.
- Programs whose header could not be read were counted as checked.
- The window edge dropped archives starting in the last few bytes.
- A ZIP fragment inside an unsigned installer raised "may be
  password-protected" in Public.
- Seven mutations survived the self-test.

All of these are fixed and pinned, and each mutation now fails a case. The
Windows helpers job makes real 7-Zip `-sfx` programs with and without a
password, beside a copy of a signed Windows program with nothing appended
and a copy of an embedded-signed program with a password-protected archive
appended after signing. Both counts are asserted exactly, and what
Authenticode says about the appended copy is measured.

### An interrupted run's ChangeLog and Undo file are never overwritten by the next run
The console-log wrapper runs in the person's own Command Prompt. It sets
`DOZE_TEED`, `DOZE_LOG_TS`, `DOZE_CONSOLE_LOG` and `DOZE_EXIT_FILE` there and
clears them only after its child returns. A Ctrl+C answered "Terminate batch
job? Y" ends the batch before that, so the variables stayed set in the window.
The next audit started there:
- read `DOZE_TEED` as "I am the wrapper's child" and skipped its console
  capture;
- took the interrupted run's timestamp from `DOZE_LOG_TS`;
- created `ChangeLog_<TS>.txt` and `Undo_<TS>.bat` with `>`, erasing the
  interrupted run's record of what it changed and how to undo it, the one
  pair of files that run left behind;
- said in its report that the console was captured to a log it never wrote.

Found by the read-only review of the inherited-OUTDIR fix (#255); it had
been there since the wrapper was written.

Both bats now trust the wrapper's variables only in the child the wrapper
starts. The wrapper passes it an internal `-dzTeeChild` token as its first
argument (the argument parse ignores it), and a run without that token
clears every variable the wrapper sets, says so on the console, and starts fresh,
capture included. Separately, a timestamp that another run's ChangeLog, Undo
file or report already carries is never reused, whatever the way in. The run
names its files `<TS>_r<random>` and says so in its report.

A `lint.yml` job pins the shape in both bats:
- the guard runs first;
- it clears every variable the wrapper sets (checked against the wrapper's
  own quoted `set` lines), and its code lines are pinned exactly;
- the token goes first on the child's command line;
- the three files are checked before the ChangeLog is created.

The Windows helpers job proves it on both bats with real runs. It plants the
leftover state and an interrupted run's ChangeLog and Undo file, then starts
each bat the way a person does. The runner is a Server image, so without
`-dev` each run stops at the OS check (exit 3) right after creating its files.
The run must clear the leftovers, capture its console under a fresh
timestamp, leave both planted files unchanged, and return exit 3 through
the wrapper. Then a real child handed the taken timestamp must rename its
files and say so in its report.

The read-only review before the push found no defect in the bats, but found
the new lint passing on mutations that break the guard:
- the token scan deleted, after which a real child clears its own settings
  and nests wrappers without end;
- the clearing `set` removed;
- an initialiser removed, so the flag comes from the caller's environment;
- a constant rename suffix.

The lint now pins both blocks' code lines exactly, and all fourteen of the
reviewer's mutations fail it. The review also found:
- the console log could still be overwritten under the `unknown` fallback
  name (the wrapper now gives a name already used a suffix);
- the noAdmin report printed no `Console log:` line (it does now, and the
  rename note points to it);
- the harness would have rejected a renamed report (it allows `_r<n>` now).

### An OUTDIR inherited from the environment no longer reaches the threat-list handlers
`doze_sec.bat` decided its output folder only for `-selftest` before the
`-resetTTP` and `-updateTTP` handlers ran, and those handlers fell back with
`if not defined OUTDIR`. cmd passes every variable of the calling environment
to the script, and OUTDIR is a common name in build tools. So with one set:
- `-resetTTP` deleted `ioc_*.txt`, `ttp_manifest.txt`, `ttp_update_*.txt`
  and `ttp_generated_checks.bat` under `<that folder>\ThreatLists`;
- `-updateTTP` seeded and merged its update there, where the audit (which set
  OUTDIR again, unconditionally, further down) never reads it;
- both did so outside the folder the run lock had just guarded.

Found by reading while writing the run lock, not reported. OUTDIR is now set
once, unconditionally, right after the argument parse. The lock folder is
derived from it, and the later second assignment is gone, so the handlers and
the audit cannot use two folders. `doze_sec_noAdmin.bat` already set it
unconditionally. The run-lock lint step fails on any `if defined OUTDIR` on a
non-comment line, on a read before the set (`%OUTDIR%`, `!OUTDIR!` or
`$env:OUTDIR`), and on a lock folder not derived from OUTDIR; it fails on the
old bat. The full-run job runs `-resetTTP` with OUTDIR naming a decoy folder
that holds a planted list. It requires the decoy to hold only that file, with
its content unchanged.

The review found the same flaw twice more in the `-updateTTP` handler.
`IOC_GUID` names a temp file the handler writes and deletes, and `TTP_TODAY`
names the update file it writes, rewrites and deletes. Both had an
`if not defined` fallback, so an inherited value reached those paths: on
`-importTTP`, and whenever PowerShell printed no date. Both are now cleared at
the top of the handler, and the lint requires it. One more finding is
recorded in the backlog, not fixed here: a Ctrl+C in the window that started
the console-log wrapper leaves its `DOZE_*` variables set, so the next run in
that same window skips the capture and reuses the old timestamp. It then
overwrites the interrupted run's ChangeLog and Undo file.

### A 7z made with a password but without header encryption is read, not "not determinable"
7-Zip compresses an archive's header by default once the archive holds more
than one file (for a single file it writes the header plain, and that case
was always read). `7z a -p` without `-mhe` is the ordinary shape when someone
sets a password, and its header names its 7zAES coder and its files only once
it is decompressed. Section 14 read every such archive as "password not
determinable" and graded it by volume shape alone. That had two costs:
- **A real password-protected 7z made on the machine read as context**
  everywhere except the Public folder.
- **Every plain multi-file 7z in Public was a WARNING.** 7-Zip writes the
  same compressed header with no password, so there an ordinary
  `7z a a.txt b.txt` read "may be password-protected".

`tools/archive_staging.ps1` now decodes the header with a pure PowerShell
LZMA decoder (the steps of the LZMA SDK's public-domain `LzmaSpec.cpp`) and
reads the result as a plain 7z Header. A `-p` 7z now reads WARNING with its
file names, and its credential-class names escalate as for ZIP and RAR. A
plain 7z is plain context.

The decoder is written for a hostile file:
- the output is capped at 256 KiB and allocated once;
- every pass of the loop writes a byte or stops;
- a stream that runs out, a distance reaching before the output, and a bad
  property byte are refusals, never guesses, and literal settings 7-Zip never
  writes for a header (lc+lp above 4) are refused before the table is built;
- the decoded header must match the CRC 7-Zip stored;
- the clock is checked from the first symbol.

A header decoded only in part is trusted only for what it shows. The coders
come before the names, so a 7zAES coder seen in the part is certain, and its
absence stays not determinable.

Compressed headers are decoded AFTER every other archive has been graded,
smallest packed header first, within 10 s each and 30 s for the whole run. A
folder of slow decoys therefore cannot spend the run's budget before the
other archives are examined, and a real header (a few KB) is decoded before
them. A header left over when that time is spent is named, never cleared.

**The review before the push found the parser underneath had four ways to
read a password-protected 7z as plain.** 7-Zip itself opens every one of
them as password-protected:
- **Fixed-count loops.** The PackInfo, ArchiveProperties, SubStreamsInfo and
  FilesInfo walks stopped after 16, 64, 8 or 64 records and then carried on
  as if they had finished. Twenty CRC records before the coders, or 65
  archive properties, hid the 7zAES coder. Seventy file properties before the
  names hid a `vault.kdbx` inside. Every record list is now walked to its
  terminator, as 7-Zip walks it. A list that runs off the buffer is a header
  not read through, and so is a StreamsInfo without its end byte or a Header
  that continues with anything but names or its end.
- **Ids compared as strings.** 7-Zip reads a coder id as a number, so
  `00 06 F1 07 01` is still 7zAES. Ids are now compared as numbers, the whole
  crypto range (`06 F1 ...`) counts as encrypted, and a coder id outside the
  methods 7-Zip's `Methods.txt` lists is named and left not determinable,
  never read as "no password".
- **Headers larger than the read.** A plain header larger than the 1 MiB read
  was graded from its first part. Now only a 7zAES coder seen in that part
  counts.
- **A 64-folder cap.** A non-solid archive (`-ms=off`) has one folder per
  file, and above 64 folders it read "not determinable" with the wrong reason
  given; in Public its plain twin still raised. Every folder's coders are now
  read.

The review also found:
- the volume-set logic copied one part's "no password" onto a sibling whose
  own header could not be read, so a decoy named as a volume of the set
  spoke for it; only a password crosses between parts now;
- the CI twin, as first written, would have failed on every image with
  7-Zip, because a one-file 7z has a plain header (measured with 7-Zip
  24.09, now two files);
- the entry count of a 7z was the 500-name cap, not the number of files.

The decoder is checked against an encoder it shares no code with: vectors
made by Python's liblzma from the headers the self-test builds, decoded byte
for byte, with zlib's CRCs. The self-test covers non-default literal and
position settings, an end marker before the declared size, a stream cut
short, malformed properties, a declared size of 2^40, and forty streams of
random bytes. The reviewer separately ran 80 liblzma vectors over every
allowed lc/lp/pb, 450 byte-mutated real archives and real 7-Zip archives
(BCJ, BCJ2, `-mx9`, 3000 files) against it. Writing the vectors found a
defect in the first draft: the distance for slot 63 is shifted by 30, and as
an Int32 that overflowed and broke the end marker. The value is now widened
to Int64 before the shift, and the end-marker case fails without that.

In CI, the image's own 7-Zip makes:
- a `-p` archive without `-mhe` that packs a file named like a password
  database. The step checks that 7-Zip really wrote a compressed header, then
  asserts CRITICAL with the name read from inside it;
- a plain two-file twin, which must read as plain;
- 3000-file non-solid archives with and without a password. Their decode
  time on Windows PowerShell 5.1 is MEASURED: the `-p` one must read
  password-protected, and the plain one either plain or named as stopped by
  the clock.

### One audit at a time: a second invocation stands down instead of running beside the first
INIT 8 writes a RunOnce resume entry so an interrupted run restarts at the next
logon, and on CI it fired six seconds into a live run: a second audit ran beside
the first. That was recorded as two reports and left as a product question.
**Mapping it showed it was worse than two reports.** Two audits share two
things: the fixed `%TEMP%\dz_*` names both bats write (about 146 markers and
state files), and the output folder (the runtime threat lists Section 18
reads, SmartData, the baseline snapshot). A second run can overwrite the
first run's markers in the middle of a section and change its verdicts, and
`-resetTTP` started during an audit deletes the lists it is reading. Microsoft
documents that Windows deletes a RunOnce value BEFORE it runs the command, so
once it fires the first run has lost its resume protection anyway; what is
left to protect is the first run's results. A second audit started by hand, or
the plant harness beside a real run, collides the same way.

`tools/run_lock.ps1` now takes a lock in BOTH places -- `%TEMP%` and the output
folder -- before either is written: in doze_sec.bat ahead of the
`-resetTTP`/`-updateTTP` handlers, in both bats ahead of the threat-list seed,
the ChangeLog/Undo files and the admin check. A run is busy if either lock is
held. **The output-folder lock was not in the first draft, and the review
caught why it is needed:** the CI full-run job points TEMP at a test folder,
while the RunOnce entry runs with the user's normal TEMP -- so in the very
incident that prompted this, the two runs shared the output folder, not TEMP,
and a TEMP-only lock would never have seen the second one. Each lock names the
live cmd running the audit by PID, creation time and image: a second invocation
stands down only on positive evidence that that process is still running (exit
1, the console says so and names it; it writes no report, ChangeLog or Undo
file and does not touch the RunOnce entry, though the console-log wrapper's log
of the attempt remains). A lock whose holder is gone -- the reboot or crash
resume exists for -- or whose PID now belongs to another program, or that names
this very command window or a process above it (an audit interrupted there,
since one cmd runs one batch at a time), is replaced, and the report says so; an age threshold would
have blocked that resume or let a long audit be joined. An interruption in an
open Command Prompt read from ANOTHER window reads busy, and the message then
says to close that window or delete the named lock file, not "nothing to do".
A probe that cannot answer runs the audit unlocked and says so, and so does a
helper that never ran: a lock must never refuse an audit on a guess, and must
never be silent. Each lock carries the run's token and is released only while
it still carries it, at both exit labels; lint.yml checks the order, the
release and that both bats carry the same block.

Proven with real processes on Windows PowerShell 5.1 (a holder cmd, a second
invocation reading busy, the holder killed, the next one replacing the stale
lock); with the real bat (`-readonly`) started beside a live holder of both
locks, which must exit 1 within three minutes having written no report and
left both locks untouched; by the field test that follows, which must replace the stale
locks that leaves, declare it, and leave none behind; and on the console-log
path a person takes, where a watcher records that the lock names the cmd
running `doze_sec.bat` during the full run. The full-run job now FAILS on a
second report, and measures and prints whether the resume entry fired.

Found while mapping it and fixed here, because it is the same entry:
`baseline_diff` recognised our own resume entry only as `... -resume`, so the
noAdmin bat's `-resume -noAdmin` read as a NEW autorun in a baseline diff
taken during a noAdmin run.

### An archive made on this machine, packed to leave: password-protected or split, in a staging folder (T1560, Collection)
Before data leaves a machine it is packed. Microsoft's own incident reporting
names the shape every time -- Volt Typhoon "staging collected data in
password-protected archives", HAFNIUM "using 7-Zip to compress stolen data
into ZIP files", NICKEL "a renamed rar.exe or 7z.exe to archive the files" --
and ATT&CK's menuPass entry adds "multi-part archives, often saved in the
Recycle Bin". Nothing in this audit looked at an archive. Worse, the manifest
claimed T1560 was covered by Section 18's process list, and no archiver was
on that list: a documented detection that did not exist.

**The judgement is the whole check**, and two facts make it honest. A file a
browser downloaded carries the Mark of the Web (`Zone.Identifier`,
`ZoneId=3`); Microsoft documents that Edge, Chrome and the Attachment
Execution Service write it, that NTFS copies preserve it, and that a file the
OneDrive sync client fetched does NOT carry it. An archive `rar.exe` or
`7z.exe` wrote on this machine never has one, so "no mark" means made or
copied here, and a marked archive -- whatever it holds -- came IN and is
context, never a finding. And a password or volume splitting is what an
attacker needs and an ordinary local archive (Explorer's "Compress", a tool's
cache) never has; both are readable from the file's own header, by the format
owners' published layouts (PKWARE's APPNOTE for ZIP; RARLAB's UnRAR source
for RAR 4.x and 5.0; 7-Zip's `7zFormat.txt`), with nothing decompressed and
no third-party tool.

`tools/archive_staging.ps1` (Section 14, both bats) reads every profile's
Downloads and temp folder, the Public folder, the system temp folders
(Windows\Temp, SYSTEM's and the service profiles'), ProgramData (one level:
HAFNIUM's advice was to check there), PerfLogs, and the recycle bin of every
fixed drive -- the token's own when not elevated, the rest declared deferred.
It finds archives by extension and -- for a renamed archive, the NICKEL shape,
including one renamed `.tmp` or `.crdownload` -- by signature, and grades: no
mark and password-protected is WARNING; no mark and split into volumes is
WARNING outside Downloads (in Downloads a split set with no password is how
torrent and file-sharing clients deliver large files, so there it is named
context); both together is CRITICAL; a visible entry name of the credential
class (a mail store, a password database, a wallet, a private key in a keys
folder, a registry-hive or `ntds.dit` copy, a browser's saved-password store)
escalates. A plain single-volume local zip and a spanned CAB set are counted
and named, never a row. The volumes of one set are one finding, counted by
name because 7-Zip's later volumes carry no signature. Office documents,
MSIX/APPX, VSIX and JAR files -- ZIP by signature -- are left out by extension
and, when renamed, by the package entry they carry. **A download mark does not
clear everything**, because anyone can write that stream: the strongest shape,
marked, sitting where no browser saves a download (Public, a system temp
folder, ProgramData, the recycle bin), is still a WARNING, and every marked
archive of that shape in Downloads is named with the origin its mark records.
Every limit is stated rather than implied: a 7z made with a password but
without header encryption has a compressed header and is NAMED as "not
determinable" (never clean; raised only in Public, where nothing unpacks); a
7z or ZIP raw volume set is read across its volumes because the header sits
at the end of the LAST one; entry names are read from ZIP, RAR, and a 7z
whose header is not compressed; cloud-only placeholders are not opened
(reading one would download it) and are counted; a file held open by another
program is named; a file or folder an administrator cannot read is a raised
gap with its own row, and on a standard-user token a counted deferral; a cap
(per folder, so a full temp folder cannot starve the folders after it), the
signature-probe cap and the time budget each turn the all-clear into an
`[INFO]` line scoped to what was read, so a partial run never goes quiet and
never reads clean.

**The read-only review before the push found sixteen problems, and four of
them would each have shipped a defect worse than no check.** A crafted 7z of
fourteen bytes in Downloads HUNG the whole audit -- the parser looped on a
count read from the file -- so a drive-by download could stop every later
section and the report; every count is now checked against the bytes that
remain, every walk must advance, and four hostile headers are self-test cases
that must finish at once. The CI plant for a real 7-Zip set could never have
passed, because 7-Zip's later volumes carry no signature and so were never
counted as parts of the set. Renaming an archive to `.tmp` was a complete
evasion (partial-download names were skipped as "in progress"). And the file
cap was global, so a temp folder of thirty thousand junk files blinded the
Public folder and the recycle bin while the all-clear still named them as
examined. Also fixed from the same review: a ZIP with one appended byte read
as having no password (it now walks the local headers too, which also catches
central-directory flags that were cleared); a file an administrator could not
open was dropped without a word; a budget that ran out was worded as a
permissions failure and raised a false gap row; a single-disk ZIP64 read as a
volume set; a Keynote presentation (`talk.key`) read as a private key; the
mark could be forged to clear the strongest shape; and the live path had no
test outside Windows -- the classifier is now a function the self-test drives
end to end over files it writes.

The first CI run then showed one more, by measurement: the runner's %TEMP% is
an 8.3 short path (`C:\Users\RUNNER~1\...`), so the same Temp folder was
examined twice under two spellings -- the coverage line counted eleven
folders for ten, and an archive there would have printed twice. Any machine
whose user name is longer than eight characters gets the same. Folders are
now compared by their long name, resolved through Windows' own short-name
match, and CI asserts no folder appears under both spellings.

Proven in both directions: 129 self-test cases over synthetic archives built
byte by byte from the specifications (every parser branch, every verdict row,
four hostile headers, the live classifier over real files, the per-folder cap
and the budget), with the review's fixes each pinned by a mutation that fails
its own case; on the runner, the image's
own Temp and Downloads as the benign twin at scale; hand-built plants in the
Public folder beside their twins (a password-protected zip holding a mail
store is CRITICAL while the SAME bytes carrying a planted download mark are
context; a plain `Compress-Archive` zip is context; an Office-shaped package
renamed `.zip` is left out); and, when the image carries 7-Zip, a REAL
`7z a -p -mhe -v` set and a real password-protected zip, declared `[ SKIP ]`
when it does not. The plant harness adds the `rar -hp -v` shape (42 inert
bytes per volume) beside a plain zip, with a `CRITICAL|14|T1560` ledger row.
The manifest's T1560 line now names the check that exists; README and
THREAT_MODEL move to 90 techniques, and Collection's row names what is
graded and what is not (archive contents are never read; a OneDrive-synced
archive reads as made here, and the corpus names that twin).

### What BITS recorded after the job was gone, read on the machine's own event schema (T1197, T1048)
The BITS check added last reads the jobs BITS has QUEUED. A job that completed
or was cancelled is gone from that list, so an exfiltration that finished was
invisible: the audit could see an attempt in progress and nothing at all about
one that succeeded. Windows keeps records in
`Microsoft-Windows-Bits-Client/Operational`, and nothing in this audit read
that channel.

**The problem was not reading the log; it was knowing what the log says.**
Every third-party account of these events disagrees with the others -- Event 59
is described as the job being created, started and resumed; the requesting
program is said to be in Event 3 rather than 59; whether the URL is carried at
all is contested -- and Microsoft publishes no schema for them. Elastic's own
BITS rule does not read the channel; it watches `svchost.exe` renaming
`BIT*.tmp`. The backlog entry opened with the previous change said plainly: do
not build on the write-ups.

So this check hard-codes no claim about any event's meaning. It reads each
record's data items **by name out of the record itself**, falls back to the
**provider's own manifest template** for that event id on the machine being
audited (`ProviderMetadata.Events`, which .NET documents and so 5.1 exposes),
and decides what each value IS from its **shape**: `http://` is a remote, a
drive-rooted or UNC value is a local path, upload/download is a direction. The
field name the machine gave each value is printed in the all-clear, so the
report states the schema it found rather than one assumed here -- and a
localized or renamed field still reads correctly, which a name-keyed rule
would not. A self-test case pins exactly that, with German field names.

What it grades, and only where the record supports a judgement: a transfer to a
bare IP address with no name behind it (a private LAN address stays context --
an on-premises WSUS server, an SCCM distribution point or a Connected Cache
node is reached that way); a file written straight into an autostart folder
(CRITICAL: nothing legitimate streams a file into Startup); a transfer driven
by a program running from a staging folder (`\Temp\` counts here, though
deliberately not for a download's destination -- writing into the temp folder
is what a downloader does, but a program RUNNING from there and driving a
Windows service is a different claim); and a recorded UPLOAD, which gets its
own `5 T1048` row because it is a file that has **already left**, the one thing
the live check cannot see.

The bare-address judgement now exists in two files, so it was extracted into
`Get-RemoteHostClass` and pinned byte-identical by `lint_shared_copies`: the
live check and the history check cannot drift into disagreeing about the same
URL. The 84 cases of the live check's own self-test were the regression net for
that refactor.

**Nothing recorded is not an all-clear.** A disabled or absent channel is
`[SKIPPED]`, raising nothing, because nothing is being written there. Records
that were read but whose fields could not be named are a declared gap -- the
difference between "nothing was found" and "nothing was looked at". An
administrator who cannot read the channel gets a raised gap beside whatever was
read; a standard-user token that cannot gets a counted deferral, never a ledger
row (its ACL for that token was unestablished, and the standard-user CI job now
measures it). The all-clear names the span of records it covers **and the
newest transfer in it**, so a reader can check by hand that their own machine's
records were read rather than trusting a count -- which is also what lets CI
prove a real record was parsed.

A read-only review before the push found ten problems. The worst three:

- **A completed exfiltration could be graded clean.** The all-clear named
  three of the four judgements and said nothing about direction, and the
  header's promise that an unrecorded direction "is said, not implied" was
  not kept by any line in the file. A record holding a URL and a local path
  but no direction -- the contested case the whole design is about -- produced
  an all-clear with the upload printed underneath it as reassuring context.
  The limitation is now stated every run when no record carries a direction,
  and the all-clear claims nothing about uploads unless one did. It is stated
  as `[INFO]` rather than raised, deliberately: if this channel never records
  direction, a WARNING would appear on every machine, which is how a tool
  teaches its reader to ignore it -- the same reasoning that made the
  kernel-object audit subcategory a context row.
- **Every browser installer stub would have been reported.** The
  staging-folder rule fired on the folder alone, and the Omaha-derived
  updaters that use BITS by design run their installer stage from exactly
  there: `~\Downloads\MicrosoftEdgeSetup.exe` and
  `%LOCALAPPDATA%\Temp\GUM<hex>.tmp\GoogleUpdate.exe` are both ordinary.
  That is the path-match-alone mistake this repo has paid for twice already.
  Those two folders now raise only when the binary is still on disk and is
  not validly signed -- the live path measures that and passes it in as a
  plain value -- while the shared Public folder and the recycle bin still
  raise whatever the signature. Both real paths are pinned as must-not-raise
  cases in all three signature states, and catalogued.
- **A truncated read printed no verdict at all.** With a channel holding more
  records than the cap, the output was one `[INFO]` line and nothing else: no
  all-clear, no gap, nothing graded -- a section reading clean having declared
  nothing. The span line says what was covered and the `[INFO]` says older
  records were not read; that pair is the honest answer, and the silence was
  not.

Also fixed: "their fields could not be named **from this token** -- re-run as
administrator" was false advice (the records were read; privilege has nothing
to do with naming their fields) and routed a real gap through the deferral
count, which keeps it out of the ledger; `client` was in the tiebreaker that
decides which of two paths is the driving program, so in a provider called
Bits-**Client** a field named `clientFile` could take the local file's place,
losing the autostart rule -- the only CRITICAL here -- and making an ordinary
temp-folder download look like a program running from one; which value got
graded depended on hashtable order, so a record carrying both a requested and
a redirected URL was graded on either (keys are sorted now and **every** URL
and local path is graded, so a multi-file job cannot lose the one file going
into Startup); a channel probe that failed for any reason other than "no such
log" was treated as enabled, and keying that on English message text would
have mis-read a localized Windows, so it catches by exception type now and
says when it could not tell; a record whose only resolvable value was a job
name counted as understood and was folded into the all-clear; and all four
new finding lines had no analyst note, so each would have reached a real
report as "No specific analyst note mapped".

**The measurement this piece existed to make, from a real Windows build:** the
provider defines 126 events, 94 of them with data templates; the requesting
program is in the job-created event (`jobTitle, jobId, jobOwner, processPath,
processId`), a completion event carries `fileCount, bytesTransferred,
bytesTransferredFromPeer`, the start event names the job and its URL -- parsed
from a REAL record in CI, which printed `PROVEN: a real Bits-Client record was
parsed and its URL resolved` -- and **no event carries a transfer direction**.
So the community claim that the process lives in the job-created event is
right, and the claim that these events can tell an upload from a download is
wrong on this build. The upload row this check can raise is therefore
unreachable from history there, and the report says so in as many words every
run instead of leaving the absence to be read as an all-clear.

That run also showed two display lines taking their content from the newest
record rather than from the records as a whole, and what that costs: the schema
line read `program='processPath'` on a channel where a URL had just been
resolved, and the newest-transfer line -- the one that lets a reader check an
all-clear by hand -- was missing from the report entirely, because the most
recent record happened to be a job-created event. Both look across the graded
records now, and a log that records only that jobs ran says exactly that rather
than leaving a bare count behind the all-clear.

A second CI round then failed the full-run job for a reason that was not this
change's, and the diagnostic added for its first occurrence (PR #235) finally
explained it. The job picked the report to assert on with
`for %%R in ("...SecurityReport_*.txt") do set "REP=%%R"`, which keeps the LAST
match -- and `for` walks a glob in name order, which for
`SecurityReport_<date>_<time>` is chronological. So it read the NEWEST report,
which was not the one under test: an 11,718-byte file headed `Dev=0 Resume=1`
ending at `STATUS: Unsupported OS`, written six seconds into the run. That is
the RunOnce resume entry the audit creates at INIT 8 being executed by the
runner's own session while the first audit was still going. The console had
shown all 18 sections and exit 8 both times, which is why the symptom read as
"the audit did not reach Section 18" and made no sense. Every assertion in that
job now takes the report this run started, matches the remediation script by
that report's own timestamp stem, and names any other report instead of
silently testing it; the fix was validated by reproducing the wrong pick and
the right one against the two real filenames. That a logon during a run starts
a second audit at all is recorded in the backlog as a product question, not
fixed here.

**And CI immediately found the one thing neither the design nor the review
had: this check reported its own test plants.** The first run flagged
`198.51.100.7/dz_ci_upload.bin` and `203.0.113.10/dz_ci_nonexistent` as
transfers to a bare address -- the documentation addresses that earlier steps
in the same job plant on purpose, to prove the bare-address rule fires. The
jobs are cancelled; the records BITS wrote about them are not. The tool was
right and the test was wrong, but the defect was in the product: on any real
machine where the harness or `manual_ci` has run, every later audit would have
reported those records for as long as the log kept them -- which is exactly
what the Event 7045 records for a planted service did for weeks. Records
naming `dz_selftest` or `dz_ci_` are now left out of the grading, counted, and
**printed**: the marker sits in a URL, which a transfer's creator chooses, so
the exclusion has to show what it dropped rather than ask to be trusted. A
real bare-address transfer sitting beside a plant still raises, and CI now
asserts that the exclusion is what keeps that runner clean.

Tested with a real record and nothing leaving the runner: 73 self-test cases,
eighteen mutations each failing their own cases, and a CI step that creates an
upload job and RESUMES it against a local port where nothing listens. The
transfer fails at once, so no data is transferred and no receiving server is
needed, but BITS writes genuine records -- which the check then parses, with
the step asserting either that it resolved the planted URL or that it declared
the fields unnameable, never silently graded them as nothing. The same step
reads the runner's real channel, full of genuine Windows Update and
browser-updater transfers, as the benign twin at scale, and prints the
provider's event table: the measurement the previous change could only print
is now an assertion. A loopback collector must not be graded as a bare public
address, which the step also checks.

### A file queued to LEAVE this machine over BITS (T1048) -- the Exfiltration tactic's first coverage
Every run ended its ATT&CK matrix with `COVERAGE GAPS -- ATT&CK tactics with NO
technique coverage: Exfiltration.` The manifest documented two exfiltration
techniques and attributed them to a process-name IOC list; nothing graded data
leaving. Exfiltration is the step at which the harm actually lands on the
person, so it should not have been the one tactic with nothing in it.

BITS was the right place to start, because the blind spot was structural rather
than a matter of taste. The rule that grades BITS jobs is pure and well tested,
and it was download-shaped throughout:

- **The direction of transfer was not an input at all.** Microsoft documents
  three job types -- Download (the default), Upload and UploadReply -- and, for
  an upload, that the job's SOURCE is the local file and its DESTINATION is the
  URL. Every rule read a job the other way round, so an upload job's local file
  (the data leaving) was examined only for writes into an autostart folder, and
  the collector receiving it was printed as "an ordinary destination".
- **The age gate silenced exactly the shape that moves quickly.** The rule
  returned early for any job younger than 30 days, so a job created minutes ago
  was graded on nothing: not its destination, not its direction, not its
  payload. An exfiltration job is minutes old, and so is the ingress job that
  fetches the next stage.

Now: an upload job is reported whatever its age, naming the file that would
leave, the collector, the owner account and the job state, with the command to
confirm it. The severity follows the evidence rather than the mechanism --
CRITICAL when the collector is a bare public IP address with no name behind it,
or when the source is one of the person's own files (their folders, a browser
profile, a mail store, a key or credential file, a registry-hive or
directory-database copy, anything read out of a volume shadow copy -- shared
profile folders and certificate files excluded, see the review notes below);
WARNING
otherwise, with the sentence that names what tells a management agent apart,
since a ConfigMgr management point receives client uploads this way and
diagnostics collectors ship a `.cab` the same way. An archive outside the
person's own folders stays WARNING for that reason. Every reason that applies
is printed, not the first one: ntds.dit taken out of a shadow copy is both a
credential database and a shadow-copy read, and a reader needs both halves.
It raises its own ledger row, `5 T1048`, because the T1197 row beside it names
a notify command line or a long lifetime -- neither of which was observed.

An upload job that cannot be read is not cleared: an unreadable file list says
that WHAT is leaving could not be identified, and a job whose transfer
direction cannot be read -- the property missing, blank, or holding a value
that is none of the three documented types -- is counted and declared as a gap
rather than assumed to be a download. Defaulting an unknown to the harmless value is the mistake this
repo has already paid for in the block grader, the `DZ_BLKSEV` sentinel and the
hidden-service probe.

The download destination rule also moved out from behind the age gate, so a
fresh job fetching from a bare public IP, or writing into an autostart folder,
is graded the day it appears. The calendar keeps the one thing it is really
about: the INFO context line for a long-parked job. The self-test case that
used to assert "a young job is not graded on its destination at all" now
asserts the opposite, because that case pinned a blind spot rather than a
feature; the verbatim Edge-updater cases are unchanged and still must not
raise.

Tested in both directions, and nothing leaves the runner: 51 self-test cases
(27 new), four mutations each failing their own cases, and a CI step that
plants two REAL upload jobs with `bitsadmin /create /upload` -- left suspended,
so no transfer is attempted and no receiving server is needed -- one to a named
collector, asserted WARNING with the agent cause named, and its twin to
198.51.100.7 (TEST-NET-2, reserved for documentation and never routed),
asserted CRITICAL. A download-only plant in the same step must write no upload
finding and no marker, so the step cannot pass by always finding what it looks
for. The clean-runner gates in the full-run and standard-user jobs forbid an
upload line and the T1048 row, and require Section 5 to state a verdict on the
direction either way.

Measured rather than argued, and printed for the next change to build on: the
step dumps which properties a real `BitsJob` exposes on Windows PowerShell 5.1,
and what `Microsoft-Windows-Bits-Client/Operational` recorded about the plants.
Third-party write-ups disagree on what Event 59 even means and on whether those
events carry the URL, so the records BITS leaves behind a finished job stay
unread until that measurement says what is in them.

A read-only review before the first push found eighteen problems, in the new
code and in the old code this change made reachable. All are fixed:

- **A job's own name could rewrite the report, and could write the command the
  reader is told to paste.** A BITS display name is chosen by whoever creates
  the job. It was interpolated into a single-quoted PowerShell string in the
  `verify:` line, so a name of `ok'; Start-Process calc; 'x` closed the
  comparison and appended a statement -- a command an attacker composes for
  someone who has just been told their data is leaving. Apostrophes are
  doubled now, at that line and at the older `Inspect it:` line, and a case
  asks the PARSER whether what the reader would paste is still one statement.
  The benign half is the same bug: a job honestly named `O'Brien backup`
  printed a line that could not run.
- **And a name or owner carrying a newline could forge a whole line.** Only
  the upload arm filtered its values; the notify and destination arms
  interpolated them raw, so a name containing CRLF and `[OK] this machine is
  fine` produced a physical line starting with the exact token `block_sev`,
  `verdict_audit` and `top_findings` grade on. Moving the destination signal
  out from behind the age gate is what made that reachable for a job created
  minutes ago, so this change widened a pre-existing hole. Every job-supplied
  value is now normalised once, at the top of the rule.
- **The case that was supposed to prove that was vacuous.** It tested each
  element of the result for a leading tag while the forged text sat INSIDE an
  element behind an indented prefix; with the filtering removed it still
  passed. It now counts severity-tagged lines in the RENDERED text, and covers
  the job-name and owner vectors as well as the file name.
- **`...\config\system.json` was reported as a copy of a registry hive**:
  CRITICAL, exit 8, with advice to change every password from a clean machine.
  The hive rule's tail accepted any extension after `config\system`, so one of
  the commonest application-config shapes there is matched. It is anchored to
  `\Windows\System32\config\` with the extensions a hive copy carries. This
  is the `\Public\` regex burn repeated, in a change that cites that rule
  elsewhere -- so the real paths are pinned as must-not-escalate cases.
- **`C:\Users\Public\` and `C:\Users\Default\` read as "the signed-in
  user's own folders"**, which is false of both: vendors write shared logs
  there. They are excluded, and pinned.
- **A `.pem` is no longer treated as a private key.** It is as often a public
  certificate or a CA bundle, and an agent's diagnostics bundle carries one, so
  a certificate file is named in the finding and does not escalate on its
  extension alone. `.pfx`, `.p12`, `.kdbx`, `.ppk`, `.key` and `id_rsa` still do.
- **An upload job with no files added yet was reported as "could not be
  read".** Empty and unreadable are two different claims, and the empty one is
  also the transient between creating a job and adding a file to it -- the same
  transient the download arm deliberately refuses to grade. It is context now,
  raising nothing, and the note no longer points at a collector it never printed.
- **The all-clear covered jobs whose direction was never read**, contradicting
  the contract this change's own corpus entry states. The summary lines moved
  into a pure function so the all-clear's three preconditions are testable at
  all, and a report with any unread direction prints a scoped INFO line plus
  the gap instead.
- **The direction gap raised a T1197 row**, booking an Exfiltration gap against
  Persistence and letting a `led` trigger for one fire on the other. It has its
  own marker and raises `5 T1048`, like the finding it is a gap in.
- **A standard-user run claimed machine-wide scope silently.** `-AllUsers`
  needs administrator rights; the fallback to this user's jobs printed nothing,
  so the all-clear spoke for the machine while it had seen one account. The
  scope is now stated in the all-clear and in its own line, the printed
  `verify:` command drops the switch the reader cannot use, and the
  standard-user job asserts the scope is named.
- **An unrecognised but non-empty direction was graded as a download** -- the
  harmless default, against this file's own rule. Any value that is not one of
  the three documented types is a declared gap.
- **A bare IPv6 collector got the reassuring sentence.** The bare-address rules
  were IPv4-only, so `http://[2001:db8::7]/u` was told to the reader as the
  shape a management agent has. Both rules now cover IPv6 literals, including
  the link-local and unique-local ranges as LAN context.
- Smaller: the business OneDrive folder (`OneDrive - <Tenant>`) was not matched,
  so the commercial case was the one that missed; a trailing space defeated the
  `$`-anchored classes; a 31-day-old job was described as "parked near the
  90-day maximum"; one payload case asserted the verdict rather than the reason
  and so passed with its own rule deleted; the CI step verified its positive
  plants but not its negative control, which would have made that assertion
  vacuous; and a cleanup leak only warned, though a leaked suspended upload job
  carries no harness marker and would be reported as a finding by the next
  audit on that machine.

### The records that remain when something reads LSASS memory (T1003.001)
A copy of LSASS made to read its secrets lives for seconds, so the live
snapshot (Section 4) will rarely catch one, and the process-creation record
(Section 12) exists only while process creation is audited. Microsoft
documents neither that such a copy appears in the process list nor that it
produces Event 4688, so the live check is as far as that path honestly goes;
raising it on a weaker signal would add false positives without closing the
gap. Three records do persist, and the audit read none of them.

Two of them are now read, in Section 12:

- **`tools/asr_lsass_events.ps1` (new): Defender's own events for its rule
  against reading LSASS memory** (1121 blocked, 1122 audited only). Microsoft
  documents that this rule raises no alert, no notification and has no warn
  mode, so this log is the owner's only local record that something tried.
  - **Which of the event's two fields names the accessing program is not
    fixed.** In a real captured event for this rule, `Process Name` held
    lsass.exe and `Path` held the accessing program -- the reverse of the
    public detection rule's assumption, and the reverse of the same
    provider's Office events. So whichever field is not lsass.exe is
    reported, and when neither is, both are printed as unresolved rather
    than one of them guessed at. Both orders are pinned from that capture.
  - **WARNING, never CRITICAL.** Microsoft's own rule reference says many
    programs ask for access to LSASS they do not need and names Chrome's
    updater; the captured event's accessor is OneDrive's updater. Lines are
    grouped by program with a count and the newest time.
  - An audit-mode record says the access was **not** blocked.
  - **An empty log is not an all-clear.** The rule writes nothing while it is
    off or not configured, so the mode decides what emptiness means. It is
    measured once, in Section 9, and passed in; off or not configured prints
    `[SKIPPED]` and raises nothing, pointing at the row Section 9 raises.
  - A program **excluded** from this rule can read LSASS leaving no event at
    all (Microsoft: the rule ignores antivirus exclusions and honours its
    own), so the per-rule exclusions are read and raised.
- **`tools/lsass_dump_config.ps1` (new): the settings that would have Windows
  write LSASS's memory to a file**, and any such file where they point:
  silent-process-exit monitoring (the 0x200 flag and the per-program
  settings), and Windows Error Reporting local dumps. A dump file of LSASS on
  disk is CRITICAL -- it holds the credentials, and copying it is all that is
  needed.
  - **Values are graded, never the key.** Microsoft documents an `AuditLevel`
    value under the same key for LSA protection's audit mode, on by default
    on Windows 11 22H2+, so that key exists on healthy machines; it is named
    as the ordinary one. The global full-dump setting, which is not specific
    to LSASS, is named and not graded.
  - The flag is read as a bit, in any of the forms a real machine holds it
    (number, decimal string, hex string); a value that cannot be read as a
    number is a declared gap, never "no flags set".
  - The all-clear line names the folders it looked in, because a program that
    dumps LSASS without asking Windows leaves no setting at all.

**The third is deliberately not read, and the audit now says so.** The
Security log's object-access records from the SACL Windows ships on LSASS need
a subcategory that is off by default, and Microsoft describes those events as
high-volume with "little to no security relevance and are hard to parse or
analyze". `audit_policy_check.ps1` gains that subcategory as a **context row**:
it prints `[INFO]` naming the evidence that is not being kept, and is excluded
from the ON evidence and from the OFF verdict. Grading it like the other four
rows would have raised on nearly every machine and flipped the coverage
block's audit visibility to REDUCED everywhere -- the regression the previous
PR paid for. The row-grading loop was extracted into a pure function so the
table plumbing is tested: a mutation that stopped passing the context flag
through failed no case while the self-test called the verdict function
directly.

Two defects in this change's own tests, found while writing them:
- A self-test case built a record with a malformed argument, so the call threw
  and the case passed with one record instead of two. It now asserts the
  combined wording, and a second case asserts that every record the self-test
  builds is in fact a record.
- A technique id written inside a self-test regex (with the dot escaped) was
  counted by `lint_docs_drift` as its parent technique, for the second time.
  The lint now drops backslashes before counting, so the class cannot recur --
  and its own comment names no technique id, since it scans its own source.

A read-only review before the first push found these, all fixed:
- **The previous PR's regression, reintroduced by one misplaced branch.** The
  context row was decided *after* the "auditing is ON" test, so on a machine
  where all four graded subcategories were unreadable (a localized Windows)
  but this one was on, the coverage block read `Audit visibility : OK` for
  subcategories it had failed to read. Both of the row's wordings are now
  `[INFO]`, decided first, and that exact shape is a self-test case in both
  tools.
- **A finding that named nobody.** An event holding lsass.exe in one field and
  nothing in the other produced `[WARNING]  tried to read LSASS memory` --
  and it did not even match the contract written to protect that line, so no
  gate would have caught it.
- **A report a provider could flood.** The unresolved-field lines were neither
  grouped nor capped, so a build that writes a bare image name would put one
  line per event in the report for a single ledger row.
- **A gap that threw away what it had found.** A Defender-log read that failed
  part-way returned the gap instead of the records already in hand, including
  the one naming the program. It is now additive, as the companion tool is,
  and the all-clear is withheld whenever a read failed.
- **Silently swallowed failures:** an unreadable exclusion list (the one state
  in which an empty log proves nothing), unreadable individual records, and a
  read that stopped at the record cap -- all three are now declared.
- **The folder the dump would actually land in was not searched.** LSASS runs
  as SYSTEM, so the documented default folder is SYSTEM's temp folder, not the
  folder of whoever runs the audit; only the latter was searched, and the
  all-clear named it. Both expansions and the system profile's are searched
  now, and a folder that could not be listed is no longer claimed as searched.
- **A file named like a dump is not one.** The search matched 8.3 short names
  and graded by name alone, so `lsass_notes.dmp` drew the full
  change-your-passwords advice. Files are matched in PowerShell and graded by
  their first four bytes: a minidump header keeps the CRITICAL, a file without
  one is a WARNING that says it holds no process memory, and a header that
  cannot be read stays CRITICAL and says so.
- **A mode the tool did not know read as protection.** Section 9 can report
  the rule in warn mode, which this check did not recognise and then described
  as "blocking". Warn has its own wording, and an unrecognised mode is a
  declared gap.
- Smaller: a hashtable key named `Count` that collides with a hashtable's own
  property (so "the busiest first" could have been arbitrary on 5.1); a
  negative `REG_DWORD` printed sign-extended -- and the mask written to fix
  that silently did nothing, because PowerShell reads the literal
  `0xFFFFFFFF` as Int32 -1; folder de-duplication by exact string, so one
  folder could be searched twice; a flag written as bare digits with no base,
  now read both ways; four graded lines with no benign-corpus entry; two
  missing contracts; case floors below the real counts; a printed `Command:`
  line that would have told a reader nothing about their own machine; and a
  CI step that never verified its own cleanup.

A second review, of those fixes, found that two of them had introduced
problems of their own, and five more besides -- all fixed:
- **My own fix changed the gap wording, and two CI needles still tested the
  old text.** On a runner whose Defender log is unreadable -- the exact
  condition that step exists to measure -- it would have failed saying no
  verdict was printed, when one was. That is the stale-anchor lesson for the
  fourth time, this time introduced *by* a review fix, so the pre-push search
  for changed phrases now runs again after the fixes, not only before them.
- **The all-clear could still print beside a gap**, in the one state where an
  empty log proves nothing: when the exclusion list could not be read.
- **The mode-based returns discarded records**, the same defect the read-error
  fix had just removed. Records are graded first now, whatever the mode says
  about an *empty* log, with a line explaining the combination; the mode's own
  verdict follows.
- **The %TEMP% substitution was wrong.** A `-replace` replacement string
  treats only `$` specially, so escaping it as if it were a pattern left every
  backslash doubled: the de-duplication then failed and the same dump file
  would have been reported twice, under a path no reader could paste.
- **A field holding only punctuation named a program.** Requiring a non-empty
  field was one character short; a name must now carry a letter or a digit.
- **Smaller:** the all-clear named folders it had never opened when none
  existed (which would also have failed a CI assertion); a grouping key joined
  by a bar absorbed a distinct pair; `Sort-Object` has no `-Stable` on 5.1, so
  which lines the cap dropped varied between runs; a zero-padded flag value
  lost its ambiguity; a drive root lost its separator, which on Windows means
  the current directory rather than the root; a four-byte read may legally
  return fewer; the localized context row fabricated "not being recorded" for
  a value it could not classify, against this very file's rule; and the
  whitelist that guards the mode compared it with parse-time expansion, so a
  quote in the file would have closed the comparison's quoting.

Tests, both directions; nothing is dumped and no process is copied:
- Self-tests: 42 cases for the event check, 36 for the dump settings, 29 for
  the audit policy, 12 for the coverage block. Thirteen mutations each fail
  their own cases, including the reintroduced coverage-block defect.
- **helpers job:** both self-tests on 5.1; the runner's real state graded
  (nothing configured, nothing on disk, and either the all-clear or the
  declared gap for Defender's log); each of the three "no record is being
  written" modes asserted to print `[SKIPPED]` and never an all-clear; and
  the grading proven against a real `REG_DWORD` on a **test image name**, so
  the runner's own LSASS keys are never written (the step asserts afterwards
  that they were not).
- **Harness:** a file that looks like a dump of LSASS, in the folder Windows
  would use, proves the whole path end to end (line, marker, ledger row). It
  carries a minidump signature so it exercises the header check rather than
  only the name rule, holds one line of text and configures nothing, so a failed cleanup cannot
  leave a machine writing credentials to disk; the finding names the harness
  marker in its own text, so a leftover cannot send its owner into an
  incident response, while still being reported as a real one would be.
- **full-run and standard-user jobs:** no record and no dump setting on a
  clean runner, and each check states which verdict it reached.

CI then failed three Windows jobs on the escaped-technique-id class a third
time, in the two scanners `lint_docs_drift` had already been fixed for. Each
of the two new tools asserts on a printed line whose technique id is escaped
inside a regex, and `attack_matrix` and `emulation_coverage` match ids over
raw source: both read that as the *parent* technique, which no manifest line
maps. So the coverage matrix reported a technique the code never references
(failing both harness jobs and the helpers job, which skipped 26 steps after
it), and the emulation backlog grew a phantom entry telling the next person to
write a plant for it. Both scanners drop backslashes now, as the lint does,
and -- the reason this cost a Windows round at all -- **both completeness
gates now run in `lint.yml` too**: they had lived only in windows-smoke, where
failing takes twenty minutes instead of seconds. The new job also proves it is
not vacuous (an empty source tree must fail, since "every referenced technique
is mapped" is trivially true of nothing), runs the mutation against the real
tree (with the strip removed, the ids this repo actually writes must make the
gate fail), and pins the parent id by name as a must-not-appear backlog entry.

### A copy of LSASS is named for what it is, live and in the Security log (T1003.001)
Process snapshotting and reflection make a new process that is a copy of an
existing one: the same image, with the original recorded as its parent
(Microsoft, PSS_CAPTURE_VA_CLONE). Tools that want LSASS's secrets copy LSASS
and read the copy, so LSASS itself is never read. The public detections for
that, Elastic's "Potential LSASS Clone Creation via PssCaptureSnapShot" and
Sigma's "Potential Credential Dumping Via LSASS Process Clone", key on exactly
lsass.exe created by lsass.exe. Diagnostics make the same shape for an
ordinary process: Windows Error Reporting copies a hung one, and ProcDump -r
dumps "using a clone".

Before this, the parent rule reported an LSASS copy as a generic wrong
parent plus a second instance: two WARNING rows that never said what was
seen. A copy of smss.exe, or of a name outside the table, was not reported at
all.

- **Section 4 (`masquerade_check`).** A system process whose parent has its
  own name and image is reported once, as a copy, instead of as a wrong
  parent and a second instance:
  - a copy of LSASS is CRITICAL, raising "LSASS copy running" (T1003.001);
  - any other copy is a WARNING (T1055). Its wording names both causes, an
    error report or code injection by forking, and how to tell them apart:
    WerFault.exe running, and the copy gone on a second look.
  - The rule covers only names Windows never starts from themselves.
    Browsers, explorer.exe and many others start children from their own
    image, and the first smss.exe starts one copy of itself per session, so
    a same-name pair is no signal for them. (The plan said "any name"; that
    would have flagged every browser.)
  - When a path is unreadable, as for another user's process on a
    standard-user token, the name alone counts and the line says so. A
    process with the same name but a different path is not a copy, and the
    existing rules grade it.
- **Section 12 (new `tools\lsass_copy_events.ps1`).** A copy made to read
  LSASS lives for seconds, so the snapshot will rarely see one. The Security
  log keeps the record: Event 4688 carries the creator's name since Windows
  10. The tool reads every 4688 record, through EventLogReader so that no
  message is rendered.
  - lsass.exe created by lsass.exe is CRITICAL.
  - lsass.exe created by anything but wininit.exe is a WARNING.
  - The boot start is counted on the OK line, which names how far back the
    log reaches.
  - The path is compared case-insensitively in PowerShell, not in the
    XPath. XPath compares case-sensitively, and a spelling that never
    matches the recorded path would be a permanent all-clear.
  - A log with no 4688 record at all (auditing off) prints `[SKIPPED]` and
    raises nothing; Section 16 raises the auditing gap.
  - A log an administrator cannot read is a raised gap; on a standard-user
    token it is a counted deferral.

Found while writing the tests, and fixed before any run:
- A self-test helper named `CP` would have called `Copy-Item` on Windows
  PowerShell 5.1 for every case it ran: an alias resolves before a function,
  and pwsh on Linux has no `cp` alias, so every Linux run passed.
- Another helper, named `R`, never ran even on Linux (`r` is
  `Invoke-History`), and two of its cases passed only because the call
  failed.
- `lint_ps51_portability` now has a fourth rule: no function named like a
  5.1 built-in alias, with the alias list written out. It reports both
  original names.

A read-only review before the first push found these, all fixed:
- **A false positive.** A reused process ID read as a copy. Session 1's
  winlogon.exe was "a copy of its parent winlogon.exe" because the exited
  smss.exe's PID now belonged to session 2's newer winlogon.exe. A real
  copy is made from a running original, so the original is older and in
  the same session. Both are now checked; where the clock cannot order the
  two and the rightful parent exits by design, the pair is not called a
  copy.
- **A false all-clear.** A read of the Security log that stopped part-way,
  or one unreadable record, would have printed the OK line with no word
  about it. A bad record is now counted and skipped, and a stopped read
  says where it stopped.
- **A missing statement.** The OK line now names the span the log covers,
  and a newest record more than an hour old is stated: nothing has been
  recorded since, so auditing is likely off now.
- **Two weak tests.**
  - The control-character self-test could not fail: it matched `^` per
    array element, never at an embedded newline.
  - The CI proof on a real record could pass by skipping; it now fails,
    and it checks that the audit policy was restored.
- **A lint gap.** Rule 4 now also catches a scope-prefixed name
  (`function script:cp`).

CI then caught one more, in the standard-user job. The coverage block's
audit-visibility rule matched "auditing is ON" anywhere in any line, ignoring
case. The new Section 12 description, "...when process-creation auditing is
on.", therefore certified `Audit visibility : OK` for an audit-policy check
that never ran on that token. The elevated `[SKIPPED]` line ("auditing is
off") would likewise have read as OFF.
- The rule now counts only the audit-policy check's own lines: tagged, and
  matched with their case. Two self-test cases pin that, and both fail
  against the old rule.
- The new lines no longer use that phrase.
- Prose in one section could change another section's verdict, and only a
  real run on that token showed it.

Tests, both directions; no test copies any process:
- **masquerade_check self-test (135 cases).** It covers:
  - a copy with the same image or with the same name only;
  - an impostor at another path, which is not a copy;
  - browsers, explorer and the per-session smss, which are not copies;
  - an LSASS copy graded once, on its own row;
  - a reused number in another session, or a newer holder, which is not a
    copy.
  Nine mutations each fail their own cases.
- **lsass_copy_events self-test (14 cases).** It covers the boot start, a
  copy in any spelling, an unexpected starter, a record with no creator, a
  log with no 4688, a read that stopped part-way, a stale newest record,
  and the cmd.exe wording. Seven mutations each fail.
- **helpers job.** A synthetic copy of the runner's real LSASS reads
  CRITICAL on its own row. Then a REAL Event 4688 pair, made without copying
  anything (cmd.exe started by cmd.exe, with Process Creation auditing
  turned on and then restored), is read by the same code with `-Image`
  pointing at cmd.exe. That proves the field reading on a real record.
- **full-run job.** No copy is reported on a clean runner, and Section 12
  prints its OK line or the declared SKIPPED.
- **Standard-user job.** The history is deferred, and never a ledger row.

### A system-process name started by a parent Windows never uses is flagged (T1036, by parent)
`masquerade_check.ps1` graded a Windows system-process name by its directory
only. So an implant copied into System32 and named svchost.exe passed: it was
in the right place with the right name. The second signal is the parent.
Windows starts every svchost.exe from services.exe, and lsass.exe and
services.exe from wininit.exe. This was deferred on 2026-09-23 because a
parent that has exited looks like a wrong parent, once its process ID has been
reused.

Microsoft documents the answer (Win32_Process, ParentProcessId): the parent
"may not refer to a running process", or may refer to "a process that reuses a
process identifier", and CreationDate shows which. Microsoft's list of
critical processes supplies the other half: System, smss.exe, wininit.exe,
services.exe and the service host that runs the DCOM launcher never exit
while Windows runs, and a session's winlogon.exe runs as long as the session.
The rule:

- Where the rightful parent cannot exit, anything else at the parent PID (an
  older process, a newer one, or none) is a WARNING. A newer one is named as
  a reused number: the line says the real parent is no longer running and
  which later process now holds its PID.
- A parent that is one process (System, which is PID 4 and nothing else;
  smss.exe; wininit.exe; services.exe) is accepted on its name alone.
  Creation time is not consulted, so a clock that stepped backward after
  boot (a dual-boot PC, a time service correcting a fast clock) cannot turn
  a genuine services.exe into a "reused PID". A winlogon.exe parent must be
  the one in the child's own session, which predates everything it starts.
  An svchost.exe parent is one of many: it counts only when it was created
  before the child and the clock is seen not to have moved.
- When a session ends its winlogon.exe exits first, and its dwm, LogonUI or
  fontdrvhost can outlive it for a moment. A child whose session holds no
  winlogon.exe is counted, never flagged, unless the process holding its
  parent PID predates it (no reused number: that process started it).
  Session 0 lasts until shutdown and never holds a winlogon.exe, so a dwm,
  LogonUI or userinit there is always graded.
- Where the rightful parent exits by design (the service host that starts
  taskhostw or sihost), creation time tells a reused PID from a wrong living
  parent. It is trusted only when the tree shows the clock did not move
  backward since boot, and never on equal times. csrss, wininit and winlogon
  (whose session smss.exe exits by design) are not graded by their parent at
  all: one of each catches an impostor without depending on the clock.
- One of each. Windows runs exactly one wininit, services, lsass and LsaIso,
  all in session 0, and one csrss and winlogon per session. A second one is a
  WARNING even when its own parent's name looks right. That catches a
  renamed chain: a fake wininit starting a fake services starting an implant
  svchost.
- A snapshot missing a rightful parent altogether is incomplete, not
  evidence: nothing is graded against it. A snapshot missing a process every
  running Windows has (System at PID 4, the smss.exe System started,
  wininit, services, lsass, csrss) prints `[SKIPPED]`, never the all-clear;
  an impostor in it is still named.

The finding names the child and the parent beneath it, with their paths and
start times, and raises its own ledger row: "System-process name started by
a parent Windows never uses". A second copy of a process Windows runs once,
or one in the wrong session, raises a row of its own: "System process
Windows runs once seen twice or in the wrong session".

The tree comes from the same Win32_Process query as Section 4's existing
snapshot, through the new `tools\proc_snapshot.ps1`. Its standard output is
the former one-liner's, line for line, so every other Section 4 check reads
the same input. It also writes the parent ID, creation time, session and path
of every process; a name or path cannot split or forge a tree line.

Three things are out of reach, and THREAT_MODEL now says so:

- Parent PID spoofing, where an implant records services.exe as its parent.
- A dropper that starts taskhostw.exe or sihost.exe and exits: their parent
  can restart, so they are only counted.
- Process-isolated Windows containers, which run their own process trees on
  the host, and Sandboxie-Plus, whose sandboxes start COM servers from their
  own DCOM launcher. Both are catalogued as field-only false positives.

A read-only review of the first draft found two false positives on clean
machines, both fixed before the first push. Creation time had been compared
even for parents that never exit, so a backward clock step read as a reused
PID. And dllhost.exe had been tied to service hosts only, though the COM+
System Application service runs it under services.exe. The same review found
the renamed chain and the incomplete-snapshot case.

A second read-only review, of the fix, found five more, all fixed before the
first push:

- A session that is ending (an RDP logoff) would have flagged its lingering
  dwm or fontdrvhost: its winlogon.exe had already exited.
- csrss, wininit and winlogon were still graded by creation time when a
  living process held their parent PID, and a clock step too small for the
  tree to show could raise one. One of each already catches the impostor.
- A process anywhere that called itself System counted as System.
- A parent named svchost.exe or winlogon.exe was accepted by name, though
  there are many of each: a later service host that reused a dropper's PID
  hid the dropper. And a child older than its svchost.exe parent was read as
  a moved clock, which would have hidden exactly that.
- A snapshot missing lsass.exe or csrss.exe still printed the all-clear.

It also found a session ID above 2^31 would overflow, and the "which runs
until shutdown" wording was wrong for winlogon.exe, whose lifetime is its
session's.

A third review, of that fix, found that it had opened a miss: session 0 has
no winlogon.exe, so a fake dwm.exe, LogonUI.exe or userinit.exe there -- where
any SYSTEM service, scheduled task, PsExec or WMI launch lands -- read as "a
session that is ending", and the block printed the all-clear. Fixed before
the first push, with the four shapes it named pinned as must-raise cases and
a session-0 dwm under the runner's real services.exe in CI. It also found:
a few seconds' clock step back soon after boot could record a genuine
WmiPrvSE before its service host (now read as a moved clock: nothing a
service host starts can predate the first one); the clock self-test could
lose either of its two checks unnoticed (each check now has its own case);
and the harness's wininit.exe plant shared its ledger row with the svchost
plants, so it proved nothing (it now has its own row).

Tests, both directions:

- The self-test pins every rule both ways (115 cases), including a reused
  PID, System's PID 4, each way a clock is seen to move, a session that is
  ending, session 0, the renamed chain and an incomplete snapshot.
  Twenty-two mutations, across the three reviews, each fail their own
  cases.
- The helpers job grades the runner's whole live tree, which must raise
  nothing. Against that live tree it also checks:
  - a System32 svchost.exe whose parent PID is the job's own PowerShell is
    named, while the path rule stays clean;
  - an absent parent and a reused PID are named;
  - a second services.exe is named;
  - csrss.exe with an absent or reused parent stays quiet;
  - a dwm.exe with no parent is named in the session of the runner's real
    winlogon.exe, and stays quiet in a session that has none;
  - a dwm.exe in session 0 under the runner's real services.exe is named.
  It also compares proc_snapshot's lines byte for byte with the former
  one-liner's.
- The full-run and standard-user jobs require the parent `[OK]` line, and no
  wrong parent, on a real audit.
- The harness plants two copies of ping.exe named svchost.exe: one started by
  the harness itself, one whose launching cmd.exe exits at once. A third copy
  is named wininit.exe: Windows runs one. All three must be named and
  counted.

### Every PowerShell the bats start runs -NonInteractive, so no question can wait unseen
#245 put `-NonInteractive` on the script-policy probe and the helpers before
it, because a PowerShell that stops to ask a question waits where nobody can
see it. Every helper's output goes into the report, `>nul`, the console-log
tee or field_test's pipe. The other launches were left as defence in depth
not taken. They are taken now: all 133 launches in `doze_sec.bat` and 127 in
`doze_sec_noAdmin.bat`, staged blocks, helpers, `for /f` one-liners and the
console-log tee. A question from another cause now fails at once instead of
waiting: a cmdlet's confirmation, a provider bootstrap, a `Read-Host` a future
helper adds. Where the launch's errors go to the report, the error is there;
where they go to nul (the `for /f` one-liners, a few INIT calls), the value
keeps its default, as it would on any other failure. The printed `Command:`
lines a person pastes are unchanged.

The CTI checks `-updateTTP` generates are launched too, from
`ttp_generated_checks.bat`, which Section 18 calls. `ttp_merge.ps1` now
writes them with the flag. The file is appended to, so lines written by
earlier runs stay as they were; `threat_list_seed.ps1`, which reconciles the
runtime ThreatLists on every run, gives those lines the flag. It changes only
the inserted flag, byte for byte. It writes beside the file and swaps it in,
so a failed write leaves the original whole, and it prints how many lines it
changed. On `-updateTTP` the early, unreported call skips the file, so the
change shows in the report.

`tools\lint_noninteractive.ps1` fails on any launch without the flag. It also
fails on a launch with the flag after `-File` or `-Command`: PowerShell hands
it to the script there, so it protects nothing. It reads `!PWSH!` and `pwsh`
too, and a launch chained after an `echo` with an unquoted `&` or `|`. It
fails a line that runs a helper but holds no launch it can read, a launch
continued with `^`, and a generated launch line in `ttp_merge.ps1` without
the flag. Its floor fails a scanner that finds fewer than 100 launches per
bat. Its self-test proves each rule, and that printed text, comments, `where`
and `set` stay quiet. A read-only review of the first draft found the CTI
launches and a lint.yml mutation still anchored on the old launch text; both
are fixed in this change. The helpers job
measures what the lint assumes. Each case runs in its own console:

- `Read-Host` without the flag waits.
- With the flag before `-File`, it fails at once.
- With the flag after `-File`, it still waits.
- A cmdlet's confirmation (`Remove-Item` on a folder that holds a file)
  fails at once and leaves the folder in place.

### The script-policy probe reads every helper's Mark of the Web, and a hidden question can no longer hang the audit
`tools\exec_probe.ps1` proved that PowerShell runs one script here: itself.
On a PC whose IT sets a Group Policy RemoteSigned or Unrestricted policy, an
unmarked script runs. A copy unzipped from a download carries the Mark of the
Web (a Zone.Identifier stream) on every file, and some of its files may have
been replaced since. RemoteSigned refused each marked helper; a refused helper
writes no marker, so its check read OK. Unrestricted stopped to ask about each
marked script, and every helper's output goes into the report, so the question
waited where nobody could see it and the audit hung. Microsoft documents both
(about_Execution_Policies). The probe now reads each helper's mark against the
Group Policy:

- RemoteSigned or Unrestricted with marked helpers prints
  `AUDIT NOT PERFORMED`, names each marked script with its zone, says what to
  do (carry the tool on a stick made by `make_usb_stick.ps1`, which never
  carries the mark) and exits 1. A missing verdict is never read as ok.
- No Group Policy with marked helpers prints an `[INFO]` line: the marks are
  harmless here and would not be on a managed PC.
- When PowerShell refuses even the probe (a copy unzipped whole, so the probe
  is marked too), cmd counts the zone-3 and zone-4 marks itself. The report names the mark as the cause only under a policy
  that checks it, and notes a network path, which Windows can place in the
  Internet zone.

A new printed `Command:` line shows the reader how to list the marks and
their zones themselves. The policy evidence now shows `Restricted
(EnableScripts=0)` when Group Policy turns script execution off, which it
used to report by the ExecutionPolicy value alone. And the console's `[!]`
lines on a blocked run printed as `[]` (delayed expansion ate the `!`);
they read `[STOP]`.

**What I had wrong.** CLAUDE.md said the probe "runs once before the first
helper". It never did: `threat_list_seed.ps1` runs before it on every run, and
`ttp_merge.ps1` does on `-updateTTP`. A fully marked copy under Unrestricted
would have hung there before the probe could say anything. A read-only review
of the plan found this before any code was written. The probe and every helper
before it now run `-NonInteractive`, so a question fails at once. The
documented field_test commands do the same, because under `Tee-Object` a
marked field_test's own question might not show.

**Measured, not argued.** The readonly job plants each Group Policy on a copy
of the checkout and asks Windows itself which marks it treats as downloaded:
zones 0 to 5, a stream with no header and an empty stream, under both
policies. The probe's rule is pinned to that answer: the job fails if Windows
refuses a script the probe reads as local. Both bats must then stop and name
two zone-3 helpers and not a zone-2 one. With the probe marked too, cmd must
count 3 and not 4. The hang itself is measured: a marked probe in its own
console, without and then with `-NonInteractive`. A fully marked copy run the
way a person runs it, in its own console with the console log on, must stop
within three minutes. A Linux guard keeps the bats' wiring. The first run
answered: both policies run zones 0 to 2, a header-less stream and an empty
one, and refuse zones 3 to 5. Without `-NonInteractive` the marked probe was
still waiting after 20 seconds, so the hang was real. With it, PowerShell
refused at once, and under Unrestricted its message is
`AuthorizationManager check failed.`, which names no file.

### Sections 18c, 18d and 18h are proven to fire, each beside a look-alike that must not
18a and 18f had been proven by harness plants, and 18b and 18e by planted
pipes and tasks in the helpers job. 18c (services), 18d (staging files) and
18h (registry) had never matched anything in a test. The plant harness now
plants one indicator each that the lists name, and one look-alike each that
only resembles one:
- **18c** matches a service's name or display name as a substring. A
  never-started service named `dz_selftest_ioc_PSEXESVC` (PsExec's service
  name) must be matched. Its twin carries the real Windows name
  `SecurityHealthService`, and the list's look-alike entry
  `securityhealthservice2` must not match it. Both run `notepad.exe`, a validly
  signed Microsoft binary, so Section 7 grades them clean and cannot satisfy
  the Section 7 case for its own plant. The names avoid the harness's
  `dz_selftest_evil` marker for the same reason.
- **18d** tests an exact path. A harmless text file at the listed
  `%TEMP%\beacon.bin` must be matched. The same name in a folder the list does
  not name must not be.
- **18h** looks a value up by exact name. A per-user Run value named
  `ChromeUpdate` must be matched; it points at a file that does not exist, so
  nothing can run at logon. A value whose name only contains it
  (`ChromeUpdateHelper_dz_selftest`) must not be.

Each match must reach the ledger under its own section and technique
(`WARNING|18|T1543`, `CRITICAL|18|T1074`, `WARNING|18|T1112`). Each twin is
graded only when its sibling matched, and is catalogued in
`tests\benign_corpus.txt`. The cold cleanup removes each plant only by its
marker: a `beacon.bin` or `ChromeUpdate` value that is not the harness's is a
real indicator, and evidence, so it is kept and named. T1074 and T1112 are now
CORE in `tests\emulation_corpus.txt`. T1112 used to be UNTESTABLE ("no single
safe artifact to plant"); the Run value is that artifact.

The list's other registry entries are not planted on purpose. Defender
policy, UAC, LSA, the COM hijacks and the proxy setting would each change how
the machine behaves. 18h's bad-value judgement is pinned instead on real
machine state: the full-run job asserts 18h does not list `EnableLUA` on a
runner with UAC on. That was the 2026-09-24 field bug, where a runtime list
missing its bad-value column turned UAC ON into an IOC. `top_findings` gained
analyst notes for the service, named-pipe and scheduled-task hit lines.

### A user named O'Brien gets a dashboard, remediation fixes and a Section 11 history; the [CRITICAL] census counts again
The batch files build PowerShell as text, and wherever they pasted a path
between single quotes, an apostrophe in it ended the string early. That
covers `C:\Users\O'Brien`, `Mary O'Brien`, and `O’Brien` typed with a
typographic apostrophe, which PowerShell also reads as a quote. The whole
script was then a parse error that printed and raised nothing. Section 18's
five blocks were fixed in #242. A sweep of both scripts found the rest:
- **The dashboard script** pasted `SUMCODE` and `SUMCOUNT`, which live in
  `%TEMP%` under the user's profile even on an elevated run, plus the three
  remediation paths and the ledger path. For such a user there was no
  dashboard, from either script. The remediation script still appeared,
  because cmd writes its safety header before the dashboard runs, but it held
  only that header: no fixes and no closing lines.
- **Section 11's PowerShell-history block** pasted `%APPDATA%`, so the
  history was never shown.
- **The end-of-run `[CRITICAL]`-line census** pasted the report path, which
  sits under the profile for a standard user. It also never worked for
  anyone. It was a `for /f` backtick command that began with `"%PWSH%"`, the
  shape CLAUDE.md records as running nothing: `cmd /c` strips the outer
  quotes and the command is mangled. So `CRIT_COUNT` kept its 0, and the
  alarm it feeds could never fire. That alarm is the one that notices a
  section printing `[CRITICAL]` but raising something lower. The census now
  reads its count through a file and `set /p`. When it cannot read a count,
  the alarm says it checked nothing, instead of passing silently.
- **The elevated script's console-log capture and its `-updateTTP` /
  `-importTTP` sanitizer** pasted their paths too. On the elevated script
  those paths sit under `C:\SecurityAudit`, so no user name reaches them;
  changing them is hardening, not a fix anyone could have hit. The noAdmin
  script's capture already read its path from the environment.

Every code site now reads its path from the environment (`$env:REPORT`,
`Join-Path $env:APPDATA ...`); cmd's variables are the child's environment.
No quoting is involved, so apostrophes, typographic apostrophes, spaces and
`$` are all safe. The six printed `Command:` lines per script that a reader
pastes (five `IOCDIR`, one `APPDATA`) write `'%IOCDIR:'=''%...'`. cmd doubles
the apostrophe, and a doubled apostrophe is a literal one inside a
single-quoted PowerShell string. A typographic apostrophe is not doubled
there, so for that one case the printed line is still not pasteable.

How it is proven:
- **`tools\lint_quoted_paths.ps1`** works out which variables hold a path
  from the scripts' own `set` lines, followed to a fixpoint, so a path
  variable added later is covered. It fails on any of them pasted into
  PowerShell code in any quoting. Between single quotes an apostrophe ends
  the string; in double quotes a `$` or a backtick is expanded; unquoted, a
  space splits the argument. It covers every line shape the scripts use or
  CLAUDE.md prescribes (`if ... echo`, redirection first, `(echo ...)`),
  `%~dp0` and `for`-variable paths. It also fails on a printed `Command:`
  line that does not double the apostrophe. On `main` it reported the 32
  sites above. Its `-SelfTest` reverts one fixed site of each kind (the
  dashboard, the census, the history block, a printed line, the delayed
  form), and plants each line shape and quoting with a path in it. It checks
  that a state value, a comment and a newly added path variable are each
  handled correctly. It does not revert every one of the 32 sites.
  `lint_report_echo` now renders cmd's `%X:'=''%` on a path holding an
  apostrophe before it parses a printed command.
- **The standard-user CI job's test account is named `dz o'smoke`**, with an
  apostrophe and a space, so that user's report, ledger, remediation scripts,
  `%TEMP%` and `APPDATA` all sit under `C:\Users\dz o'smoke`. Run 1, through
  `field_test.ps1`, must print the dashboard, and the dashboard must fill in
  the stage-1 remediation script: the file must parse and hold the closing
  line only the dashboard writes. The census must run. A PowerShell history
  planted in the
  profile before run 2 must show in Section 11.
  An earlier draft checked only that the remediation file existed and parsed.
  The review showed that passes on the old code, since cmd writes the header
  either way.
- **The full-run job** runs the audit with `TEMP` and `TMP` under
  `C:\dz_ci_o'brien`, and `APPDATA` under `C:\dz ci o'brien`, with a planted
  history. The same three things must hold.
- **The helpers job** takes the census lines from the bat and runs them in
  cmd against a report under an apostrophe-and-space folder holding two
  `[CRITICAL]` lines. They must count 2. The old `for /f` form, run the same
  way on a plain path, must count nothing: measured, not argued. The printed
  18e command, echoed by cmd with an apostrophe in `IOCDIR`, must parse and
  run, and the undoubled form must not parse.

### Section 18: every IOC match that cannot run says so and raises it; 18e reads tasks in any language
Misses first, both mine:
- **PR #241 broke the Section 18 summary.** Rewriting it into gotos left the
  hits branch behind an `IOC_HITS==0` test, which is never true there, so
  with any IOC match the summary printed nothing. No test read the summary.
  It now prints its tally, and says when checks above could not run. The
  plant harness asserts the tally line.
- **The backlog note behind this change was incomplete.** It named 18b and
  18e. The same unraised gap was in 18c, 18d, 18h and 18k, and in the
  "could not list" branches of 18a, 18b, 18c, 18e and 18g. It also said the
  summary counted these lines as gaps. That was false for 18e and 18k: their
  `[INFO] ... skipped` lines match none of the words the summary counts.

What changed:
- **A matcher that cannot run raises a gap.** When its list is missing or
  holds no entries, or Windows will not list processes, pipes, services,
  tasks or command lines, each check prints `[WARNING] <check> IOC match NOT
  performed -- <reason>`. It raises a gap-worded ledger row under its own
  section and technique. It never reads `[OK]`, and a gap does not count as
  an IOC match. The staged blocks write `dz_iochit_18X_gap.txt`, which both
  bats read. `ioc_hash_check.ps1` does the same for a missing list, or one
  with no valid SHA256 row.
- **18e uses `Get-ScheduledTask` instead of schtasks' CSV.** It matched on
  `TaskName` and `Task To Run`. schtasks takes its column names from its
  language files, so on a non-English Windows those columns did not exist,
  nothing was compared, and 18e printed `[OK]`. That is a permanent
  all-clear for anyone not on English Windows. The CSV also cuts the command
  line at about 261 characters, so a match later in a long command was never
  seen. 18e now matches the task's full path and every action's complete
  command line. Its `Command:` line is runnable PowerShell, and
  `Get-ScheduledTask` joined the command probe's read-only allowlist.
- **An 18k hash match is raised CRITICAL.** `ioc_hash_check` prints
  `[CRITICAL] ... QUARANTINE IMMEDIATELY` for a file with a known-bad
  SHA256, and both bats raised it as WARNING. A hash match alone ended the
  run at exit 2 beside a printed `[CRITICAL]` line, and the bat's own
  ledger-divergence alarm fired.
- The noAdmin bat's 18e marker is renamed to match the elevated bat's, so
  Section 18 is the same in both, apart from the noAdmin driver note.

How it is proven:
- The gap branches only run when something is missing, which no healthy
  machine shows. `tests\section18_gaps.ps1` renders each staged block the
  way cmd writes it and runs it. With no list, and with a comments-only
  list, it must print the NOT-performed line and write its gap marker, with
  no `[OK]` line and no hit. It also checks that both bats carry the same
  blocks and that each bat deletes, reads and raises each gap under the right
  technique. Its `-SelfTest` proves twelve named defects each fail for their
  own reason, among them the summary guard restored. The `[SKIPPED]` revert
  is caught both by reading the bat and by running the block.
- lint.yml runs it on Linux, where the Windows listings do not exist, so
  18b, 18c and 18e also prove their "could not be listed" branch.
- The Windows helpers job runs it under 5.1. The shipped lists must give no
  gap. A planted named pipe must be matched. Planted scheduled tasks must be
  matched by name and by an action argument 300 characters in, and a twin
  task holding no list entry must not be. A missing hash list and a
  comment-only one must each print NOT performed and write the gap marker.
- A healthy runner raises no Section 18 gap. The plant harness, the
  full-run job and the standard-user smoke test all assert it. On the
  standard-user path a false gap would not change the run's MAXSEV, so
  nothing else would notice it.
- `assert_printed_findings_raised` gained contracts for the 18b, 18c, 18d,
  18e, 18h and 18k findings and their gap lines. `lint_shared_copies` pins
  `Expand-CmdEscapes`, which the test copies from `lint_remediation`.

**A read-only review of the change, before the first push, found three more
ways Section 18 could read clean having checked nothing:**
- **No ThreatLists folder at all.** The bat printed `[SKIP]`, jumped past
  every match, raised nothing and left the gap count at 0, so the dashboard
  tile read PASS: "no threat indicator matches across all categories". That
  happens when someone copies the bat and `tools\` without `ThreatLists\`.
  It is now `[WARNING] IOC sweep NOT performed`, with an `IOCSWEEP` ledger
  row, and the tile reads "not an all-clear".
- **An apostrophe in the folder path.** The five staged blocks pasted the
  list folder between single quotes. The standard-user script keeps it under
  the profile folder, so for a user named `O'Brien` each block was a
  PowerShell parse error. It printed no verdict and raised nothing, and the
  summary read `[OK]`. The blocks now read the folder from the environment
  (`$env:IOCDIR`). Each block also writes a done marker as its last act, and
  a block that stops before its verdict, for this reason or any other, is a
  raised `NOT performed` line. The same flaw is in 7 more lines per script,
  outside Section 18. It is recorded in the backlog as the next change.
- **18f when `ipconfig /displaydns` printed nothing at all** was still an
  unraised `[SKIPPED]`. It is now a raised gap. An empty cache while the DNS
  Client is running stays `[SKIPPED]`: there the input is absent, not the
  listing.

The review also found that the new test's `-SelfTest` would break on a
Windows (CRLF) checkout. It now runs on Windows too. It also found that "a
gap never counts as a match" was claimed but not asserted. It is asserted
now, with a mutation that adds `IOC_HITS+=1` to a gap read.

CI's first Windows run then failed on the new test itself, before it checked
anything. Its repo root came from `$PSCommandPath` in a `param()` default,
which Windows PowerShell 5.1 leaves empty when a script is run with
`powershell -File`. pwsh 7 fills it in, so every Linux run had passed. The
root is now derived in the script body from `$PSScriptRoot`. CLAUDE.md
records the rule.

### Sections 18a, 18f and 18g: one matcher that cannot read clean on failure, and plants that prove 18a and 18f fire
No test had ever planted a positive 18a match (a running process named on
`ioc_processes.txt`) or 18f match (a C2 domain from `ioc_domains.txt` in the
DNS cache). Reading the two sections showed they could also print
`[OK] No ... IOC matches.` having matched nothing:
- **The exit code checked was the wrong one.** They ran
  `findstr /i /g:<list> <file> | findstr /v /c:"#"`, and in a cmd pipe
  `%errorlevel%` is the LAST stage's. When the first findstr failed (list
  unreadable -- 18f never checked that its list existed -- a line too long,
  out of memory), its error went only to the console. The second findstr got
  no input and exited 1, and the report said `[OK]`.
- **The list's own header picked the match mode.** findstr treats every
  search string as literal or every one as a pattern, depending on the first
  line, which is `# Last verified by doze_sec: <date> <time>`. The time
  separator comes from the culture. Where it is `.`, the header holds a
  pattern character and the whole list silently became patterns.
- **Comment lines were search strings,** although the header said findstr
  ignored them. The bare `#` lines (9 in `ioc_processes.txt`, 6 in
  `ioc_domains.txt`) matched any line containing `#`, which the second
  findstr then removed, so a real hit on such a line vanished.

All three sections now match with `tools\select_lines.ps1 -PatternFile`,
already used by 18g. It skips comments and blank lines and matches as a
literal, case-insensitive substring. Its exit code is 0 for a match, 1 for
none, and 2 for nothing to match with. Exit 2 now prints
`[WARNING] <check> NOT performed -- <list> could not be read or holds no
entries` and raises a gap-worded row under the same section and technique. It
used to print `[OK]` in 18g too. `select_lines` gains a `-SelfTest` that runs
the script as a child process, so the exit codes it checks are the ones
cmd.exe sees. It has 12 cases: comments never searched, a literal `.`, a hit
on a line holding `#` kept, a comment-only or missing list is 2, and others.
The list headers that said "matched via findstr" now say how each list is
really matched. That reaches a machine's runtime copy only when the copy is
replaced. The seed keeps a copy whose verified date is newer than the
release's, and every online sync re-stamps that date, so a synced machine
keeps the old comments until `-resetTTP`. On a machine whose copies are still
dated 2026-06-06, the first run prints five `runtime copy replaced by the
release baseline` lines: the dates tie and the content differs, so the
release wins. The change is in comments only, not entries.

The plant harness gains four cases:
- A copy of ping.exe named `dz_selftest_evil_chisel.exe`, running from
  `C:\dz_selftest_ioc\`, must be matched in 18a.
- Its twin, named after an RMM agent the list deliberately dropped, must not.
- A HOSTS line `127.0.0.1 dz-selftest-evil.ngrok.io` must be matched in 18f.
  Windows preloads HOSTS into the cache `ipconfig /displaydns` lists, so
  nothing is sent to the network. If the DNS client did not load the line,
  the case is declared void, not passed.
- Its twin, `dz-selftest-benign.ngrok.com`, the vendor's own site, must not.

Each match must reach the ledger under its own section and technique
(Section 3 also raises T1071.004). Every expectation is anchored inside its
subsection, because Section 3 copies the whole DNS cache into the report and
a bare name match would pass whether or not 18f fired. Cold cleanup stops the
processes by path, and the HOSTS lines carry the existing marker. The two
twins have ADVISE corpus entries. Contracts were added to
`assert_printed_findings_raised`, and `top_findings` gained analyst notes for
the three findings and the gap lines. lint.yml checks that each section in
both bats branches three ways on the exit code, and that the old two-way
branch fails that check.

**An adversarial review of this change (four lenses, a skeptic per finding)
found 13 defects, all fixed before the first push:**
- The new `select_lines -SelfTest` would have failed on every Windows
  PowerShell 5.1 run. Under the CI step's `Stop` preference, 5.1 turns a
  child's redirected stderr into a terminating error, and that hits exactly
  the exit-2 cases the test exists to prove. Three reviewers found it
  independently. The self-test now sets `Continue` first.
- The Section 18 summary still said "[OK] No threat indicator matches found
  across all IOC categories" when a category above it had printed NOT
  performed, and the dashboard showed a PASS tile with the same words.
  `tools\count_gaps.ps1` now counts the section's NOT-performed, `[SKIPPED]`
  and `[DEFERRED` lines from the byte offset where the sweep began. With
  any, the summary reads "not an all-clear" and the tile reads INFO. An
  unreadable count is -1, never 0.
- 18f read `[OK]` when the DNS Client service was stopped. `ipconfig` prints
  its banner even when it cannot show the cache, so a non-empty file proved
  nothing. 18f now requires a record's dashed underline, which appears in
  every language. With none, a stopped service is a raised NOT-performed
  line, and a running service with an empty cache is a declared `[SKIPPED]`.
- The harness's ledger check ignored a voided 18f plant, so the job would
  have failed when the DNS client did not load HOSTS. It now checks a row
  only when the match was printed. Each benign twin was also graded `[OK]`
  when its matcher never matched anything. A new `TestableIf` precondition
  grades the twin only when its sibling plant matched, and reports SKIP
  otherwise.
- The new CI check accepted five ways of breaking the branch it guards. It
  now reads the block line by line, from the call through the five lines
  after it, with exactly one way into `[OK]`. It runs all six named
  mutations and requires each to fail.
- The printed `Command:` lines (`... | select_lines.ps1 -PatternFile ...`)
  could not be run. They are now PowerShell a reader can paste: the list's
  entries, then the same literal, case-insensitive match over
  `Get-CimInstance Win32_Process` or `Get-DnsClientCache`. The command probe
  runs them; `Get-DnsClientCache` was added to its read-only allowlist.
- The older HOSTS plant got the same trailing-newline guard as the new ones.
- The CHANGELOG had two inaccuracies: the bare `#` line count, and the
  header fix reaching runtime copies.

**CI's first run found one more, and reading it found two beside it.** One
of the three HOSTS cleanups failed with `Stream was not readable`. It healed
in the same run, because each cleanup drops every marker line and the next
two succeeded, but a cleanup that fails on someone's VM leaves a DNS-hijack
line in their HOSTS file. Reading the code showed two more defects:
- The cleanup rewrote HOSTS through `Get-Content` / `Set-Content -Encoding
  UTF8`. On Windows PowerShell 5.1 that writes a BOM and re-encodes every
  line, so the owner's own HOSTS file came back changed.
- `cleanup_selftest.ps1` caught any HOSTS failure and reported it as
  `ABSENT`. The recovery script said a plant was gone when it could not
  remove it.

All three HOSTS cases and the cold cleanup now call one helper,
`Remove-HostsMarkerLines`. It drops only the marker lines and leaves every
other byte as it was: encoding, BOM and line endings. It writes only when it
removed something. A failed read or write is retried up to five times, 400 ms
apart. When it takes more than one attempt it prints how many and the first
error. When it still fails, it throws with the error of the call that failed.
In the cold cleanup a missing HOSTS file is `ABSENT`, and a failure is an
error that sets exit code 1. The cold cleanup carries its own copy, because it
must run standalone. `lint_shared_copies` now scans `tests\` as well as
`tools\` and keeps the two copies identical. Two copies have no majority
text, so when they differ the lint names both.

Not changed, noted: 18b and 18e read their lists in PowerShell, and a missing
list there prints `[SKIPPED]` / `[INFO]` without raising. The summary now
counts those lines as gaps.

### The USB stick: an adversarial review of this PR, every finding fixed before merge
Five lenses, each finding re-checked by a skeptic. All 24 findings held, some
at lower severity; none deleted anything this laptop had not written or
touched another disk. The ones that mattered for trust:
- **A rollback read `[OK]`.** A visited machine could put back an OLDER copy
  this laptop once wrote: the files and that copy's manifest, saved on an
  earlier visit. If the stick came home under a new volume ID, the content
  fallback found the old manifest and printed "exactly what this laptop put
  there". `-Refresh` would then delete the evidence. `-Refresh` now retires
  the manifest of the copy it replaces (`<file>.superseded`; the store lists
  `*.sha256` only), so an old copy never matches again. The self-test plays
  the attack through: v1 made, refreshed to v2, the saved v1 put back. It
  reads UNVERIFIED under a new ID and shows differences under the old one.
- **The root record was chosen by how little it reported.** Among exact
  matches, the fallback preferred the manifest whose stick-root record hid
  the most, so another stick's record could hide a planted `EFI\BOOT` file.
  Matching on the stick's own manifest copy removes the choice: one stick,
  one manifest, its own root record.
- **The stick's own manifest copy was never checked.** -Verify ignored it and
  -Refresh deleted it whatever it held. It is now compared byte for byte with
  the laptop's: rewritten is `[CHANGED]`, missing is `[REMOVED]`, and -Refresh
  refuses either way.
- **A link or a file in place of `doze_sec`, under a new ID,** got "There are
  no manifests" and exit 2, even when the store held manifests. It now
  always reads `[LINK]` or `[CHANGED]` plus the evidence warning, exit 1.
  Remove-StickCopy checks for a link before anything else.
- **`-Manifest` accepted a file on the stick itself.** That is now refused.
  With an empty store, the message says "this laptop cannot vouch for this
  copy: do not run it".

Smaller fixes:
- PowerShell turns an exception thrown by a property getter into `$null`, so
  `FileInfo.Attributes` on a BitLocker-locked or unrecognised volume read 0, an
  ordinary file. The picker therefore offered an unreadable stick for checking.
  `Get-EntryState` now calls `[IO.File]::GetAttributes` and returns
  `unreadable`, and the picker refuses such a drive with that reason.
- `-Refresh` with no exact match now lists the candidates and deletes
  nothing. It used to say "this laptop holds no manifest".
- The picker offers `-Refresh` only for sticks that hold a copy.
- A failed drive listing in a window that is not elevated says so and names
  `-Drive E:`.
- The printed `-Verify` command carries the resolved folder (and
  `-ManifestStore`), so it really works from any folder.
- The content-match note says why the stick was matched by its files: a new
  port, an unreadable volume, or a moved folder.
- The stick is read once per check, and files are hashed by stream. Matching
  against many manifests no longer re-reads the stick for each, and a planted
  huge file cannot exhaust memory.

Docs: the ZIP folder is `doze_sec-` plus the branch name with `/` turned into
`-` (`doze_sec-claude-code-review-3qcjyn`). The no-argument `-Verify` needs an
administrator window; `-Drive E: -Verify` works in a normal one. Three
mutations of the new safeguards each fail the self-test: a retired manifest
still listed, the manifest copy not compared when matching by content, and the
link checked after the missing-manifest case.

### The USB stick script asks which drive
Run `tools\make_usb_stick.ps1` with no drive letter and it lists the drives.
Only the USB sticks it would accept get a number. Every other drive is listed
with the reason it is not offered: the Windows disk, a disk not on the USB bus,
a stick that already holds the tool (`-Refresh` replaces that copy, `-Verify`
checks it). The person types a number, then that drive's letter to confirm.
Nothing is written before that, and a wrong answer, an empty one or `Q` writes
nothing. With `-Verify` it offers the sticks that hold `doze_sec`, including a
write-protected one, since reading back needs no write. In a window that cannot
ask (`powershell -NonInteractive`) it stops at once and names the `-Drive`
form. It never waits. `-Drive E:` still skips the questions. Self-tested with
injected answers (18 cases, 20 with the review fixes above). Three mutations each fail the self-test:
numbering refused drives, skipping the confirmation, and offering a stick with
no copy to verify. On the Windows runner, CI checks that `-ListCandidates`
refuses the system drive. It also checks that the picker run non-interactively
exits 1 within two minutes without copying.

### The USB stick from a download is the stick CI tests; a re-identified stick still verifies
The owner tried to make the stick before the PR adding the script was merged,
so the script was not in their checkout. Making it from GitHub's Download ZIP
instead was then checked by reading the code (two tracers, seven skeptics and
a completeness critic, reading only). The route works, and the check turned up
four things, all fixed here. None of them deleted anything or vouched for a
changed stick:
- **Line endings.** Only `.bat`/`.cmd` were written with CRLF. From a ZIP,
  which carries the repo's LF endings, every `.ps1` and `.txt` reached the stick
  LF-only. A Windows checkout, the only thing CI ever built a stick from, is
  CRLF throughout. findstr's `$` anchor needs a CR, so Section 18i printed a
  stray blank line, and `findstr /g:` had never been run against an LF-only
  list. Every text file (an extension allowlist; a file holding a NUL byte is
  left alone) is now written with CRLF. The conversion is byte-exact through
  Latin-1, safe for UTF-8, and much faster than the old per-byte loop.
- **A stick with a new volume ID.** `-Verify` found the laptop manifest only by
  volume ID. Windows can give a stick with no serial number a new ID in another
  USB port, and the stick then read `[UNVERIFIED] ... make the stick again`. A
  failed volume lookup was swallowed with the same result. `-Verify` and
  `-Refresh` now fall back to the newest laptop manifest the copy matches
  exactly, and say so. "Exactly" counts every file AND the stick's own copy of
  that manifest, byte for byte. That copy is what makes a stick's manifest its
  own: two sticks made from the same checkout hold the same files, but each
  holds a different manifest. No exact match gives `[UNVERIFIED]` (exit 2),
  never a TAMPERED verdict against a manifest that may belong to another
  stick. The message lists every laptop manifest with its difference count
  (or why it was not compared) and points to `-Manifest`. A manifest that
  cannot be read is now listed with its reason; it used to be skipped in
  silence.
- **Which guide, where the results go.** The make run's last lines name the
  guide on the stick (`E:\doze_sec\docs\second-machine.md`); an older checkout
  can hold an older guide that has no warning about the results folder. They
  also say to bring results back outside `E:\doze_sec`, since anything added
  there reads as tampering.
- **The ZIP route is documented**, including the trap that sends a first run
  to the same "does not exist" error: the ZIP holds its own top folder, and
  Extract All's default destination adds another.

CI: the read-only job now builds its stick from a `git archive` with
autocrlf off. It asserts the source really is LF-only, so the step cannot pass
on a source that tests nothing. It plants Mark of the Web on every file, puts
the tree in a nested folder, and runs the script with `-ExecutionPolicy Bypass
-File` as a person does. It asserts that no bare LF and no mark reached the
stick. field_test then runs from that stick with every existing assertion. A
copy in a new place must verify by content, and a copy that was also changed
must read UNVERIFIED (exit 2). The self-test grows to 84 cases on Windows (82
on Linux, where the 3 stream cases skip and the case-collision case runs);
113 on Windows with the drive picker and the review fixes below.
Five mutations each fail it: normalisation limited to batch files again, no
content fallback, a match that ignores differences, the NUL guard removed, and
no root ranking.

Found while reading, not fixed here: no test has ever planted a process name
from `ioc_processes.txt` (Section 18a) or a domain from `ioc_domains.txt` in
the DNS cache (Section 18f). Both detections have never fired in a test.

### Carry the tool on a USB stick; two defects found on the way
README, readMe.txt and docs/second-machine.md now explain how to put doze_sec
on a USB stick with tools built into Windows, and how to run it from there.
`tools\make_usb_stick.ps1` makes the stick. It never formats anything. It
accepts only a USB-bus disk that is not the boot or system disk. It leaves off
`.git` and the plant harness, and names each file it skips. It copies file
contents only, so Mark of the Web does not travel, and writes the batch files
with CRLF line endings. It reads every file back and keeps a SHA-256 manifest
on the laptop. `-Verify` checks a returned stick against that laptop copy,
never the one on the stick. It lists files changed, added or removed, new data
streams and links, and root files that can run or boot and were not there when
the stick was made. It never follows a link: a junction planted in place of
`E:\doze_sec` is reported, and nothing behind it is read. The checker itself
stays off the stick, so the one that vouches for a stick has never travelled.
It also refuses to run from the target. `-Refresh` deletes only files the
laptop manifest lists, and only when the copy is still exactly what the
laptop wrote: saved results or evidence of tampering make it refuse and list
what it found. An adversarial review (five lenses, each finding re-checked by
a skeptic) found 13 real defects before the first push, and all are fixed:
- Stream enumeration threw on FAT32/exFAT under Windows PowerShell 5.1.
- An unreadable stick (BitLocker-locked, Mac-formatted) was called
  "unformatted", with format advice.
- `-Refresh` could delete saved results.
- A junction in place of the tool folder was followed.
- The checker shipped on the stick, and the documented back-home command was
  relative.
- Root files already on the stick were flagged as tampering.
- Results could travel on to the next PC.
- Way B used Documents, which OneDrive may sync.

The stick is not bootable, and the docs say why. The audit checks the running
Windows, so a booted stick would audit itself. Windows' own bootable stick has
no PowerShell. And boot changes can send a BitLocker PC into recovery. For a
check from outside Windows, the docs point to Microsoft Defender Offline. The
read-only CI job now runs field_test from a copy the script made, then
verifies that copy is unchanged. That proves the reduced file set is enough
and the audit writes nothing into its own folder, so a write-protected stick
works.

Defects found along the way, all fixed:
- The VirusTotal self-check abort (exit 7) jumped past the RunOnce cleanup
  after INIT 8 had created the resume entry, so the next logon would have
  relaunched the audit. A lint.yml step now requires the delete before every
  early exit after INIT 8, and it fails on the pre-fix scripts.
- A `-noAdmin` run wrote its console log to `C:\SecurityAudit` while
  promising to write only the user's own folder. The log now goes to the run's
  output folder, and the standard-user CI job asserts it. The path now reaches
  Tee-Object through the environment (`-LiteralPath $env:...`), so no
  apostrophe in a profile name -- straight or typographic -- can break it.
- Found by the same review, and older than this change: the noAdmin RunOnce
  resume entry left out `-noAdmin`, so a resumed standard-user run would have
  stopped FATAL at the admin check. It now carries the switch, and field_test
  accepts the longer command line.

### Copied helpers cannot drift
The tools are self-contained by design, so `Get-RegKeyLastWrite` lives in five
tools and `Get-WhenLine` / `Write-WhenCaveat` in four. `tools/lint_shared_copies.ps1`
fails CI when any copy differs from the others (line endings aside), naming the
file and the first differing line; its self-test drifts a temp copy each way.
It found one drift on its first run -- `pending_reboot_check`'s copy had lost a
comment line -- restored here. No behaviour change.

### A managed machine can no longer make the audit read CLEAN while blind; a second-machine runbook
Every helper and every staged block runs as `powershell -ExecutionPolicy Bypass
-File`. An execution policy set by Group Policy (MachinePolicy or UserPolicy,
e.g. AllSigned) overrides `-ExecutionPolicy Bypass`, and AppLocker or WDAC run
PowerShell in ConstrainedLanguage, where the .NET calls the checks use throw.
A refused helper writes no marker, no marker reads OK, so on such a machine the
sections would have said CLEAN for checks that never ran -- and on Windows 11
24H2 (no wmic) INIT 3 would have read the build as 0 and field_test's `-dev`
would have carried the run on. Found by reading, while writing the runbook for
a machine that may be managed; no field run showed it.

Both bats now run `tools\exec_probe.ps1` once, right after the report header
and before the first helper. If PowerShell refuses the script, or runs it in a
language mode other than FullLanguage, the report opens with
`*** AUDIT NOT PERFORMED -- PowerShell will not run this audit's helper scripts
on this machine ***`, prints `Get-ExecutionPolicy -List` and the language mode
(read through `-Command`, which no execution policy blocks), and the run ends
with exit 1 and `STATUS: Nothing was audited`. A copy missing `tools\` says
so the same way. On an ordinary machine the report gains one
`[OK] PowerShell runs this audit's helper scripts (FullLanguage ...)` line,
which field_test now requires. field_test itself names a ConstrainedLanguage
session before anything in it fails, and names an AUDIT NOT PERFORMED report
in one line instead of a cascade of integrity failures. The read-only CI job
plants both conditions -- a MachinePolicy AllSigned value and the machine
`__PSLockdownPolicy=4` variable -- runs both bats under each, and asserts
exit 1, the banner, the evidence and no section verdict; each plant is
confirmed to have taken first and declares a `[ SKIP ]` if it did not, and a
`cmd` step removes it if the PowerShell step could not.

`docs\second-machine.md` is the runbook for backlog P0 #1: carry the folder
on a USB stick (no git, no GitHub login, nothing installed), paste a
preflight that says GO / NO-GO, read the warnings first (a work PC's security
software may alert IT, who may cut the machine off the network; someone
else's report holds their user names and software -- keep it private; never
the plant harness, never the remediation scripts), run field_test elevated
and not, bring the two output folders back, delete three folders.

### A driver finding carries its triage facts; BitLocker is declared once; per-user services stop churning the baseline
Three things the 2026-10-03 field runs showed, none a missed detection, each
the report being unhelpful or wrong about the machine.

**Driver findings.** The standard-user report printed
`Driver ...\PROCEXP152.SYS [ff9b3fc49bb3cd9a...] -- known BYOVD-abusable
driver ...` and nothing else. The owner then needed three commands and a
second opinion to learn what `driver_audit` already held: the driver had no
service and was not loaded, and the hash -- cut to 16 characters -- could
not be looked up anywhere. The finding line now ends with `:` and carries,
indented beneath it, the full SHA-256, the signer and Authenticode status,
the file's created/modified times, whether a driver service points at it
and is running (`LOADED`, `registered, not running`, or `on disk only`),
the matching Event 7045 install record or how far back the System log
reaches, and the commands to verify each. Severity rules are unchanged. The
helpers job asserts the block under its signed `gdrv.sys` plant (full hash
equal to `Get-FileHash`, `on disk only`).

**BitLocker, standard user.** Section 13 declared BitLocker
`[DEFERRED - ADMIN REQUIRED]` and then, four lines later, ran
`Get-BitLockerVolume` unelevated anyway and printed
`[SKIPPED] BitLocker status unavailable` -- so the coverage block read
`Checks SKIPPED : 1` and TOP FINDINGS added a coverage note for a check
already counted as deferred. The evaluated block now runs only with admin
rights. And the dashboard's BitLocker tile, in both bats, queried BitLocker
a second time -- the sixth tile that re-measured instead of stating the
section's verdict. Section 13 now writes `on` / `off` / `unavailable` (or
`deferred`) and the tile reads it; the full-run job asserts they agree and
the standard-user job asserts one declaration and a deferred tile.

**Baseline churn.** The elevated report's baseline block was ~95 lines, 48
of them one class: per-user service instances, which Windows names
`<template>_<suffix>` per logon session, so a new logon renamed all 24. The
diff now compares an instance under its template, but only when a real
user-service template exists and the instance runs its image -- a
look-alike name, or an instance repointed at another binary, is still
reported. Two values that repeated on every read-only run are excluded from
the OLD snapshot too: the Winlogon logon/logoff counters (excluded at
capture since #232, but an older snapshot still held them) and doze_sec's
own RunOnce resume entry -- by marker, not name: the data must point at one
of our bats. The helpers job re-suffixes the runner's instances in an old
snapshot and plants the resume name with a foreign binary as the twin that
must still be reported.

### Pending-reboot entries carry markers; every finding carries a note
The first field run of `pending_reboot_check` (2026-10-03 19:16) listed the
seven queued operations and read every one as `(source missing)`: the real
entries are prefixed, before the NT `\??\` prefix, by `*1` / `*2` on the
source and `*1!` on a rename destination. `!` is Microsoft's documented
MOVEFILE_REPLACE_EXISTING marker; `*N` is not on Microsoft Learn and is
written by Windows' own updaters (OneDrive, Edge, GamingServices). The strip
anchored on `\??\`, so the marker survived into the printed path and into
the existence probe. `Split-PendingEntry` now strips both markers and the
prefix, the probe receives the clean path, and the markers are shown beside
the operation (`[marker *1]`, `[markers *1, !replace]`); six cases pinned
verbatim, and both CI plants add a `*1`-prefixed entry. The same report's
TOP FINDINGS block still read "No specific analyst note mapped" for five
findings (Script Block Logging, hidden accounts, three ASR rules);
`top_findings` has notes for them, and the full-run job now fails on ANY
unmapped finding so the gap cannot reopen.

### The report is plain text again
The 2026-10-03 field report carried 100 NUL bytes, so `grep` called it a
binary file: `wevtutil qe ... /f:text` prints some message fields with their
NUL terminator attached (`Service Account:  LocalSystem\0` in every Event
7045 record, `Level: Information\0` in the Defender 1116/1117 block) and both
bats append that text as-is. `tools/report_format.ps1`, which already
rewrites the report before `top_findings` and `report_html` run, now strips
every NUL and writes the count to `-NulCountFile`; the summary declares it
(`REPORT HYGIENE: N NUL bytes removed from event-log text`), so the
sanitiser is auditable rather than silent. `tests/field_test.ps1` asserts
the report a person's machine produced holds no NUL byte; the full-run job
asserts the same on the runner's report and that a printed hygiene count is
never 0; the helpers job feeds `report_format` a sample with three NULs and
asserts they are gone, counted, and the surrounding text intact.

### Section 1 names what is pending
Every run on the owner's laptop exits 4 with "Reboot the system then re-run
the audit", and the 2026-10-03 report proved (WinInit Event 12) a boot on
2026-10-02 after which `PendingFileRenameOperations` was still set. The
check tested only that the value existed, printed nothing of what it held
or when it was written, and its `catch{}` turned an unreadable key into
`[OK] No pending reboot detected`. `tools/pending_reboot_check.ps1` replaces
the inline block in both bats: it reads the Windows Update and Component
Based Servicing flags and `PendingFileRenameOperations` (+ `...2`), parses
the REG_MULTI_SZ into `delete:` / `rename: a -> b` operations (Microsoft's
MoveFileEx contract; a missing source is said), prints them indented
beneath ONE `[WARNING] Reboot pending: ...` line that ends with a colon so
`top_findings` carries them, and reads each flag key's RegQueryInfoKey
last-write time against `LastBootUpTime`: written AFTER the boot is fresh (a
Restart will apply it); written BEFORE is stale (it survived a restart --
re-created by a component, or never processed because Fast Startup's "Shut
down" hibernates the kernel and does not run the queue; the report names
`HiberbootEnabled` and says Restart, not Shut down). The bats read the age
from a state file: a stale queue changes the `[EXIT 4]` lines and the
summary STATUS from "reboot and re-run" to "restarting again is unlikely to
clear it; review the queued operations". A flag that cannot be read is a
declared gap (`dz_reboot_gap.txt`, its own ledger row), never an all-clear.
The REBOOT row text and exit code are unchanged. `top_findings` keyed its
Windows Update note on `WindowsUpdate requires a reboot`, which the bat
never printed; fixed, and the PendingFileRenameOperations note now explains
the listing. Self-test 26 cases; the helpers job appends a rename to the
runner's queue and asserts it is listed by path and reads fresh (restored
in finally); the full-run plant appends instead of skipping so the
post-run step can assert the listing; a printed-findings contract for
Section 1 / REBOOT; corpus entry `[pending-reboot-flags]`.

### The baseline diff knows what changes by design
The 2026-10-03 elevated field run's one unpredicted ledger row was
`WARNING|17|BASELINE`, built from ten `[WARNING]` lines that were all
updates and installs: three `OneDrive Startup Task-<SID>` CHANGED where only
the version directory moved (the action is an UNQUOTED path with spaces, so
`Get-BinPath` took `C:\Program` as the binary, found nothing, and the
signature check never ran -- the sibling service with a quoted path read
INFO); `GoogleChromeElevationService` and the Codex MSIX service CHANGED by a
version segment (validly signed, but the rule forgave Microsoft alone); NEW
`ZoomVDIMGMTTaskUser` (a Zoom-signed install); two NEW `\SoftLanding\` tasks
with an empty action (Windows' own COM-handler tasks, no executable to grade);
NEW `tcp/49670` for `jhi_service` bound to `[::1]` only; and
`Winlogon\LastLogOffEndTimePerfCounter`, a counter Windows rewrites at every
logoff, snapshotted as a persistence value. Every raise was right by the
rules and wrong about the machine. `tools/baseline_diff.ps1` now: walks an
unquoted action's space-separated prefixes to the first file that exists (as
CreateProcess does) before sign-checking; grades CHANGED records by the
CURRENT binary's signer, so a validly signed non-Microsoft binary whose
record differs only in a version-shaped path segment is `[INFO] ... validly
signed by <CN> -- version bump` (a changed start mode, directory, argument or
hash is not a bump and stays WARNING naming the signer; unsigned stays
WARNING; RUN values are never downgraded); reads a NEW task/service/driver/
autorun validly signed by a non-Microsoft publisher, clean arguments, no
staging path, as `[INFO] ... a new install, not an update; confirm it is one
you made`; reads a NEW task with no executable action as a COM-handler task,
INFO under `\Microsoft\Windows\` and `\SoftLanding\`, WARNING anywhere else;
records each listener's bind address (`<owner> bind=<address>`), reads a
loopback-only listener as INFO whatever the owner or range, compares PORT
records by owner so a baseline saved before the field existed causes no
CHANGED storm, and raises a listener that moves from loopback to a
network-reachable address; and excludes the two Winlogon logon/logoff perf
counters from the snapshot by exact name, declared once when the snapshot is
saved. WARNING lines now carry the reason in parentheses like INFO lines do,
and `top_findings` has analyst notes for every baseline line (they read "No
specific analyst note mapped" before). Self-test 27 -> 72 cases, the ten
field lines pinned verbatim in both directions; the helpers job opens a
loopback listener and an all-interfaces listener during the diff and asserts
INFO and WARNING respectively, and asserts the snapshot's PORT records carry
a bind and hold no Winlogon counter; four corpus entries.

### The ledger row of a raised gap names the gap
The second half of the 2026-10-03 vocabulary decision. A tool that could
not run raised WARNING through its one severity marker, and the bat's
`:dz_finding` call site has one fixed message per marker, so the ledger row
named the finding the check WOULD have made: `log_gap` that cannot read a
log elevated filed "Event-log records missing with no clear event";
`cross_api` that cannot enumerate the Task Scheduler filed "Cross-API
disagreement or hidden task - rootkit indicator"; `hosts_check` on a missing
HOSTS file filed "Non-standard entries found in HOSTS"; the LSA tool's
UNKNOWN filed "LSASS PPL not enabled". The printed line named the gap since
#226, but the adjudication worksheet, the HTML findings index and the
remediation `led` triggers read the row. Eleven tools now keep two
severities -- what they observed (`dz_<name>.txt`) and what they could not
(`dz_<name>_gap.txt`) -- and both bats raise the gap marker as its own row
with gap wording under the same section and technique (16 markers, 32 call
sites), so verdicts, counts and contracts are unchanged and no `led`
trigger can fire on a gap. A gap-only run no longer prints the all-clear
line (driver, startup folder, module inspection). `lint_unraised_findings`
now requires the gap marker wherever a gap line is printed and its read in
both bats (10 tools on the tree before this change; the eleventh, `baseline_diff`, escaped the rule because its gap line carried no NOT-performed phrase, and now carries one); the
helpers job plants three gaps (missing HOSTS file, empty CBS directory, a
log that does not exist) and asserts the gap marker, no finding marker and
no all-clear line; the full-run job asserts every finding-worded row has a
non-gap finding line in its section.

### A shipped threat list's content change carries a new verified date
`ThreatLists/ttp_manifest.txt` changed content in three commits while its
`# Last verified by doze_sec:` header stayed at 2026-06-06; the 12:51 field
run then replaced the runtime copy "same date, content differs", right only
because the seed's tie rule favours the shipped file. The header now also
carries `sha256:<16 hex>` of the normalised entries (the sync tool's own
`Get-NormalizedHash` rule, written on every `-updateTTP` refresh), and
`tools/lint_threat_list_dates.ps1` fails when the entries drift from it,
when the header is missing, or when the date does not parse or lies in the
future. `-Stamp` re-verifies deliberately; `-Stamp -KeepDate` adopted the
digest on the nine IOC lists whose entries have not changed since
2026-06-06, and `ttp_manifest.txt` moved to 2026-10-03. The self-test
cross-checks the digest rule against the sync tool by AST so two copies
cannot drift. Expect ten `runtime copy replaced by the release baseline`
provenance lines on the first run after this release (the header line
differs, dates tie, the release wins), once.

### LSA Protection: the boot event is the fact, the registry value is the intent
Section 12 and `module_inspect` both decided whether LSASS runs protected
from `HKLM\...\Lsa\RunAsPPL` alone. Microsoft Learn ("Configure added LSA
protection"): a clean-installed, enterprise-joined, HVCI-capable Windows 11
22H2+ client runs LSASS protected BY DEFAULT with no `RunAsPPL` value, so a
registry-only rule reported exactly that machine as unprotected -- a
T1003.001 row, a WARN tile, and elevated a T1055 row for the lsass denial
the protection itself causes. The signal Microsoft names for verification
is WinInit Event 12 in the System log ("LSASS.exe was started as a protected
process with level: 4"), readable from a standard-user token.
`tools/lsa_protection_check.ps1` now decides on that event first and the
registry second, with the psv2 asymmetry: the event since this boot is
proof; the event absent is evidence only when the System log still reaches
back to the boot; the registry value is intent, which reads PENDING when it
is set but LSASS did not start protected (reboot pending, or value 2 on a
build before Windows 11 22H2); unknown is a raised gap, never an all-clear.
Measured ONCE in Section 4 (`-Mode Measure`, before module_inspect), printed
and raised in Section 12 (`-Mode Report`), read by module_inspect and by the
tile from the same state file. Fifteen self-test cases; the helpers job runs
it live and runs a declared experiment (can a synthetic WinInit Event 12 be
written on the runner?); a printed-finding contract pins the Section 12
WARNING to its row; corpus entry `[lsa-protection-on-without-registry-value]`.

### The LSASS PPL tile states Section 12's verdict; the intermittent standard-user alarm explained
The quoting added to `noadmin_smoke` in #225 named the alarm that had fired
on some standard-user CI runs and not others: `Dashboard verdict is CRIT but
ledger max severity is WARNING`, from the tile `[!! CRITICAL !!] LSASS PPL
DISABLED (RunAsPPL=0)`. Section 12 grades an explicit `RunAsPPL=0` and an
absent value both as WARNING; the tile re-read the registry and graded the
explicit 0 as CRIT, so the alarm fired on runner images that carry an
explicit 0 and stayed quiet where the value is absent. Section 12 now writes
its reading (`1`, `2`, `absent`, the sanitised value, or `unreadable`) to a
state file and the tile prints that, naming Section 12, with NOT graded when
no verdict was recorded. The standard-user job asserts the tile never reads
CRIT and names its source.

### lsass denied on a standard-user token is a deferral, not a finding
`module_inspect` printed `[WARNING] lsass module enumeration denied while LSA
Protection is OFF -- lsass injection NOT checked` and raised a T1055 row
whenever lsass refused enumeration and `RunAsPPL` was not set -- on a
standard-user token too, which can never open lsass whatever the machine's
state. The token, not the machine: the class CLAUDE.md names, found by
reading which raised-gap lines the standard-user path could print after the
`[SKIPPED]` retagging, not by a field run (the owner's laptop has
`RunAsPPL=1` and takes the `[OK]` branch). The verdict is now a pure
`Get-LsassDenialVerdict` graded by token: unelevated with protection off it
prints `[DEFERRED - ADMIN REQUIRED]` and counts through
`dz_module_deferred.txt` into `DEFERRED_COUNT` (both bats); elevated it stays
the raised WARNING; `RunAsPPL=2` (enabled without the UEFI lock, Windows 11
22H2+) now counts as ON instead of being graded as OFF. Self-test cases both
ways; the standard-user CI job asserts the WARNING never prints there and one
of the two declared branches does; corpus entry
`[lsass-unreadable-from-standard-user]`. **And the denial itself was never
detected on the standard-user runner**: the `.Modules` getter did not throw
for other users' processes there, it returned an empty list, so the
`catch`-only rule counted zero refusals and Section 4 read "179 unique
module(s) across 148 process(es)" from the user's own processes alone, with
no refused count printed. A refusal is now decided on evidence (a live
process with no readable module), the refused count names the token as a
cause, and the lsass branch runs where it never had.

### Defender exclusion tiles read Section 9's state line
The three Section 9 exclusion blocks (paths, processes, extensions) lived
inline in both bats, and the dashboard tile then called `Get-MpPreference`
AGAIN -- a second measurement of the kind the Defender real-time, tamper and
signature tiles had just been cured of. The tile also printed nothing at all
when `Get-MpPreference` returned nothing (an all-clear by omission), and
extension exclusions never reached the dashboard. The blocks are now
`tools/defender_exclusions_check.ps1` (pure judgement + self-test, marker
`dz_defexcl.txt`, the same "Defender exclusions configured" ledger row), it
writes `graded|paths|processes|extensions`, and three tiles state what the
section found, naming Section 9, with NOT graded when it could not query.
Each excluded item prints on its own `path:` / `process:` / `extension:` line
so an item cannot start a report line with a severity tag. The helpers job
runs the tool before and after planting a real path exclusion and asserts the
WARNING, the item by name, the marker and the state count; the full-run job
asserts Section 9 and the dashboard agree on every kind; a printed-finding
contract pins the exclusion WARNING to its ledger row.

### A raised gap prints [WARNING]; [SKIPPED] is never raised
Vocabulary decision (owner, 2026-10-03). 27 sites in ten tools printed
`[SKIPPED] ... NOT performed` and raised WARNING in the next line -- a blind
spot raised on purpose, because a view an administrator cannot open is itself
an anomaly. The section verdict then read "ISSUES FOUND -- review [WARNING]
entries above" with no WARNING line to find, and the summary's warning-line
count ran below the findings counted. Those lines now print `[WARNING]` with
the same NOT-performed wording; `[SKIPPED]` is reserved for gaps that raise
nothing and `[DEFERRED - ADMIN REQUIRED]` for a standard-user token's gaps.
The coverage block counts raised gaps by their phrase as "Gaps RAISED" so
they stay visible as coverage gaps; `lint_unraised_findings` fails on a
raised `[SKIPPED]` (27 defects against the code that shipped, three of them missed by the hand survey that preceded the rule). The bats'
"helper not found" gap for the Defender core check follows the same rule.
Deferred to the backlog: the ledger row of a raised gap still names the
finding the check would have made rather than the gap it hit.

### Defender dashboard: no tile re-measures
The tamper-protection and signature-age tiles still called
`Get-MpComputerStatus` themselves after the real-time tile moved onto Section
9's state line, and the signature tile graded on its own thresholds (CRIT at
7 days, WARN at 3) while the section raises one WARNING past 7 days -- two
rules for one fact. The state line now carries five fields
(`mode|realtime|graded|tamper|sigage`), every tile states what Section 9
graded, a section that could not query Defender reads NOT graded on every
Defender tile, and the signature and tamper remediation fixes trigger off
that state instead of the tile text. The experiment step prints the prior
`ForceDefenderPassiveMode` value, not only its presence: the first run showed
the runner image already carried one.

### Defender core check extracted; passive mode self-tested; the dashboard stops re-measuring it
The Section 9 Defender core block (real-time, antivirus, tamper protection,
signature age, the `Get-MpPreference` disable flags, and the passive-mode
judgement that suppresses the real-time and antivirus CRITICALs when
`AMRunningMode` says another product is in control) was staged inline in both
bats. It is now `tools/defender_core_check.ps1`: the same lines, the marker
idiom, a pure `Get-DefenderCoreReport` and a 16-case `-SelfTest` covering
Passive Mode, EDR Block Mode and SxS Passive Mode (INFO, nothing raised for
the flags they explain), an EMPTY mode (not passive: CRITICAL, fail closed),
an explicit `DisableRealtimeMonitoring` under passive mode (still CRITICAL),
tamper protection and signature age under passive mode (still WARNING), and
both query failures (`[SKIPPED]`, nothing invented). `[defender-passive-mode]`
was the last corpus entry with no test; it now has one. The
`ForceDefenderPassiveMode` experiment the owner asked for runs as a declared
CI step: Microsoft documents that passive mode requires Defender for Endpoint
onboarding, so the expected outcome on a runner is no flip, printed as a
`[ SKIP ]` with the reason; a flip would be asserted and promote the entry.
Two dashboard defects found on the way are fixed: the real-time tile called
`Get-MpComputerStatus` a second time with no passive handling, so a
passive-mode machine read `[ CRIT ] Real-time protection DISABLED` on the
dashboard while Section 9 printed `[INFO]`; and the remediation script keyed
off that tile text, so it would have re-enabled Defender real-time protection
on a machine where another antivirus owns protection. The tile now states the
verdict Section 9 reached through a state file (`mode|realtime|graded`, the
`PROCPATH_STATE` idiom; a missing verdict reads NOT graded), and the fix
triggers off that state. `tests/assert_printed_findings_raised.ps1` gains the
Section 9 real-time contract, which the runner (real-time off since the image
was built) exercises on every full run.

### Field-only corpus proofs: seven benign twins get a test
`tests/benign_corpus.txt` had eight entries whose only proof was a `field:`
reason -- a promise that the tool handles the benign state, exercised by
nothing. Seven now have a real proof. Planted on the runner, each with its
malign twin where the rule has one: the Windows default screensaver state
(`ScreenSaverIsSecure=0` with a real System32 screensaver, INFO); a validly
signed per-user updater under `%AppData%` beside the same file with bytes
appended (INFO / CRITICAL); the ADFS and Azure AD Connect registry footprints
in the full-run job (INFO, graded by `benign_corpus_check -Mode Report` on the
real report, which the full run never ran before); an unsigned DLL loaded
from an ordinary path into an ordinary process beside the existing staging
plant (counted, never raised). Isolated into pure functions with self-tests
where timing or a token made a plant impossible: the process-race verdict in
`cross_api_check` (`Get-ProcessRaceVerdict` / `Get-ProcessRaceReport`, four
cases) and the VirusTotal credibility tiers in `vt_ip_check`
(`Get-VtCredibility`, nine cases, `-SelfTest` runs without a token or the
network -- the tool had never run in CI at all). The eighth,
`[defender-passive-mode]`, stays field-only: its only input is
`AMRunningMode`, which needs a second registered antivirus; the backlog
records the `ForceDefenderPassiveMode` experiment that might change that.

### Baseline run 2026-09-26 14:22: the resume entry pointed at a file that does not exist
The first non-read-only field run (`-baseline -dnsprobe`) scored four of six
predictions and found three defects in one mechanism, the RunOnce resume
entry. (1) Section 5 printed the value the audit had just written:
`*WIN11_SecurityAudit_resume = "C:\...\doze_sec\-noVtSelf" -resume`. The
bat expanded `%~f0` AFTER its switch-parsing loop, and cmd's `shift` moves
`%0` along with the other arguments, so `%0` was the last switch typed and
`%~f0` resolved it against the current directory. No interrupted run given a
switch could ever have resumed; `SCRIPT_DIR=%~dp0`, set after the same loop,
was the current directory, so `tools\` was found only when the bat was run
from its own checkout -- which is the only way anyone, including CI, has
ever run it. Both bats now capture `SCRIPT_PATH` / `SCRIPT_DIR` /
`SCRIPT_FILE` before the loop; `tools/lint_arg0.ps1` fails on any `%~...0`
after the first `shift` (46 sites in the code that shipped). (2) The exit
handler deleted the entry only on exit 0/2/8 (noAdmin 0/2/6/8), so a run
that COMPLETED with a reboot pending (exit 4 -- every run on the owner's
laptop) left it behind; harmless only because of (1), and dangerous the
moment (1) was fixed alone. It is now deleted on every exit that reaches the
handler; the entry outlives only a run that never got there, which is what
it is for. The console summary no longer says "No system changes were made"
without naming the temporary entry it created and removed. (3) The proof
`RunOnce resume key: absent after the run` in `tests\field_test.ps1`, and
the CI job's "independent" check, looked for `*doze_sec_resume` -- a value
named after the bat FILE; the audit names it after `SCRIPT_NAME`. The proof
had passed on every machine and every runner without ever looking at the
real value. `field_test` now reads the name from the bat, refuses to run
without it, and cross-checks both the name and the path against the INIT 8
`Command:` line the report prints, so a wrong name or a `<cwd>\<switch>` path
is a FAIL on every machine. The full-run CI job now plants
`PendingFileRenameOperations` so the runner takes the exit-4 path the owner's
laptop takes, and asserts the entry named the bat during the run and is gone
after it. Also from the run: the DNS probe resolved all nine names to public
addresses, the baseline saved 1258 records, and the update check reported
`404 even with token` (a PAT without Contents:read on this repository).

### Standard-user confirmation run 2026-09-25 08:46: the field test itself had never run as a standard user
Six of seven predictions held: exit code 6 (reboot pending), six ledger rows
with six printed finding lines, Sections 16 and 17 PARTIAL with the Security
log and TaskCache declared deferred, Section 5 graded and naming the one IFEO
subkey the token cannot read (`DefenderAgentScan.exe`), the zthelper and
audit-visibility lines unchanged. The miss was the field test's own verdict:
`FAIL: 1 read-only / integrity / corpus check(s) failed` -- it demanded the
read-only skip line `no restore point created`, but a standard user cannot
create a restore point, so `doze_sec_noAdmin.bat` defers that step (needs
admin) before read-only mode has anything to skip. Every standard-user field
run had ended in that FAIL; CI had only ever run `tests\field_test.ps1`
elevated. A second bug in the same branch: an explicit `-BatPath
doze_sec_noAdmin.bat` while unelevated dropped `-noAdmin`, so the bat would
abort FATAL. Both fixed: the expected declaration is token-aware ("restore
point deferred (needs admin) -- the token cannot create one"), and the
standard-user CI job now runs `field_test.ps1` AS the standard user for its
unplanted run -- exit 0, no `[FAIL]`, the proof lines executed -- and holds
the report it produced to the deferral contract.

### Standard-user confirmation run 2026-09-24 21:03: what the token cannot see is a deferral, not a finding
The confirmation run after #218/#219 scored four of eight predictions, one
partial, three wrong. Three defects, all of one class -- a check the TOKEN
could not perform was raised as a finding or lost outright:

- **Section 16 raised "Event-log records missing with no clear event" for the
  Security log a standard user cannot list**, and Section 17 raised
  "Cross-API disagreement or hidden task - rootkit indicator" for the
  TaskCache a standard user cannot read. Both tools printed `[SKIPPED] ...
  (needs admin)` and then wrote a WARNING marker: two ledger rows, two
  ISSUES FOUND verdicts, and nothing printed to review -- eight rows counted
  against six `[WARNING]` lines. On a standard-user token a needs-admin gap
  is the token, not the machine: both are now `[DEFERRED - ADMIN REQUIRED]`,
  added to `DEFERRED_COUNT` through a second marker (`dz_<name>_deferred.txt`
  holds the count), never a ledger row. Elevated, a view an administrator
  cannot open is still a raised gap. Pure `Get-UnlistableLogVerdict` and
  `Get-TaskViewVerdict` with self-test cases both ways.
- **One unreadable IFEO subkey lost the whole Debugger-hijack check.**
  `persistence_eval` enumerated with `-EA Stop`, so the first subkey the
  token could not open terminated the enumeration and Section 5 printed
  `[SKIPPED] IFEO enumeration failed` on both standard-user runs -- a
  `sethc.exe` hijack in a readable subkey would have gone unaudited. The
  readable subkeys are now graded and the unreadable ones named
  (`Get-IfeoReadReport`): `[INFO]`, not graded, not cleared, as a standard
  user; a WARNING that names them when an administrator cannot read them.
- **The smoke test's exit-code rule omitted reboot precedence.** The bat sets
  4 for a pending reboot, a WARNING raise only lifts a code still below 2,
  and non-admin turns 4 into 6; the laptop had a reboot pending and read 6
  with MAXSEV WARNING, correctly. The rule now mirrors the whole bat.
- **Gates.** `tests/noadmin_smoke.ps1` asserts the inverse of "printed but
  not raised": every ledger row has a printed `[CRITICAL]`/`[WARNING]` line
  in its section (the assertion that caught the two rows), plants an IFEO
  subkey with a deny-Users ACL and requires the check to run and name it,
  and requires the two DEFERRED lines and the absence of the two rows.
  `tools/verdict_audit.ps1` gains the weak inverse rule for real runs -- a
  ledger record whose section printed neither a finding line nor a
  `[SKIPPED]` line is an AUDITGAP -- and a `-SelfTest` (it had none). Three
  corpus entries; a structural survey found 25 skip-then-raise sites in ten
  tools, which stay as the documented elevated-token design.

### Standard-user field run 2026-09-24: a Microsoft service called a rootkit, and UAC ON called an IOC
The first field run of `doze_sec_noAdmin.bat` scored three of eight predictions
and exited 8. Four defects, all specific to the path a person who is not an
administrator takes:

- **`cross_api_check` reported `zthelper` as a hidden service, CRITICAL.**
  ZTHelper is Windows 11's Zero Trust DNS helper (KB5058411); its service DACL
  denies enumeration to standard users, so it is in the registry and absent
  from `Get-Service` and `Win32_Service` for that token. The check now asks
  the SCM for each such service BY NAME: error 5 is the DACL and is reported
  as not enumerable from this token (counted, named, never a finding, never
  cleared; a WARNING when an administrator is refused); error 1060, the SCM
  has never heard of it, stays CRITICAL. Pure verdicts, a 20-case self-test,
  and the standard-user smoke job now plants a DACL-restricted service.
  **That job failed on the first push, on exactly the field defect, and
  again on the second.** The probe asked .NET's `ServiceController` for the
  service by name. Push one read the Win32 code one exception layer down
  (PowerShell wraps a property getter's exception, so the code is three
  links deep), found nothing, and kept a default of 1060. Push two walked
  the chain and still got 1060: `ServiceController` resolves the name
  through `GetServiceDisplayName` and throws a hard-coded
  `ERROR_SERVICE_DOES_NOT_EXIST` when that fails for any reason
  (dotnet/runtime, `ServiceController.GenerateNames`), so it cannot tell a
  service the token may not query from one that does not exist. The probe
  is now `sc.exe query <name>`, whose exit code is the SCM's own answer to
  `OpenService(SERVICE_QUERY_STATUS)`: 5, 1060 or 0. No default grade
  remains: no readable code is an `unprobed` WARNING, never CRITICAL, never
  cleared, and the hidden-service line now states the by-name error it was
  established from. The elevated helpers job plants a service whose DACL
  denies Administrators `SERVICE_QUERY_STATUS` so the probe meets a real SCM
  answer on 5.1 under both tokens.
  **And the defect had been in CI on every main run.** The standard-user
  smoke job's run 1 (nothing planted) read `LEDGER MAXSEV (CRITICAL)` and
  `exit code 8 with an organic CRITICAL` on a clean runner, on main, before
  this PR: the runner carries a DACL-restricted Windows service of its own,
  and the test's CRITICAL branch accepted the false positive as organic.
  With the probe fixed the same runner reads WARNING, and the never-run
  branch turned out to expect 6 where the bat deliberately keeps 2. The test
  now pins "no plant means no CRITICAL" and mirrors the bat's rule
  (CRITICAL 8, WARNING 2, nothing raised 6).
- **A stale per-user copy of `ioc_registry.txt` flagged `EnableLUA = 1` and
  `RunAsPPL = 1`**, the secure values. The runtime ThreatLists were seeded by
  copy-if-missing and never reconciled, and the per-user copy predated the
  `|BadValue` column. `tools/threat_list_seed.ps1` replaces a runtime list
  older than or forked from the release, keeps one `-updateTTP` refreshed
  after the release, and prints what it did into the report.
- **Section 16 skipped `log_gap_check` and `audit_policy_check` silently on
  the standard-user path, and the coverage block certified
  `Audit visibility : OK`** for a check that never ran. The gap check now runs
  unelevated (the Security log declared unreadable), the audit-policy check
  is declared DEFERRED, and `report_safety` says `NOT VERIFIED` unless it has
  seen evidence of auditing ON.
- **The Section 18 tally line** `[WARNING] N IOC category matches found` is
  a tally, retagged `[INFO]`; its allowlist exemption is gone.

Also wrong in the predictions: Section 9 (ASR) is deferred wholesale without
elevation, so the ASR row does not survive a standard-user run.

### Added: a system-process name running outside its directory is a finding (T1036)
`tools/masquerade_check.ps1`, Section 4. Naming an implant svchost.exe,
lsass.exe or explorer.exe and running it from AppData, ProgramData, Temp or a
vendor folder is the most common evasion on a client machine; Task Manager
shows a familiar name and most readers stop there. The check grades the SAME
process snapshot Section 4 already takes (one measurement), against the
canonical directory of each Windows name on THIS machine's Windows directory:
System32 for most, SysWOW64 too for the names that have a 32-bit twin, the
Windows root for explorer, System32\wbem for WmiPrvSE, the versioned Defender
platform directory for MsMpEng. Case-insensitive (the owner's machine spells
it `C:\WINDOWS\system32\` and `Explorer.EXE`), anchored on directory AND name
(`System32x\` and `System32\drivers\` are not System32). A name with no
readable path is stated as NOT GRADED, never cleared and never a finding.
WARNING, not CRITICAL: the path says the file is not the Windows binary, not
what it is. A harness plant runs a copy of ping.exe named svchost.exe from
Users\Public and requires the WARNING and its ledger row; five benign twins
are catalogued and pinned in the self-test.

The Section 4 LOLBin and RMM inventories now carry the ids the manifest
already assigned them (T1218.005, T1218.010, T1219). They list matching
processes without a severity, as before; the id marks where the technique is
observed, so `attack_matrix` stops reporting them as documented-but-not-
detected. Technique count 84 -> 88.

### Retrospective 2026-09
`docs/design/retrospective-2026-09-seams-and-field-runs.md`: twenty-eight
PRs, ten or more field runs on one machine, three mechanisms that had never
worked, the first clean confirmation run, and why the next step is a second
machine rather than more code.

### The last four tools get a seam, and each had a judgement a real machine would trip
`dns_probe`, `audit_policy_check`, `persistence_eval` and `baseline_diff` were the
remaining severity-emitting tools with no pure verdict function and no
`-SelfTest`. Extracting the grading found, in each, a rule that the ordinary
state of a real machine would have tripped:

- **`dns_probe`: all-fail is not nine blackholes.** A laptop with no network,
  a VPN not yet up or a resolver that is down fails every probe domain, and the
  rule printed nine `[WARNING]` blackhole lines, wrote the marker and put a
  DNS/HOSTS blackhole finding in the ledger. Nothing resolving is now
  `[SKIPPED]` with marker value `unverified`; the bats read the marker VALUE
  with `set /p` and the dashboard tile reads NOT VERIFIED, never PASS. Some
  resolving and some not, or an answer of `0.0.0.0`/loopback/private, is the
  hijack shape and stays WARNING. `0/8`, broadcast and multicast answers are now
  non-public too. The runner's real answers are pinned verbatim, including
  `wdcp.microsoft.com -> 172.178.160.22`, a 172.x address outside 172.16/12.
- **`persistence_eval`: Process Explorer's "Replace Task Manager" is an IFEO
  Debugger on `taskmgr.exe`** (Sysinternals documents it). It is `[INFO]` only
  when the debugger file is named procexp and is validly Microsoft-signed; an
  unsigned or third-party-signed file with that name, or signed procexp on any
  other target, is still the hijack. The owner's fifteen real autoruns are
  pinned verbatim as must-not-raise.
- **`baseline_diff`: a change detector must know what changes by design.**
  CHANGED was WARNING unconditionally, so the first run after a Patch Tuesday
  would have raised a finding per replaced Microsoft driver; a NEW listener
  was WARNING unconditionally, so every reboot's RPC dynamic-port reshuffle
  raised findings. A CHANGED record whose current binary is validly
  Microsoft-signed, not in a staging path, with clean arguments is `[INFO]`;
  a NEW dynamic-range (49152+) listener owned by a system process is `[INFO]`.
  Replaced unsigned binaries, anything in Temp/Downloads/Users\Public even
  when signed, new admins, new root CAs, RUN changes and suspicious arguments
  stay WARNING; the CI LOLBin case keeps passing.
- **`audit_policy_check`**: the positional GUID parse and the
  Success / No Auditing / localized classification are now pure and pinned
  against a real English `auditpol /r` answer and a German header; `Erfolg`
  is stated as unread, never reported as OFF.

Every new judgement has a mutation that fails its own self-test; the
`benign-twin-grade` lint job and the four Windows smoke steps run them, and
the persistence_eval step now plants an IFEO Debugger on the real registry and
requires the WARNING and the marker.

### Field run 2026-09-20: a CRITICAL on a clean machine, and an exit code that was always 0
The first field run after #213 scored four of five predictions correct (the
fifth matched by cancellation), and then declared `RESULT: CRITICAL findings.
Treat as incident response.` on a clean machine. Reading the report and the
console log found six defects no gate could see:

- **`\Public\` matched any directory named public.** `module_inspect` reported
  Adobe Creative Cloud's Node native addon under
  `node_modules\@growthsdk\growthsdk\public\binaries\` in Program Files as
  "loaded from a staging path": CRITICAL, exit code 8. Nine tools carried the
  same regex; all now anchor to `\Users\Public\`, the form the Section 18
  7045 rule already used. The Adobe path is pinned verbatim as a must-not-raise
  case in `module_inspect -SelfTest`, with `Users\Public`, Temp and Downloads
  as must-raise cases, and catalogued as `[node-native-addon-public-dir]`.
- **The exit code was 0 on the path a person runs.** Without `-noConsoleLog`
  the bat re-runs itself under Tee-Object and hands its exit code back through
  a file written as `echo %EXIT_CODE%>"file"`. cmd reads a digit before `>` as
  a redirection HANDLE, so `echo 8>file` printed `ECHO is off.` (the last line
  of every console log) and wrote nothing; the parent kept its default and
  exited 0. Every exit code is one digit, so the #96 fix never worked, and the
  harness passes `-noConsoleLog`, so CI only ever tested the other path. The
  redirection now comes first. `lint_report_echo` fails on the pattern, and
  the full-run job compares the process exit code with the report's own
  `EXIT CODE:` line.
- **Section 16 printed a false all-clear on Event 7045** on every machine: its
  findstr tokens were XML element names (`ServiceName`, `ImagePath`) and
  `wevtutil /f:text` prints `Service Name:`, `Service File Name:`. Nothing could
  match. The same report's Section 18 listed 26 such events. CI now lifts the
  findstr line from the bat and runs it against a record planted on the runner,
  and proves the old tokens print nothing.
- **Two report paragraphs lost their first two lines to the console**: only the
  last line of each carried `>> "%REPORT%"`. A new `lint_report_echo` rule
  fails on report prose left unredirected inside a redirected paragraph.
- **Six of our own `rem dz_probe` service records were reported as suspicious
  installs on every audit for three weeks.** The exclusion knew `dz_selftest`
  and `dzsmoke`, not the marker the EDR probe used before #200. The corpus
  entry said the residue was handled; it was not. The full-run job now plants a
  `dz_probe` record and asserts Section 18 counts it and does not list it.
- **`[REBOOT PENDING]` was a counted WARNING printed with no severity tag**,
  which is why the tag count matched the finding count only by cancellation.
  It now prints `[WARNING] Reboot pending: ...`.
- 17 lines of `WARNING: Chain status: CERT_TRUST_IS_NOT_TIME_VALID` from
  `Test-Certificate`'s warning stream, for services that passed, no longer
  land in Section 7.

Adjudicated as correct and left alone: the unsigned WiFiman service binary,
PROCEXP152.SYS, BitLocker, Script Block Logging, Sticky Keys, the ASR rules and
the CodexSandbox hidden accounts.

### A severity tag marks a finding, and eight lines were marking a gloss
#212 fixed one such line and claimed a survey had found "this one instance and
no other". **That claim was wrong.** The survey keyed on advice-shaped
*wording*, so it saw only glosses phrased as advice, and missed ones phrased as
a consequence (*"Anyone who can reach this PC remotely could watch what you
do"*), a remedy (*"Add a TECHNIQUE|TACTIC|NAME line"*) or a mechanism
(*"Deleting the SD value hides a task... Used by HAFNIUM"*).

Eight instances in five tools, all retagged `[INFO]`. No severity changed: in
every case the finding above still drives `$sev`, the marker and the ledger row.

`lint_unraised_findings.ps1` now enforces the rule **structurally**: within one
emitted block, at most one line may carry a severity tag. Getting there took
three formulations, and the first two are the point.

1. **Adjacency.** Reported `[OK]` and **could not fail** — fixing each instance
   left an explanatory comment between the finding and its gloss, so mutating a
   tag back was invisible to it. A lint a comment defeats is not a lint.
2. **Adjacency skipping comments and blanks.** Caught 3 of 8.
3. **A per-region count.** Catches all 8 — and only this one found the two
   `cross_api_check.ps1` instances no sweep had reported.

### Three checks that judged without a test that could say they were wrong
A sweep asked of every rule: *could its test fail if the rule were WRONG, as
opposed to merely broken?* The gap tracked the absence of a pure verdict
function almost exactly — every tool that had one carried benign
must-not-raise cases, and every tool that did not carried none.

- **`stalkerware_check.ps1`** had **no `-SelfTest` at all**, in the one check
  written for someone who may be in danger. Now pure, 28 cases. It immediately
  found a real bug: PowerShell converts an empty string to `0`, so
  `'' -as [int]` is `0` and an **empty `REG_SZ` under `SpecialAccounts\UserList`
  was reported as an account hidden from the sign-in screen** — a false
  accusation on that path. The rule now requires a genuinely numeric value.
- **`boot_chain_check.ps1`** — a legacy BIOS, a VM without UEFI variables and
  VBS/HVCI switched off are the *ordinary* state of consumer hardware, and
  nothing executed against any of them. Now pinned, including the #210 rule
  that a null DeviceGuard reading says "could not be determined" and never
  "not running".
- **`log_gap_check.ps1`** — correcting my own survey, which reported zero
  benign cases: `Get-RecordGap` already had four. The untested rules were the
  retention floor and the heuristic that tells a reader *"records were lost"*.
  Both now pure, twelve new cases, behaviour unchanged.

### Plain HTTP is not a signal, and the BITS rule stops saying it is
For the **third** time, and through a **third** rule, the 2026-09-19 field run
raised Microsoft Edge's own updater:

```
[WARNING] BITS job 'Edge Component Updater' (owner ...) created 2026-08-09,
41 days old, and it fetches over plain HTTP, not HTTPS
(http://msedge.b.tlu.dl.delivery.mp.microsoft.com/filestreamingservice/files/...)
```

Microsoft documents `*.dl.delivery.mp.microsoft.com` as **HTTP on port 80** for
Edge content delivery, and states: *"Be sure not to use HTTPS for those
endpoints that specify HTTP, and vice versa. The connection will fail."* Plain
HTTP there is **required** — the payloads are signed and hash-verified
separately — so the rule flagged the most common BITS job class on Windows. The
branch is deleted.

It was added in the same change that fixed the age arm for the same job. **A
false positive removed from one rule came back through a new one**, which is
the pattern this file already records for the notify-command arm.

**The test is the real story.** The CI case used `http://localhost` and asserted
the rule *fired*. It passed, every run. It never asked whether firing was
*correct* — the mechanism was tested and the judgement was not. That case now
asserts the opposite, and a second case pins the real `msedge.b.tlu.dl...`
remote verbatim as something that must never raise.

What still raises: a bare **public** IP address, a write directly into an
autostart folder, an unreadable file list, or a notify command line. A bare
**private** address (10.x, 172.16–31.x, 192.168.x, 127.x, 169.254.x) is now
context with its cause named — an on-premises WSUS server, an SCCM distribution
point and a Microsoft Connected Cache node are all routinely reached by bare LAN
address, and BITS is the transport all three use. `172.15.x` and `172.32.x` sit
outside that block and still raise; the self-test pins both boundaries.

`persistence_extra.ps1` had **no `-SelfTest` at all**, so this rule could only
ever be exercised by CI against a real `bitsadmin` job on a Windows runner —
which is why the mistake had to be caught by hand on the owner's machine. The
grading is now a pure `Get-BitsVerdict` taking plain values, with 25 cases that
run on any platform, and `lint.yml` gains a `persistence-bits-grade` job.

### The summary dashboard no longer measures the process list a second time
The same report said both of these about the same machine:

| | |
|---|---|
| Section 4 | `[WARNING] 2 of 3 user-profile process path(s) are suspicious` |
| Dashboard | `[INFO] Processes from user-profile paths, all validly signed: 1` |

Neither was wrong. Section 4 grades a process dump taken early in the run; the
dashboard tile called `Get-CimInstance Win32_Process` again about eight minutes
later, with its own inline copy of the rule. An Ollama install finished in
between, so the installer processes existed for one measurement and not the
other.

`proc_path_grade.ps1` was introduced to stop exactly this contradiction, and its
header claimed the rule was *"now shared so the two cannot drift apart."* It was
not shared — the tile's copy had also quietly dropped `$Recycle` from both its
regexes and graded `CRIT` where the section graded `WARNING`. But **sharing the
rule would not have been enough. Identical rules still contradict when they are
two measurements.**

So the tile no longer measures. `proc_path_grade.ps1` writes its verdict to a
`-StateFile`; the bats read it into `PROCPATH_STATE` and the dashboard prints
that — the same idiom `DNSPROBE_STATE` already used. Every tile now names the
scope it covers ("in the Section 4 process snapshot"), and a missing verdict
prints *"were NOT graded"* rather than an all-clear.

The names cross into cmd.exe, where `&`, `|`, `>`, `^`, `%` and `!` in a
filename would be shell syntax, so the state line is sanitised to a strict
allowlist and capped. It also never has an empty trailing field: cmd's `for /f`
does not define a token that is not there and leaves the text `%%e` in the
command, so an empty name list would have set `PROCPATH_NAMES` to the literal
string `%e`.

### An installer running from %TEMP% is catalogued
The same run flagged `OllamaSetup.exe` under `\Temp\WinGet\` and
`OllamaSetup.tmp` under `\Temp\is-0X2Z2LGMY8.tmp\` (Inno Setup's extraction
folder). **Both are true positives and stay findings** — `\Temp\` is suspicious
whatever the signature says, because an attacker running from there looks
identical. What was missing is the prompt to ask the right question, so
`tests/benign_corpus.txt` gains an ADVISE entry that puts it plainly: *were you
installing something when this audit ran?* If not, this is exactly the shape the
check exists to catch.

### An unsigned-driver finding now says whether Memory Integrity is running
On 2026-09-07 the audit correctly reported an unsigned kernel driver, and
exposure was nil the whole time: that machine ran HVCI / Memory Integrity, so
kernel code integrity was hypervisor-enforced. **The audit knew that** —
`boot_chain_check.ps1` printed it in Section 13 — and the driver finding in
Section 18 never mentioned it. Two sections holding halves of one picture, and
the reader left to join them.

`tools/driver_audit.ps1` now prints one `[INFO]` line beside a signature
finding, stating the measured Memory Integrity state and pointing at Section 13
for the rest of the boot chain.

**It never changes the grade.** An unsigned kernel driver is a WARNING whether
or not HVCI is running: the file is still wrong — `bthmodem.sys` was genuinely
corrupt — and the mitigation can be switched off while the finding outlives it.
Downgrading a real finding because a mitigating control is present is the false
reassurance this project treats as its worst failure, so a self-test case
asserts the HVCI-on wording still says the finding stands, and CI asserts the
marker severity is unchanged.

The wording claims only what was measured. Not "this driver cannot load" — a
guarantee about a specific binary — but the state and the established meaning
of the mechanism, mirroring `boot_chain_check`'s own phrasing.

**All three states produce a line**, including *unknown*: `driver_audit.ps1` is
not admin-gated in `doze_sec_noAdmin.bat` (`boot_chain_check.ps1` is), so
unelevated runs where the query cannot answer are real, and going silent there
is the failure this was designed against.

`Get-HvciNote` is a pure function taking a state, and the probe is never called
during `-SelfTest` — that suite runs on Linux, where the DeviceGuard namespace
does not exist. Nine new cases; three mutations proven to fail, including one
that guards the no-downgrade decision.

**Also fixed in `boot_chain_check.ps1`:** a `$null` `SecurityServicesRunning` or
`VirtualizationBasedSecurityStatus` was reported as *not running* rather than
*could not be determined* — stating hardening as absent when it merely could
not be read. Copying that logic into the driver audit would have duplicated the
bug. Its CI step asserted nothing at all about those lines before; it now
requires exactly one answer to each question.

Catalogued as `[hvci-off-driver-context]` in `tests/benign_corpus.txt`: most
consumer hardware has HVCI off, and that must never read as a finding.

### Fixed: three claims that overstated what the tool knew
All three surfaced in one field run on 2026-09-13, and all three are the same
mistake: reporting more certainty than the evidence carried.

**BITS jobs are no longer flagged for their age alone.** The rule raised a
WARNING on any job older than 30 days. On the owner's machine it fired for
`Edge Component Updater` -- Microsoft Edge's own updater, created 2026-08-09,
with no notify command line. It had been 29 days old during the previous run
and 35 during this one: **the finding reported a birthday, not a behaviour**,
and nothing on the machine had changed. It was also the same benign job the
notify-command arm had already been fixed for, so the false positive returned
through the other rule -- which is what an unconditioned rule will always
allow.

T1197 persistence executes through the *notify command line*, handled
separately. A long-parked job without one can still move bytes, so the
discriminator is now the **destination**: a bare IP address, plain HTTP, or a
write directly into an autostart folder raises; an unreadable file list raises with the
uncertainty stated; an ordinary destination is reported as `[INFO]` context
with the destination shown. Deliberately not a list of known-good job names --
this repo already records that excluding by name lets an attacker pick the
name. The destination signals deliberately do **not** use `$badPathRx`, though every
other arm in that file does: it contains `\Temp\`, and a BITS job writing into
the temp folder is what a downloader *does* — Edge's updater included. Raising
on that would have replaced one false positive with a broader one. Caught before
it shipped, and the CI case now downloads to `$env:TEMP` specifically to keep it
caught.

Catalogued as `[bits-long-lived-updater]` in `tests/benign_corpus.txt`,
and CI now drives both directions against a real `bitsadmin` job.

**The CBS check now states the window it covers.** It reported
`[OK] 2 CBS log file(s) read -- Windows servicing has recorded no corrupt
system files`, which reads as absolute. It is not: CBS logs rotate, and on that
machine the corrupt-file records from 2026-09-07 had **completely aged out six
days later** -- confirmed by counting `Corrupt file` lines in the retained logs,
which came back zero. Every run now names the oldest timestamp it could see and
says plainly that older corruption is invisible to the check.

**And a counter that was wrong exactly when coverage shrank.** If the read
budget expired part-way through a log, the file was counted as *both* read and
unread. Files are now counted as fully read, cut short, never opened, denied,
or failed -- separately, because they mean different things to a reader.

Two bugs in that reader were found by a fixture round-trip, not by the
self-test, which only covers the pure grading functions: `[datetime]::TryParse`
with an untyped `[ref]` threw and sent every file read into the catch, so a
readable log reported `[SKIPPED]`; and `StreamReader.Peek()` returns `-1` rather
than `$null` at end of stream, so every complete file counted as partial. CI
accepted `[SKIPPED]` as a valid outcome and would have shipped both. It now
fails on `[SKIPPED]` from an elevated runner -- the same rule `psv2_check`
already carries -- asserts the coverage line, and drives the real reader over a
fixture.

### Added: the audit reads Windows' own record of corrupted system binaries
The Windows servicing stack writes to `%WINDIR%\Logs\CBS\CBS.log` every time
it finds a protected system binary whose bytes do not match the component
store. That is a first-party integrity oracle, and the tool did not read it.

The cost of not reading it, measured: on 2026-09-07 the driver audit flagged
`bthmodem.sys` as unsigned and establishing *why* took five rounds of
hand-written diagnostics against the owner's machine. The answer was already in
CBS.log — `DEPLOY [Pnp] Corrupt file:` six times, then `Repaired file:`.

`tools/cbs_integrity_check.ps1` (Section 13, **T1554** Compromise Host Software
Binary) reads it. Two design constraints shaped it:

- **The log is history, so the present is verified.** CBS entries persist
  indefinitely. An unrepaired entry is a *lead*, not a verdict: the file's
  signature is checked now, and only a file that was logged corrupt *and* still
  fails verification becomes a finding. Reporting long-repaired corruption as
  current would be the same defect as reporting an empty `PortProxy` key as an
  IOC.
- **Microsoft KB 954402's benign class is excluded by design.**
  `[SR] Cannot repair member file ... hash mismatch` appears routinely and
  benignly for static files Windows Resource Protection does not protect —
  Microsoft's own example is a wallpaper `.jpg`. A naive grep reports wallpaper
  as compromise. Executable payloads are the discriminator.

Everything else is reported as counted context rather than silence: files
repaired by Windows, paths no longer on disk, and the KB 954402 class. An
unreadable log is `[SKIPPED]`, never `[OK]`, and budget exhaustion is declared
as missing coverage rather than passed off as clean.

Eleven self-test cases run over fixed inputs — including the real `bthmodem.sys`
lines verbatim and KB 954402's own example — and are proven to fail on three
mutations: dropping the repair pairing, dropping the KB 954402 discriminator,
and dropping the live verification. Deliberately corrupting a protected binary
to test end-to-end would risk an unbootable machine, so it is declared
`UNTESTABLE` in `tests/emulation_corpus.txt` with that reason rather than left
as a silent gap.

Non-admin runs defer it and say so (`[DEFERRED - ADMIN REQUIRED]`), since
reading the CBS directory needs elevation on most builds.

### Confirmed: the driver audit caught real corruption of a system binary
The `bthmodem.sys` warning that three documents called a false positive was
true, and Windows says so in its own words. `sfc /VERIFYFILE` returned
*Windows Resource Protection found integrity violations*, and `CBS.log` logged
`DEPLOY [Pnp] Corrupt file: C:\WINDOWS\system32\drivers\bthmodem.sys` six
times across roughly an hour before `DEPLOY [Pnp] Repaired file` for the same
path. After the repair the file reports `Status=Valid`,
`SignatureType=Catalog`, `IsOSBinary=True`.

The size was 114,688 bytes before and after, with a different SHA256 —
equal length, different content, which is in-place corruption of an extent
rather than one file substituted for another. The machine carries an Intel
RAID 0 volume, which has no parity to rebuild a bad block from.

Exposure was nil throughout: HVCI / Memory Integrity was running with Secure
Boot in user mode, so an unsigned kernel driver could not load, and the
BTHMODEM service was `STOPPED` with exit code 1077 — never started.

**The audit detected genuine corruption of a kernel binary hours before
anything else on the machine acted on it**, and the fix that had been designed
for this "false positive" would have silenced exactly that warning.

### Confirmed on a real machine: the Sticky Keys ledger raise works, debt retired
The Sticky Keys finding now reaches the findings ledger on the owner's own
Windows 11 machine, not merely on a CI runner:
`WARNING|13|T1546.008|Sticky Keys shortcut enabled - Shift x5 triggers
sethc.exe at the logon screen`. Its remediation and the matching undo are both
present in the generated scripts.

Its `addfix` had been triggered by `($joined -match 'Sticky Keys shortcut
enabled') -or (led 'WARNING' '13' 'T1546.008' 'Sticky Keys')`. The first half
was deliberate temporary debt: matching the DASHBOARD PROSE is exactly what
queued an elevated command for a finding the tool did not count, and it was
kept only until the ledger half could be shown to fire on real hardware. It
has, so the prose half is gone and the trigger is the ledger alone.

The same report confirms the rest of the chain end to end: the header reads
`0 CRITICAL / 9 WARNING -- 30 DASHBOARD CHECKS PASSED`, `FINDINGS COUNTED: 9`,
and the ledger holds exactly 9 rows. Header, count and ledger agree, with no
`AUDITGAP` anywhere in the report.

### Fixed: the driver signature grade could not be tested at all
`tools/driver_audit.ps1` decided whether a kernel driver is unsigned with a
bare `Get-AuthenticodeSignature` inline in its scan loop, with no injection
point — unlike `service_signature_check.ps1`, `module_inspect.ps1` and
`proc_path_grade.ps1`, which all grade behind an injectable probe. The rule
most likely to be wrong was the only one no test could exercise.

It is now a pure `Get-DriverVerdict` behind `$script:SigProbe` /
`$script:HashProbe`, with a `-SelfTest` covering eight cases in both
directions. No behaviour change. One case asserts the emitted message still
matches the regex `tests/benign_corpus.txt` keys on, so rewording it can no
longer silently decouple that entry.

Two latent platform dependencies surfaced and were removed:
`[IO.Path]::GetFileName` treats `\` as a separator only on Windows, so off
Windows it returned the entire path and every known-bad *name* rule stopped
matching; and `Join-Path` resolves the drive and throws when it does not
exist, which a pure grading function must not depend on.

### Corrected: the driver-catalog gap does not exist, and bthmodem is a TRUE finding
Three documents — `README.md`, `docs/design/backlog.md` and
`tests/benign_corpus.txt` — asserted that `Get-AuthenticodeSignature` cannot
read driver-store catalog signatures, and that `bthmodem.sys` reporting
`NotSigned` on the owner's machine was therefore a false positive needing a
`WinVerifyTrust` catalog-member lookup. All three were wrong, and none of the
claim had ever been measured.

Measured on the owner's own machine (Windows 11 26200, elevated, CryptSvc
running, 5,493 catalogs present and readable):

```
Total .sys: 467
   Valid/Catalog      = 464
   Valid/Authenticode = 2
   NotSigned/None     = 1     <- bthmodem.sys, alone
```

and direct queries of BOTH catalog databases, by SHA256 and by SHA1, all
returned *no catalog covers this file*, with `SignatureType=None` and no
signer. Catalogs are keyed by file hash and they accumulate, so a
legitimately-shipped-but-superseded Microsoft driver would very likely still
match one of the 5,493. Matching none means those bytes are not a version
Microsoft shipped to that machine.

**The tool's warning is correct.** The planned fix would have suppressed it.

The `[driver-catalog-signed-inbox]` corpus entry is removed rather than
reworded — it claimed a benign cause that does not exist, for a finding that
appears to be true, and an entry like that teaches a reader to dismiss a real
one. A tombstone comment records the measurement so it is not re-added on the
dead theory. README and the backlog are corrected in place.

*Why* that one file has no catalog — corruption, a third-party or OEM package,
an odd servicing outcome, or tampering, which all produce the same answer — is
open and tracked in the backlog.

### Measured: PowerShell 5.1 already reads driver catalog signatures
The backlog, the README and `tests/benign_corpus.txt` all held that
`Get-AuthenticodeSignature` cannot read driver-store catalog signatures, and
that `bthmodem.sys` reporting `NotSigned` was therefore a false positive
needing `WinVerifyTrust` with a catalog-member lookup.

Measured on a real runner (Windows Server 2025 26100, PowerShell 5.1.26100):
all 457 drivers in `System32\drivers` reported `Status=Valid`, and every one
sampled reported `SignatureType=Catalog`. **5.1 already resolves driver
catalogs.** The planned P/Invoke would have solved a problem that does not
exist, and would have suppressed a warning that may be correct.

The false positive does not reproduce on a clean machine at all. On the
owner's machine `bthmodem.sys` is the *only* driver reporting `NotSigned` —
one file, not many — which rules out a broken catalog subsystem and points at
that single driver being genuinely uncovered. Diagnosis continues against the
machine where it actually happens; no fix is shipped on a theory again.

### Fixed: no `:dz_ps_scan` block had ever raised a finding
`:dz_ps_scan` read its severity back through a `for /f` backtick whose command
began with a quoted absolute path. cmd runs such a command through `cmd /c`,
which strips the leading and trailing quote when the line begins with one, so
the invocation was mangled, produced no output, and `DZ_BLKSEV` kept its `OK`
default. All eighteen call sites in both bats were affected — Office macro
policy, Secure Boot, AMSI-bypass traces in PowerShell logs, RDP shadowing and
the nation-state TTP blocks all printed findings into the report that reached
neither the findings ledger, `FINDINGS COUNTED`, the section verdict nor the
exit code.

Only checks carrying a marker backstop survived, and the backstop masked the
failure rather than exposing it: the ASR block raises its message from the
marker precisely *when the grade came back `OK`*, so its ledger row looked like
proof the grader worked.

The grade is now read through a file and `set /p`. `DZ_BLKSEV` starts at
`DZ_NOGRADE` rather than `OK`, so a grade that is never read is declared an
`AUDITGAP` instead of passing as clean.

**Reports will show more findings than before.** Nothing new is being detected;
these are checks that were already printing into the report while the verdict
ignored them.

### Fixed: the HTML dashboard rendered 0/0/0 on machines with real findings
`report_html` builds its dashboard by matching the text report's verdict line.
When that header gained ledger-derived counts its separator changed from `/` to
` -- `, the regex stopped matching, and the cards rendered zero while the text
report showed the true numbers. The CI fixture still used the old format, so a
test existed and proved nothing. All shapes are now matched, the fixture is the
current one, and all three counts are asserted.

### Fixed: the summary header contradicted `FINDINGS COUNTED`
The header counted dashboard tiles, so a report could read
`0 CRITICAL / 3 WARNING / 30 PASSED` and end `FINDINGS COUNTED: 7`. The
CRITICAL and WARNING halves now derive from the same ledger; the third number
stays a tile count and says so.

### Fixed: Sticky Keys printed a finding that was never counted
Section 13 printed `[WARN] Sticky Keys shortcut ENABLED` — a spelling none of
the three gates recognised. `[CRITICAL]` and `[WARNING]` are now the report's
entire severity vocabulary, enforced on the `%REPORT%` and `%PSRUN%` paths.

### Fixed: MSIX package binaries reported as unsigned
MSIX signs the package, not each inner file, so `Get-AuthenticodeSignature` on
the inner `.exe` correctly returns `NotSigned`. `SignatureKind` is now the
oracle: `Store`/`System` are inventory, `Developer`/`Enterprise` and `None`
stay findings, and an unresolvable package fails closed.

### Fixed: false positives on HOSTS, COM CLSIDs, BITS and browser extensions
A machine's own hostname mapped to its own private address is no longer a DNS
hijack; a dangling vendor COM registration is context; an empty BITS notify
command line is not a finding; and a store-installed extension is graded on
provenance rather than permissions alone.

### New gates
`tests/assert_printed_findings_raised.ps1`, `tests/assert_header_matches_ledger.ps1`,
`tools/lint_ps51_portability.ps1`, and artifact parity in `tools/lint_docs_drift.ps1`.

## 7.3

### New: `-dnsprobe` active DNS integrity probe (opt-in)
Adds an opt-in active DNS check (Section 3, `tools/dns_probe.ps1`). When
`-dnsprobe` is passed, the audit resolves a fixed list of **legitimate**
Windows / Defender / connectivity domains and flags any that fail to resolve
or resolve to a non-public IP (0.0.0.0 / loopback / private / link-local) — the
signature of malware blackholing update/AV traffic via a DNS or HOSTS hijack
(T1562.001). It also inventories the configured DNS resolvers.

**Safe by design:** it never resolves attacker / `ioc_domains.txt` C2 entries,
so it sends no outbound queries to malicious infrastructure. That
higher-fidelity but OPSEC-risky variant remains deferred (see THREAT_MODEL.md).
Off by default; gated like `-vt`. A blackhole signature raises the exit code to
WARNING and is surfaced as a finding in the live summary + HTML Findings Index
(under ACTIVE COMPROMISE INDICATORS), not just buried in the Section 3 body. The
new script is parsed and executed by the helpers-ps51 CI job.

## 7.2

Accuracy and trust release. Every change below makes the tool report reality
more faithfully — no false alarms, and a change log / undo script that lists
only changes actually made.

### CTI / IOC false-positive fixes
- **Registry IOC sweep (18h):** value-based entries now fire only when the
  value equals the *malicious* value (`HIVE\KEY|Value|BadValue`). Hardened
  settings such as `EnableLUA=1` and `RunAsPPL=1` are no longer flagged as
  compromise indicators.
- **Baseline cleanup:** stripped non-discriminating `# CTI-AUTO` entries that a
  prior `-updateTTP` mirror had committed into the shipped IOC lists
  (`ioc_processes.txt`, `ioc_registry.txt`, `ioc_file_paths.txt`,
  `ttp_manifest.txt`), e.g. `msbuild`, ubiquitous registry keys like `RunMRU`,
  and overly-broad path globs. The shipped baseline is now purely hand-curated.
- **Browser extensions:** expanded the first-party component allowlist so Edge /
  Chrome / Brave built-ins are not flagged as sideloaded.

### `-updateTTP` no longer pollutes the repo
- Merges are written only to the runtime `C:\SecurityAudit\ThreatLists`, never
  back into the git checkout — so `git pull` is never blocked and the baseline
  cannot drift.
- **New `-resetTTP` flag:** restores the runtime ThreatLists to the pristine
  shipped baseline (clears runtime `ioc_*.txt` / `ttp_manifest.txt`). Combine
  with `-updateTTP` for "clean slate, then fresh pull."

### Reporting accuracy
- **System event log cleared (event 104)** is now `WARNING`, not `CRITICAL`
  (Windows updates / driver installs / disk cleanup routinely clear it). The
  Security log (1102) clearing — the real attacker cover-up signal — stays
  `CRITICAL`.
- **HTML report Findings Index:** a panel at the top lists every CRITICAL and
  WARNING finding, each linking to its section. Dashboard counts now come from
  the report's own verdict line (previously inflated by incidental matches).
  The HTML generator moved to a CI-tested `tools/report_html.ps1`.
- **Change log / undo now record only real changes:**
  - INIT 11 (F8 boot menu) logs `displaybootmenu` / `timeout` changes only when
    the value actually differs from the target — no more phantom
    `was "5" -- set to "5"` entries.
  - INIT 12 (System Restore Point) logs `[CREATED]` only when a restore point
    was actually created (Windows throttles these to one per 24h).

### Counts synced
`ioc_processes` 77→54, `ioc_registry` 37→25, `ttp_manifest` / techniques 77→48,
total indicators 320→283 (README / THREAT_MODEL / readMe).

### Hardening — extract risky inline PowerShell from the INIT path
The crash class behind the INIT 12 and HTML regressions is PowerShell built by
echoing lines into a temp file: a single mis-escaped cmd metacharacter aborts
the whole audit. Extracted the remaining nested INIT-path blocks into
CI-tested `tools/*.ps1` (no cmd escaping):
`self_update_check.ps1` (INIT 10 self-update), `disk_info.ps1` (INIT 13 VM /
SSD / disk-detail / free-space), `smart_health.ps1` (INIT 14 WMI health
fallback), alongside the earlier `report_html.ps1` and `srp_check.ps1`. The
helpers-ps51 CI job now parses and executes all of them. Behavior is
unchanged; this only removes the escaping hazard.

## 7.1 and earlier

See the git history. 7.1 introduced the SENTINEL-X CTI integration, the HTML
report, the `-updateTTP` / `-importTTP` pipeline, and the real-Windows
smoke-test CI.
